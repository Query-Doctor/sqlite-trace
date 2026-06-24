#include "app_context.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <fcntl.h>

/* Fixed-capacity cache. Process lifetimes far exceed query rates, so a small
 * open-addressed table with linear probing and a generation-based eviction of
 * the oldest slot on overflow is plenty — we never need true LRU here. */
#define CACHE_CAP 1024

struct app_cache {
	struct app_meta slots[CACHE_CAP];
	int used;
};

struct app_cache *app_cache_new(void)
{
	struct app_cache *c = calloc(1, sizeof(*c));
	return c;
}

void app_cache_free(struct app_cache *c)
{
	free(c);
}

/* Read at most cap-1 bytes of a /proc file into buf, NUL-terminate, return the
 * byte count (>=0) or -1. Used for the small text files under /proc. */
static ssize_t read_proc_file(const char *path, char *buf, size_t cap)
{
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	ssize_t n = read(fd, buf, cap - 1);
	close(fd);
	if (n < 0)
		return -1;
	buf[n] = '\0';
	return n;
}

/* /proc/<pid>/exe is a symlink to the running binary; readlink it. */
static void resolve_exe(__u32 tgid, char *out, size_t cap)
{
	char path[64];
	snprintf(path, sizeof(path), "/proc/%u/exe", tgid);
	ssize_t n = readlink(path, out, cap - 1);
	if (n < 0)
		n = 0;
	out[n] = '\0';
}

/* /proc/<pid>/cmdline is NUL-separated argv. Join with spaces into out. */
static void resolve_cmdline(__u32 tgid, char *out, size_t cap)
{
	char path[64];
	snprintf(path, sizeof(path), "/proc/%u/cmdline", tgid);
	char raw[APP_CMDLINE_MAX];
	ssize_t n = read_proc_file(path, raw, sizeof(raw));
	if (n <= 0) {
		out[0] = '\0';
		return;
	}
	size_t o = 0;
	for (ssize_t i = 0; i < n && o + 1 < cap; i++) {
		char ch = raw[i];
		if (ch == '\0') {
			/* argv separator: a trailing NUL ends the list, an interior one
			 * becomes a single space. Skip a run so we don't emit doubles. */
			if (i + 1 < n && raw[i + 1] != '\0' && o > 0)
				out[o++] = ' ';
			continue;
		}
		out[o++] = ch;
	}
	out[o] = '\0';
}

/* Extract a container id from a /proc/<pid>/cgroup line. Runtimes write the id
 * as the last path segment, e.g.
 *   .../docker-<64hex>.scope            (systemd cgroupfs docker)
 *   .../kubepods/.../<64hex>            (k8s)
 *   .../<64hex>                         (containerd cri)
 * We take the final path component, strip a known runtime prefix and a ".scope"
 * suffix, and accept it only if what remains looks like a >=12-char hex id.
 * https://man7.org/linux/man-pages/man7/cgroups.7.html */
static int extract_container_id(const char *line, char *out, size_t cap)
{
	const char *slash = strrchr(line, '/');
	const char *seg = slash ? slash + 1 : line;

	char tmp[APP_CONTAINER_MAX];
	size_t n = strlen(seg);
	while (n > 0 && (seg[n - 1] == '\n' || seg[n - 1] == '\r'))
		n--;
	if (n == 0 || n >= sizeof(tmp))
		return 0;
	memcpy(tmp, seg, n);
	tmp[n] = '\0';

	/* Drop a ".scope" suffix. */
	char *dot = strstr(tmp, ".scope");
	if (dot)
		*dot = '\0';

	/* Drop known "<runtime>-" prefixes that precede the hex id. */
	static const char *prefixes[] = { "docker-", "crio-", "containerd-",
					  "libpod-", "cri-containerd-" };
	char *id = tmp;
	for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
		size_t pl = strlen(prefixes[i]);
		if (strncmp(id, prefixes[i], pl) == 0) {
			id += pl;
			break;
		}
	}

	/* Accept only a plausible hex id of reasonable length. */
	size_t idlen = strlen(id);
	if (idlen < 12)
		return 0;
	for (size_t i = 0; i < idlen; i++) {
		if (!isxdigit((unsigned char)id[i]))
			return 0;
	}

	if (idlen >= cap)
		idlen = cap - 1;
	memcpy(out, id, idlen);
	out[idlen] = '\0';
	return 1;
}

static void resolve_container(__u32 tgid, char *out, size_t cap)
{
	out[0] = '\0';
	char path[64];
	snprintf(path, sizeof(path), "/proc/%u/cgroup", tgid);
	char buf[4096];
	ssize_t n = read_proc_file(path, buf, sizeof(buf));
	if (n <= 0)
		return;

	/* Scan every cgroup line; the first that yields a hex id wins. */
	char *save = NULL;
	for (char *line = strtok_r(buf, "\n", &save); line;
	     line = strtok_r(NULL, "\n", &save)) {
		if (extract_container_id(line, out, cap))
			return;
	}
}

/* Pull a service name from the process environment: OTEL_SERVICE_NAME is the
 * canonical OTel signal; HOSTNAME is the conventional pod/container name in k8s.
 * /proc/<pid>/environ is NUL-separated KEY=VALUE. Falls back to comm. */
static void resolve_service(__u32 tgid, const char *comm, char *out, size_t cap)
{
	char path[64];
	snprintf(path, sizeof(path), "/proc/%u/environ", tgid);
	int fd = open(path, O_RDONLY);
	char found_host[APP_SERVICE_MAX] = { 0 };

	if (fd >= 0) {
		char buf[8192];
		ssize_t n = read(fd, buf, sizeof(buf) - 1);
		close(fd);
		if (n > 0) {
			buf[n] = '\0';
			ssize_t i = 0;
			while (i < n) {
				const char *kv = &buf[i];
				size_t len = strnlen(kv, n - i);
				if (strncmp(kv, "OTEL_SERVICE_NAME=", 18) == 0) {
					snprintf(out, cap, "%s", kv + 18);
					return; /* canonical signal: take it immediately */
				}
				if (strncmp(kv, "HOSTNAME=", 9) == 0)
					snprintf(found_host, sizeof(found_host), "%s", kv + 9);
				i += len + 1;
			}
		}
	}

	if (found_host[0]) {
		snprintf(out, cap, "%s", found_host);
		return;
	}
	snprintf(out, cap, "%s", comm ? comm : "");
}

static void resolve_meta(struct app_meta *m, __u32 tgid, const char *comm)
{
	m->tgid = tgid;
	resolve_exe(tgid, m->exe, sizeof(m->exe));
	resolve_cmdline(tgid, m->cmdline, sizeof(m->cmdline));
	resolve_container(tgid, m->container_id, sizeof(m->container_id));
	resolve_service(tgid, comm, m->service_name, sizeof(m->service_name));
	m->resolved = 1;
}

const struct app_meta *app_cache_get(struct app_cache *c, __u32 tgid,
				     const char *comm)
{
	__u32 start = tgid % CACHE_CAP;
	__u32 free_slot = CACHE_CAP; /* first empty slot seen, for insertion */

	for (__u32 probe = 0; probe < CACHE_CAP; probe++) {
		__u32 i = (start + probe) % CACHE_CAP;
		struct app_meta *m = &c->slots[i];
		if (m->resolved && m->tgid == tgid)
			return m;
		if (!m->resolved) {
			free_slot = i;
			break;
		}
	}

	/* Table full with no match: evict the home slot. A churning PID space is
	 * the only way to hit this and the cache is purely an optimization, so a
	 * simple eviction is fine. */
	if (free_slot == CACHE_CAP)
		free_slot = start;

	struct app_meta *m = &c->slots[free_slot];
	memset(m, 0, sizeof(*m));
	resolve_meta(m, tgid, comm);
	if (c->used < CACHE_CAP)
		c->used++;
	return m;
}
