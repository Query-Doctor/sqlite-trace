#ifndef APP_CONTEXT_H
#define APP_CONTEXT_H

#include <linux/types.h>
#include <stddef.h>

/* Userspace resolution of application context that the BPF side can't cheaply
 * produce: the executable path, full command line, container/pod id, and a
 * service name. These are slow-changing per process, so they're resolved once
 * from the /proc/<pid> tree and cached keyed by tgid. The BPF event already carries the
 * fast per-event scalars (uid/gid/cgroup_id/ns_pid) and a user-stack id; this
 * module fills in the heavier descriptive attributes and reads stack frames. */

#define APP_EXE_MAX	256
#define APP_CMDLINE_MAX	512
#define APP_CONTAINER_MAX 128
#define APP_SERVICE_MAX	128

struct app_meta {
	__u32 tgid;
	char exe[APP_EXE_MAX];		/* /proc/<pid>/exe target, the real binary */
	char cmdline[APP_CMDLINE_MAX];	/* argv joined by spaces, NUL-clamped */
	char container_id[APP_CONTAINER_MAX]; /* from /proc/<pid>/cgroup, "" if none */
	char service_name[APP_SERVICE_MAX];   /* OTEL_SERVICE_NAME/HOSTNAME, else comm */
	int resolved;			/* 0 until populated; cached entries stay 1 */
};

/* Opaque fixed-size LRU-ish cache of app_meta keyed by tgid. */
struct app_cache;

struct app_cache *app_cache_new(void);
void app_cache_free(struct app_cache *c);

/* Return the cached app_meta for tgid, resolving it from /proc on first sight.
 * comm is used as the service_name fallback when no env var is present. Never
 * returns NULL; on resolution failure the fields are best-effort/empty. */
const struct app_meta *app_cache_get(struct app_cache *c, __u32 tgid,
				     const char *comm);

#endif /* APP_CONTEXT_H */
