#ifndef APP_CONTEXT_H
#define APP_CONTEXT_H

#include <linux/types.h>
#include <stddef.h>

/* Userspace resolution of slow-changing per-process app context (exe path,
 * cmdline, container/pod id, service name) that the BPF side can't cheaply
 * produce; resolved once from /proc/<pid> and cached keyed by tgid. */

#define APP_EXE_MAX	256
#define APP_CMDLINE_MAX	512
#define APP_CONTAINER_MAX 128
#define APP_SERVICE_MAX	128

struct app_meta {
	__u32 tgid;
	char exe[APP_EXE_MAX];
	char cmdline[APP_CMDLINE_MAX];
	char container_id[APP_CONTAINER_MAX]; /* "" if none */
	char service_name[APP_SERVICE_MAX];   /* OTEL_SERVICE_NAME/HOSTNAME, else comm */
	int resolved;
};

struct app_cache;

struct app_cache *app_cache_new(void);
void app_cache_free(struct app_cache *c);

/* Cached app_meta for tgid, resolving from /proc on first sight; comm is the
 * service_name fallback. Never NULL; fields are best-effort/empty on failure. */
const struct app_meta *app_cache_get(struct app_cache *c, __u32 tgid,
				     const char *comm);

#endif /* APP_CONTEXT_H */
