#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <getopt.h>
#include <linux/types.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "sqlite_trace.skel.h"
#include "sqlite_trace.h"
#include "detect_version.h"
#include "target_resolve.h"
#include "btf_merge.h"
#include "app_context.h"

/* Default location of the bundled per-version SQLite BTF blobs, relative to the
 * binary; overridable with --btf-dir or $SQLITE_TRACE_BTF_DIR. */
#ifndef DEFAULT_BTF_DIR
#define DEFAULT_BTF_DIR "/usr/share/sqlite-trace/btf"
#endif

static volatile int exiting;
static void sig_handler(int sig) { exiting = 1; }

/* Decode the terminal sqlite3_step return code for display. SQLITE_DONE is the
 * normal end-of-result; anything else is an error/misuse code. */
static const char *rc_name(int rc)
{
	switch (rc) {
	case 101: return "DONE";
	case 0:   return "OK";
	case 1:   return "ERROR";
	case 5:   return "BUSY";
	case 9:   return "INTERRUPT";
	case 7:   return "NOMEM";
	case 10:  return "IOERR";
	case 11:  return "CORRUPT";
	case 21:  return "MISUSE";
	default:  return "?";
	}
}

/* Format a nanosecond duration into a fixed-width human string (us/ms/s). */
static void fmt_dur(__u64 ns, char *buf, size_t n)
{
	if (ns < 1000ULL)
		snprintf(buf, n, "%lluns", (unsigned long long)ns);
	else if (ns < 1000000ULL)
		snprintf(buf, n, "%.1fus", ns / 1000.0);
	else if (ns < 1000000000ULL)
		snprintf(buf, n, "%.1fms", ns / 1000000.0);
	else
		snprintf(buf, n, "%.2fs", ns / 1000000000.0);
}

static const char *sql_state_name(__u32 s)
{
	switch (s) {
	case SQLSTATE_OK:      return "ok";
	case SQLSTATE_NULLPTR: return "zSql=NULL";
	case SQLSTATE_READERR: return "readerr";
	default:               return "?";
	}
}

/* Everything the ring-buffer callback needs beyond the event itself: the
 * stackmap fd to resolve a stack_id into frames, and the per-PID metadata cache
 * for exe/cmdline/container/service. */
struct handler_ctx {
	int stackmap_fd;
	struct app_cache *apps;
};

/* Print the application-context line for one event: the resolved per-process
 * metadata plus the per-event identity scalars from the kernel. */
static void print_app_context(struct handler_ctx *hc, const struct sql_event *e)
{
	const struct app_meta *m = app_cache_get(hc->apps, e->tgid, e->comm);
	printf("    app: service=%s exe=%s uid=%u gid=%u ns_pid=%u cgroup=0x%llx",
	       m->service_name[0] ? m->service_name : "?",
	       m->exe[0] ? m->exe : "?",
	       e->uid, e->gid, e->ns_pid,
	       (unsigned long long)e->cgroup_id);
	if (m->container_id[0])
		printf(" container=%s", m->container_id);
	if (m->cmdline[0])
		printf(" cmd=\"%s\"", m->cmdline);
	printf("\n");
}

/* Resolve and print the captured user stack as raw addresses (unsymbolized).
 * stack_id < 0 means the kernel couldn't capture a stack (e.g. unwind fault).
 * Frames are stored MAX_STACK_DEPTH deep; trailing zero entries are padding. */
static void print_stack(struct handler_ctx *hc, const struct sql_event *e)
{
	if (e->stack_id < 0) {
		printf("    stack: (unavailable id=%d)\n", e->stack_id);
		return;
	}
	__u64 frames[MAX_STACK_DEPTH] = { 0 };
	__u32 key = (__u32)e->stack_id;
	if (bpf_map_lookup_elem(hc->stackmap_fd, &key, frames) != 0) {
		printf("    stack: (lookup failed id=%d)\n", e->stack_id);
		return;
	}
	printf("    stack:");
	for (int i = 0; i < MAX_STACK_DEPTH && frames[i]; i++)
		printf(" 0x%llx", (unsigned long long)frames[i]);
	printf("\n");
}

static int handle_event(void *ctx, void *data, size_t len)
{
	struct handler_ctx *hc = ctx;
	const struct sql_event *e = data;
	char dur[16];
	fmt_dur(e->ns, dur, sizeof(dur));

	if (e->sql[0]) {
		printf("[%s pid=%u stmt=0x%llx btreeMask=0x%x rows=%u rc=%d(%s) t=%s] %s\n",
		       e->comm, e->pid, (unsigned long long)e->stmt_ptr, e->btreeMask,
		       e->rows, e->rc, rc_name(e->rc), dur, e->sql);
	} else {
		/* No SQL text: show why, plus the raw pointers and read return so an
		 * empty line can be told apart (zSql truly NULL vs. read fault vs.
		 * non-NULL pointer to an empty string). */
		printf("[%s pid=%u stmt=0x%llx btreeMask=0x%x rows=%u rc=%d(%s) t=%s] "
		       "(no-sql: state=%s zsql=0x%llx read_ret=%d)\n",
		       e->comm, e->pid, (unsigned long long)e->stmt_ptr, e->btreeMask,
		       e->rows, e->rc, rc_name(e->rc), dur, sql_state_name(e->sql_state),
		       (unsigned long long)e->zsql_ptr, e->read_ret);
	}

	print_app_context(hc, e);
	print_stack(hc, e);
	return 0;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"usage: %s --pid PID [options]\n"
		"       %s --lib PATH [options]\n"
		"\n"
		"Traces executed SQL by attaching a uprobe on sqlite3_step.\n"
		"Auto-detects the SQLite version and selects the matching BTF.\n"
		"\n"
		"  --pid PID        trace this process (resolves its libsqlite3.so)\n"
		"  --lib PATH       trace all processes using this libsqlite3.so / binary\n"
		"  --btf-dir DIR    directory of bundled sqlite-<ver>.btf blobs\n"
		"                   (default: $SQLITE_TRACE_BTF_DIR or %s)\n"
		"  -h, --help       this help\n",
		prog, prog, DEFAULT_BTF_DIR);
}

int main(int argc, char **argv)
{
	int pid = -1;
	const char *lib_arg = NULL;
	const char *btf_dir = getenv("SQLITE_TRACE_BTF_DIR");
	if (!btf_dir)
		btf_dir = DEFAULT_BTF_DIR;

	static struct option opts[] = {
		{ "pid", required_argument, 0, 'p' },
		{ "lib", required_argument, 0, 'l' },
		{ "btf-dir", required_argument, 0, 'b' },
		{ "help", no_argument, 0, 'h' },
		{ 0, 0, 0, 0 },
	};
	int c;
	while ((c = getopt_long(argc, argv, "p:l:b:h", opts, NULL)) != -1) {
		switch (c) {
		case 'p': pid = atoi(optarg); break;
		case 'l': lib_arg = optarg; break;
		case 'b': btf_dir = optarg; break;
		case 'h': usage(argv[0]); return 0;
		default: usage(argv[0]); return 2;
		}
	}
	if (pid < 0 && !lib_arg) {
		usage(argv[0]);
		return 2;
	}

	/* 1. Resolve the SQLite-bearing file: explicit --lib, else from the PID. */
	char target_path[PATH_MAX];
	if (lib_arg) {
		strncpy(target_path, lib_arg, sizeof(target_path) - 1);
		target_path[sizeof(target_path) - 1] = '\0';
	} else if (resolve_sqlite_file(pid, target_path, sizeof(target_path)) != 0) {
		fprintf(stderr, "could not find SQLite in pid %d "
			"(no libsqlite3.so mapped and exe unreadable)\n", pid);
		return 1;
	}

	/* 2. Detect the SQLite version and linkage flavor of that file. */
	struct sqlite_version ver;
	if (detect_sqlite_version(target_path, &ver) != 0) {
		fprintf(stderr, "no SQLite found in %s\n", target_path);
		return 1;
	}

	/* Refuse the pure-Go transpilation explicitly: it has SQLite's source
	 * strings (so detection succeeds) but no C sqlite3_step function to attach a
	 * uprobe to, a Go calling convention, and a Go-side Vdbe layout. Reporting
	 * it beats attaching to a wrong offset and emitting garbage. */
	if (ver.flavor == SQLITE_FLAVOR_MODERNC) {
		fprintf(stderr,
			"%s uses modernc.org/sqlite (pure-Go SQLite). There is no C\n"
			"sqlite3_step to attach a uprobe to, so this backend cannot trace it.\n"
			"Detected SQLite source: %s\n",
			target_path, ver.source_id);
		return 1;
	}

	if (ver.number < 0) {
		fprintf(stderr, "could not determine SQLite version in %s "
			"(source_id %s not in build DB)\n",
			target_path, ver.source_id[0] ? ver.source_id : "unknown");
		return 1;
	}

	/* 3. Select the bundled per-version BTF blob. */
	char sqlite_btf[PATH_MAX];
	snprintf(sqlite_btf, sizeof(sqlite_btf), "%s/sqlite-%d.btf", btf_dir, ver.number);
	if (access(sqlite_btf, R_OK) != 0) {
		fprintf(stderr,
			"no bundled BTF for SQLite %s (%d): %s not found.\n"
			"This version isn't supported by this build.\n",
			ver.triple, ver.number, sqlite_btf);
		return 1;
	}

	/* 4. Merge with THIS host's kernel BTF (satisfies pt_regs + Vdbe relocs). */
	char merged_btf[PATH_MAX];
	if (merge_btf_with_kernel(sqlite_btf, merged_btf, sizeof(merged_btf)) != 0) {
		fprintf(stderr, "failed to build merged BTF\n");
		return 1;
	}

	struct sqlite_trace_bpf *skel;
	struct ring_buffer *rb = NULL;
	struct bpf_link *link = NULL;
	struct bpf_link *ret_link = NULL;
	struct handler_ctx hc = { .stackmap_fd = -1, .apps = NULL };
	int err;

	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	LIBBPF_OPTS(bpf_object_open_opts, open_opts,
		    .btf_custom_path = merged_btf);

	skel = sqlite_trace_bpf__open_opts(&open_opts);
	if (!skel) {
		fprintf(stderr, "open skeleton failed\n");
		err = 1;
		goto cleanup;
	}

	err = sqlite_trace_bpf__load(skel);
	if (err) {
		fprintf(stderr, "BPF load failed: %d\n", err);
		goto cleanup;
	}

	/* Two ways to locate sqlite3_step in the target:
	 *  - by symbol name (func_name): works for a dynamic libsqlite3.so and any
	 *    build that exports the symbol; libbpf resolves the offset from .dynsym
	 *    / .symtab.
	 *  - by file offset (func_offset): required for stripped, statically-linked
	 *    embedders (fossil, language runtimes) where no sqlite3_step symbol
	 *    exists. The offset comes from the build DB keyed on SOURCE_ID.
	 * When the build DB supplied a step_offset, attach by offset with no
	 * func_name; otherwise fall back to name resolution. */
	const char *step_name = ver.step_offset ? NULL : "sqlite3_step";
	unsigned long step_off = ver.step_offset;	/* 0 => libbpf uses func_name */

	if (ver.step_offset)
		fprintf(stderr, "no sqlite3_step symbol; attaching by offset 0x%lx\n",
			ver.step_offset);

	/* LINK attach mode registers a true inode-wide uprobe so it fires for
	 * processes that start AFTER attach, not just ones already running. The
	 * default (PERF) mode only covers already-mapped processes for pid == -1. */
	LIBBPF_OPTS(bpf_uprobe_opts, uopts,
		    .func_name = step_name,
		    .retprobe = false,
		    .attach_mode = PROBE_ATTACH_MODE_LINK);

	link = bpf_program__attach_uprobe_opts(
		skel->progs.handle_step, pid, target_path, step_off, &uopts);
	if (!link) {
		fprintf(stderr, "attach uprobe failed: %d (%s)\n",
			-errno, strerror(errno));
		err = 1;
		goto cleanup;
	}

	/* Return probe on the same function: captures the sqlite3_step return code
	 * so the BPF side can count rows and flush one event per execution. */
	LIBBPF_OPTS(bpf_uprobe_opts, ret_uopts,
		    .func_name = step_name,
		    .retprobe = true,
		    .attach_mode = PROBE_ATTACH_MODE_LINK);

	ret_link = bpf_program__attach_uprobe_opts(
		skel->progs.handle_step_ret, pid, target_path, step_off, &ret_uopts);
	if (!ret_link) {
		fprintf(stderr, "attach uretprobe failed: %d (%s)\n",
			-errno, strerror(errno));
		err = 1;
		goto cleanup;
	}

	/* Context passed to every ring-buffer callback: the stackmap fd (to turn a
	 * captured stack_id into frames) and the per-PID metadata cache. */
	hc.stackmap_fd = bpf_map__fd(skel->maps.stackmap);
	hc.apps = app_cache_new();
	if (!hc.apps) {
		fprintf(stderr, "app cache alloc failed\n");
		err = 1;
		goto cleanup;
	}

	rb = ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_event, &hc, NULL);
	if (!rb) {
		fprintf(stderr, "ring buffer create failed\n");
		err = 1;
		goto cleanup;
	}

	fprintf(stderr, "tracing SQLite %s in %s. Ctrl-C to stop.\n",
		ver.triple, target_path);
	while (!exiting) {
		err = ring_buffer__poll(rb, 100);
		if (err == -EINTR) { err = 0; break; }
		if (err < 0) break;
	}

cleanup:
	app_cache_free(hc.apps);
	ring_buffer__free(rb);
	bpf_link__destroy(ret_link);
	bpf_link__destroy(link);
	if (skel)
		sqlite_trace_bpf__destroy(skel);
	unlink(merged_btf);
	return err < 0 ? -err : err;
}
