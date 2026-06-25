#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <time.h>
#include <getopt.h>
#include <linux/types.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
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

/* Nanoseconds to add to an event's start_boot_ns (CLOCK_BOOTTIME) to get a
 * CLOCK_REALTIME instant. Computed once at startup: realtime - boottime. The
 * kernel stamps events in the boot clock (monotonic, survives suspend); this
 * offset re-anchors them to wall time without a per-event syscall. */
static __s64 boot_realtime_off_ns;

static void init_boot_realtime_offset(void)
{
	struct timespec rt, bt;
	if (clock_gettime(CLOCK_REALTIME, &rt) != 0 ||
	    clock_gettime(CLOCK_BOOTTIME, &bt) != 0) {
		boot_realtime_off_ns = 0;
		return;
	}
	__s64 rt_ns = (__s64)rt.tv_sec * 1000000000LL + rt.tv_nsec;
	__s64 bt_ns = (__s64)bt.tv_sec * 1000000000LL + bt.tv_nsec;
	boot_realtime_off_ns = rt_ns - bt_ns;
}

/* Write the event's start time as an RFC 3339 UTC string with nanoseconds, e.g.
 * "2026-06-25T20:31:04.123456789Z", into buf. Returns 0 if no timestamp is
 * available (start_boot_ns == 0 or the offset couldn't be computed). */
static int fmt_event_time(__u64 start_boot_ns, char *buf, size_t n)
{
	if (start_boot_ns == 0 || boot_realtime_off_ns == 0)
		return 0;
	__s64 real_ns = (__s64)start_boot_ns + boot_realtime_off_ns;
	time_t secs = real_ns / 1000000000LL;
	long frac = real_ns % 1000000000LL;
	struct tm tm;
	gmtime_r(&secs, &tm);
	char base[32];
	strftime(base, sizeof(base), "%Y-%m-%dT%H:%M:%S", &tm);
	snprintf(buf, n, "%s.%09uZ", base, (unsigned)(frac % 1000000000LL));
	return 1;
}

/* When set, every sql_event is written as one NDJSON object to this stream
 * (one line per record, no pretty-printing) instead of the human-readable
 * multi-line form. Set by --ndjson; "-" routes to stdout, anything else opens
 * the named file for append so a long-running trace can be tailed/rotated. */
static FILE *ndjson_out;

/* Emit a JSON string literal (with surrounding quotes) for s[0..n), escaping per
 * RFC 8259: control bytes and the two mandatory escapes (\" and \\). Non-ASCII
 * bytes (UTF-8 continuation, or raw blob bytes) are passed through as-is for
 * text but emitted as \u00XX when they're control characters, so the output is
 * always valid JSON regardless of the payload. n is an explicit length because
 * captured TEXT/BLOB data is not NUL-terminated. */
static void json_str(FILE *f, const char *s, size_t n)
{
	fputc('"', f);
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];
		switch (c) {
		case '"':  fputs("\\\"", f); break;
		case '\\': fputs("\\\\", f); break;
		case '\b': fputs("\\b", f);  break;
		case '\f': fputs("\\f", f);  break;
		case '\n': fputs("\\n", f);  break;
		case '\r': fputs("\\r", f);  break;
		case '\t': fputs("\\t", f);  break;
		default:
			if (c < 0x20)
				fprintf(f, "\\u%04x", c);
			else
				fputc(c, f);
		}
	}
	fputc('"', f);
}

/* Convenience for a NUL-terminated C string field. */
static void json_cstr(FILE *f, const char *s)
{
	json_str(f, s, strlen(s));
}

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
	case SQLSTATE_OK:           return "ok";
	case SQLSTATE_NULLPTR:      return "zSql=NULL";
	case SQLSTATE_READERR:      return "readerr";
	case SQLSTATE_FROM_PREPARE: return "from-prepare";
	default:                    return "?";
	}
}

/* Everything the ring-buffer callback needs beyond the event itself: the
 * stackmap fd to resolve a stack_id into frames, and the per-PID metadata cache
 * for exe/cmdline/container/service. */
struct handler_ctx {
	int stackmap_fd;
	struct app_cache *apps;
	/* Pending captured bound values. They arrive (at the statement's first step)
	 * before the sql_event that flushes at statement end, so buffer them and
	 * print them grouped under their statement when the event with the matching
	 * stmt_ptr is handled. Bounded by MAX_VALS_EMIT (the kernel-side per-statement
	 * emit cap); overflow is dropped and noted. */
	struct bound_value pending[MAX_VALS_EMIT];
	int npending;
	__u64 pending_stmt;	/* stmt_ptr the buffered values belong to */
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

/* Print one captured bound value as "    [idx] TYPE: value". Text is shown
 * quoted with non-printable bytes escaped; blobs as hex; truncation marked. */
static void print_bound_value(const struct bound_value *bv)
{
	switch (bv->type) {
	case BOUND_NULL:
		printf("    [%u] NULL\n", bv->idx);
		break;
	case BOUND_INT:
		printf("    [%u] INT: %lld\n", bv->idx, (long long)bv->scalar.i);
		break;
	case BOUND_REAL:
		printf("    [%u] REAL: %g\n", bv->idx, bv->scalar.r);
		break;
	case BOUND_TEXT:
		printf("    [%u] TEXT(%u): \"", bv->idx, bv->full_len);
		for (__u32 i = 0; i < bv->len; i++) {
			unsigned char ch = (unsigned char)bv->data[i];
			if (ch == '"' || ch == '\\')
				printf("\\%c", ch);
			else if (ch >= 0x20 && ch < 0x7f)
				putchar(ch);
			else
				printf("\\x%02x", ch);
		}
		printf("\"%s\n", bv->truncated ? " ...(truncated)" : "");
		break;
	case BOUND_BLOB:
		printf("    [%u] BLOB(%u): 0x", bv->idx, bv->full_len);
		for (__u32 i = 0; i < bv->len; i++)
			printf("%02x", (unsigned char)bv->data[i]);
		printf("%s\n", bv->truncated ? " ...(truncated)" : "");
		break;
	default:
		printf("    [%u] (unknown type)\n", bv->idx);
		break;
	}
}

/* Print and clear all buffered bound values for the just-printed statement. */
static void flush_bound_values(struct handler_ctx *hc, __u64 stmt_ptr)
{
	if (hc->npending == 0 || hc->pending_stmt != stmt_ptr)
		return;
	printf("    values:\n");
	for (int i = 0; i < hc->npending; i++)
		print_bound_value(&hc->pending[i]);
	hc->npending = 0;
	hc->pending_stmt = 0;
}

static const char *bound_type_name(__u32 t)
{
	switch (t) {
	case BOUND_NULL: return "null";
	case BOUND_INT:  return "int";
	case BOUND_REAL: return "real";
	case BOUND_TEXT: return "text";
	case BOUND_BLOB: return "blob";
	default:         return "unknown";
	}
}

/* Append one bound value as a JSON object to the open NDJSON line. Scalars carry
 * a "value" of the native JSON type; text carries the (possibly truncated) UTF-8
 * in "value"; blobs carry lowercase hex in "hex" since raw bytes aren't valid in
 * a JSON string. full_len/truncated preserve the pre-truncation size. */
static void emit_bound_value_json(FILE *f, const struct bound_value *bv)
{
	fprintf(f, "{\"idx\":%u,\"type\":", bv->idx);
	json_cstr(f, bound_type_name(bv->type));
	switch (bv->type) {
	case BOUND_INT:
		fprintf(f, ",\"value\":%lld", (long long)bv->scalar.i);
		break;
	case BOUND_REAL:
		fprintf(f, ",\"value\":%.17g", bv->scalar.r);
		break;
	case BOUND_TEXT:
		fputs(",\"value\":", f);
		json_str(f, bv->data, bv->len);
		break;
	case BOUND_BLOB:
		fputs(",\"hex\":\"", f);
		for (__u32 i = 0; i < bv->len; i++)
			fprintf(f, "%02x", (unsigned char)bv->data[i]);
		fputc('"', f);
		break;
	default:
		break;
	}
	fprintf(f, ",\"full_len\":%u,\"truncated\":%s}",
		bv->full_len, bv->truncated ? "true" : "false");
}

/* Resolve the app metadata and write the whole event — identity, timing, sizes,
 * app context, and any buffered bound values — as a single NDJSON object. This
 * is the machine-readable mirror of handle_event's stdout block; both consume
 * the same buffered bound values for the statement. */
static void emit_event_json(struct handler_ctx *hc, const struct sql_event *e)
{
	FILE *f = ndjson_out;
	const struct app_meta *m = app_cache_get(hc->apps, e->tgid, e->comm);

	fputc('{', f);
	fputs("\"sql\":", f);
	json_str(f, e->sql, strnlen(e->sql, MAX_SQL));
	fputs(",\"sql_state\":", f);
	json_cstr(f, sql_state_name(e->sql_state));

	fprintf(f, ",\"pid\":%u,\"tgid\":%u,\"comm\":", e->pid, e->tgid);
	json_cstr(f, e->comm);

	fputs(",\"db\":", f);
	json_cstr(f, e->db_path);

	fprintf(f, ",\"rows\":%u,\"rc\":%d,\"rc_name\":", e->rows, e->rc);
	json_cstr(f, rc_name(e->rc));

	/* When the execution started. "ts" is wall-clock RFC 3339 (UTC) derived from
	 * the kernel's boot-clock stamp; "start_boot_ns" is the raw CLOCK_BOOTTIME
	 * value so consumers can recompute or correlate without the conversion. ts is
	 * omitted if the offset/stamp was unavailable. */
	char tsbuf[64];
	if (fmt_event_time(e->start_boot_ns, tsbuf, sizeof(tsbuf))) {
		fputs(",\"ts\":", f);
		json_cstr(f, tsbuf);
	}
	fprintf(f, ",\"start_boot_ns\":%llu", (unsigned long long)e->start_boot_ns);
	fprintf(f, ",\"duration_ns\":%llu", (unsigned long long)e->ns);
	fprintf(f, ",\"stmt_ptr\":%llu,\"zsql_ptr\":%llu,\"read_ret\":%d,\"btree_mask\":%u",
		(unsigned long long)e->stmt_ptr, (unsigned long long)e->zsql_ptr,
		e->read_ret, e->btreeMask);

	/* Input sizing; truncated=true means bound_bytes/total are lower bounds
	 * because the parameter scan hit the kernel cap (nvar_scanned < nvar). */
	fprintf(f, ",\"in\":{\"sql_bytes\":%u,\"bound_bytes\":%u,\"total_bytes\":%u,"
		"\"nvar\":%u,\"nvar_scanned\":%u,\"truncated\":%s}",
		e->sql_bytes, e->bound_bytes, e->sql_bytes + e->bound_bytes,
		e->nvar, e->nvar_scanned,
		(e->nvar_scanned < e->nvar) ? "true" : "false");

	fprintf(f, ",\"app\":{\"service\":");
	json_cstr(f, m->service_name);
	fputs(",\"exe\":", f);
	json_cstr(f, m->exe);
	fprintf(f, ",\"uid\":%u,\"gid\":%u,\"ns_pid\":%u,\"ns_tgid\":%u,\"cgroup_id\":%llu",
		e->uid, e->gid, e->ns_pid, e->ns_tgid,
		(unsigned long long)e->cgroup_id);
	if (m->container_id[0]) {
		fputs(",\"container\":", f);
		json_cstr(f, m->container_id);
	}
	if (m->cmdline[0]) {
		fputs(",\"cmdline\":", f);
		json_cstr(f, m->cmdline);
	}
	fputc('}', f);

	fprintf(f, ",\"stack_id\":%d", e->stack_id);

	/* Bound values, only when they belong to this statement (same buffering
	 * contract as flush_bound_values). Emitted whether or not capture was on:
	 * if off, npending is 0 and this is an empty array. */
	if (hc->npending > 0 && hc->pending_stmt == e->stmt_ptr) {
		fputs(",\"values\":[", f);
		for (int i = 0; i < hc->npending; i++) {
			if (i)
				fputc(',', f);
			emit_bound_value_json(f, &hc->pending[i]);
		}
		fputc(']', f);
	} else {
		fputs(",\"values\":[]", f);
	}

	fputs("}\n", f);
	fflush(f);
}

static int handle_event(void *ctx, void *data, size_t len)
{
	struct handler_ctx *hc = ctx;

	/* Demux the two record types sharing the ringbuf. A bound_value is buffered
	 * (it arrives before its statement's event) and printed when the event does.
	 * A new statement's first value supersedes any stale buffer. */
	const __u32 *kindp = data;
	if (len >= sizeof(__u32) && *kindp == REC_BOUND_VALUE) {
		const struct bound_value *bv = data;
		if (hc->pending_stmt != bv->stmt_ptr) {
			hc->npending = 0;
			hc->pending_stmt = bv->stmt_ptr;
		}
		if (hc->npending < MAX_VALS_EMIT)
			hc->pending[hc->npending++] = *bv;
		return 0;
	}

	const struct sql_event *e = data;

	/* NDJSON mode is the machine-readable path: one object per event, then the
	 * buffered bound values are consumed (same as flush_bound_values does for
	 * the stdout path) so the next statement starts clean. */
	if (ndjson_out) {
		emit_event_json(hc, e);
		if (hc->pending_stmt == e->stmt_ptr) {
			hc->npending = 0;
			hc->pending_stmt = 0;
		}
		return 0;
	}

	char dur[16];
	fmt_dur(e->ns, dur, sizeof(dur));

	/* Target database file, or a marker when SQLite reports no path (in-memory
	 * or temp database). */
	const char *db = e->db_path[0] ? e->db_path : "(memory/temp)";

	/* Wall-clock start of the execution, prefixed to the metadata line so the
	 * "when" is visible next to the "how long" (t=). Empty if unavailable. */
	char tsbuf[64], when[72] = "";
	if (fmt_event_time(e->start_boot_ns, tsbuf, sizeof(tsbuf)))
		snprintf(when, sizeof(when), "%s ", tsbuf);

	if (e->sql[0]) {
		/* SQL on its own line first so it's easy to scan; the metadata follows
		 * indented as a secondary detail line. Text recovered from the prepare
		 * hook (stmt->zSql was NULL) is marked so its provenance is visible. */
		const char *src = e->sql_state == SQLSTATE_FROM_PREPARE
				? "  [from prepare]" : "";
		printf("\n%s%s\n", e->sql, src);
		printf("    %s%s pid=%u db=%s rows=%u rc=%d(%s) t=%s stmt=0x%llx btreeMask=0x%x\n",
		       when, e->comm, e->pid, db, e->rows, e->rc, rc_name(e->rc), dur,
		       (unsigned long long)e->stmt_ptr, e->btreeMask);
	} else {
		/* No SQL text: show why, plus the raw pointers and read return so an
		 * empty line can be told apart (zSql truly NULL vs. read fault vs.
		 * non-NULL pointer to an empty string). */
		printf("\n(no-sql: %s zsql=0x%llx read_ret=%d)\n",
		       sql_state_name(e->sql_state),
		       (unsigned long long)e->zsql_ptr, e->read_ret);
		printf("    %s%s pid=%u db=%s rows=%u rc=%d(%s) t=%s stmt=0x%llx btreeMask=0x%x\n",
		       when, e->comm, e->pid, db, e->rows, e->rc, rc_name(e->rc), dur,
		       (unsigned long long)e->stmt_ptr, e->btreeMask);
	}

	/* Input size: SQL text bytes + total bound-parameter bytes. nvar_scanned <
	 * nvar means the statement had more parameters than the kernel scan cap, so
	 * only the first nvar_scanned were summed: bound_bytes AND the total derived
	 * from it are lower bounds. The trailing '+' marks both as undercounts so a
	 * partial sum is never read as the exact input size. */
	const char *trunc = (e->nvar_scanned < e->nvar) ? "+" : "";
	printf("    in: sql=%uB bound=%uB%s total=%uB%s (vars=%u scanned=%u)\n",
	       e->sql_bytes, e->bound_bytes, trunc,
	       e->sql_bytes + e->bound_bytes, trunc, e->nvar, e->nvar_scanned);

	flush_bound_values(hc, e->stmt_ptr);

	print_app_context(hc, e);
	/* Stack logging temporarily disabled. */
	(void)print_stack;
	return 0;
}

/* Read the real byte size of struct Mem (== sqlite3_value) from the version-
 * matched SQLite BTF. The BPF program steps stmt->aVar[] by this stride because
 * its truncated CO-RE Mem view has the wrong sizeof. Returns 0 on any failure,
 * which makes the BPF side skip the bound-byte scan rather than misread memory.
 * https://docs.kernel.org/bpf/btf.html */
static __u32 mem_size_from_btf(const char *sqlite_btf_path)
{
	struct btf *btf = btf__parse(sqlite_btf_path, NULL);
	if (!btf)
		return 0;
	__u32 sz = 0;
	/* The struct is tagged sqlite3_value; Mem is a typedef of it
	 * (typedef struct sqlite3_value Mem). Look up the struct tag directly;
	 * btf__resolve_size also follows the typedef if only "Mem" is found. */
	__s32 id = btf__find_by_name_kind(btf, "sqlite3_value", BTF_KIND_STRUCT);
	if (id < 0)
		id = btf__find_by_name_kind(btf, "Mem", BTF_KIND_TYPEDEF);
	if (id >= 0) {
		long n = btf__resolve_size(btf, id);
		if (n > 0)
			sz = (__u32)n;
	}
	btf__free(btf);
	return sz;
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
		"  --capture-values capture and print the REAL bound parameter values\n"
		"                   (may include passwords/tokens/PII; text & blobs are\n"
		"                   truncated to %d bytes, first %d params per statement)\n"
		"  --ndjson FILE    write findings as NDJSON (one JSON object per line) to\n"
		"                   FILE instead of the human-readable form; \"-\" = stdout.\n"
		"                   FILE is opened for append. Combine with --capture-values\n"
		"                   to include a \"values\" array per record.\n"
		"  -h, --help       this help\n",
		prog, prog, DEFAULT_BTF_DIR, MAX_VAL_BYTES, MAX_VALS_EMIT);
}

int main(int argc, char **argv)
{
	int pid = -1;
	const char *lib_arg = NULL;
	int capture_values = 0;
	const char *ndjson_arg = NULL;

	/* Anchor the kernel boot clock to wall time once; every event's start time
	 * is derived from this offset. */
	init_boot_realtime_offset();
	const char *btf_dir = getenv("SQLITE_TRACE_BTF_DIR");
	if (!btf_dir)
		btf_dir = DEFAULT_BTF_DIR;

	static struct option opts[] = {
		{ "pid", required_argument, 0, 'p' },
		{ "lib", required_argument, 0, 'l' },
		{ "btf-dir", required_argument, 0, 'b' },
		{ "capture-values", no_argument, 0, 'V' },
		{ "ndjson", required_argument, 0, 'j' },
		{ "help", no_argument, 0, 'h' },
		{ 0, 0, 0, 0 },
	};
	int c;
	while ((c = getopt_long(argc, argv, "p:l:b:Vj:h", opts, NULL)) != -1) {
		switch (c) {
		case 'p': pid = atoi(optarg); break;
		case 'l': lib_arg = optarg; break;
		case 'b': btf_dir = optarg; break;
		case 'V': capture_values = 1; break;
		case 'j': ndjson_arg = optarg; break;
		case 'h': usage(argv[0]); return 0;
		default: usage(argv[0]); return 2;
		}
	}

	/* Open the NDJSON sink before any BPF setup so a bad path fails fast. "-"
	 * routes to stdout (the trace banner still goes to stderr); a filename is
	 * opened for append so re-running a trace or rotating the file doesn't
	 * clobber prior records. */
	if (ndjson_arg) {
		if (strcmp(ndjson_arg, "-") == 0) {
			ndjson_out = stdout;
		} else {
			ndjson_out = fopen(ndjson_arg, "a");
			if (!ndjson_out) {
				fprintf(stderr, "cannot open ndjson file %s: %s\n",
					ndjson_arg, strerror(errno));
				return 1;
			}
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

	/* 2. Detect the SQLite version and linkage flavor of that file. The version
	 * number for a stripped static binary is resolved from its SOURCE_ID via the
	 * manifest that ships beside the BTF blobs. */
	char manifest[PATH_MAX];
	snprintf(manifest, sizeof(manifest), "%s/sqlite-sources.tsv", btf_dir);

	/* Fail loudly on a bad btf dir. Without it the SOURCE_ID->version manifest is
	 * unreadable, so detection silently loses its fallback and a stripped/snapshot
	 * binary mis-reports as "version not in build DB" — blaming the target for a
	 * wrong --btf-dir. Check the directory and manifest up front so the real
	 * cause (path typo, $HOME assumption, BTF not generated) is named directly. */
	if (access(btf_dir, R_OK | X_OK) != 0) {
		fprintf(stderr,
			"BTF directory not accessible: %s\n"
			"Set --btf-dir or $SQLITE_TRACE_BTF_DIR to the dir holding the\n"
			"sqlite-<ver>.btf blobs (run `make btf` to generate them).\n",
			btf_dir);
		return 1;
	}
	if (access(manifest, R_OK) != 0)
		fprintf(stderr,
			"warning: no source-id manifest at %s; version detection for\n"
			"         stripped/snapshot binaries (no version symbol) will fail.\n",
			manifest);

	struct sqlite_version ver;
	int detected = detect_sqlite_version(target_path, manifest, &ver);

	/* A program that dynamically links SQLite (e.g. newsboat) carries no SQLite
	 * code itself: it imports sqlite3_step/sqlite3_version as UND, so detection
	 * either finds nothing (returns != 0) or classifies it as FLAVOR_NONE with no
	 * hookable C symbol. In that case follow its libsqlite3 DT_NEEDED to the
	 * shared object where the real symbol lives and re-detect against that. Only
	 * retarget when a libsqlite3 dependency actually exists, so genuine non-C
	 * cases (modernc) and "no SQLite at all" still fall through to their errors. */
	if (detected != 0 || ver.flavor != SQLITE_FLAVOR_C) {
		char resolved[PATH_MAX];
		struct sqlite_version rver;
		if (resolve_dynamic_libsqlite(target_path, resolved, sizeof(resolved)) == 0 &&
		    detect_sqlite_version(resolved, manifest, &rver) == 0 &&
		    rver.flavor == SQLITE_FLAVOR_C) {
			fprintf(stderr,
				"%s dynamically links SQLite; tracing %s instead\n",
				target_path, resolved);
			strncpy(target_path, resolved, sizeof(target_path) - 1);
			target_path[sizeof(target_path) - 1] = '\0';
			ver = rver;
			detected = 0;
		}
	}

	if (detected != 0) {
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

	/* An approximate match: the binary embeds a real SOURCE_ID, but its date is
	 * a trunk/prerelease snapshot (e.g. fossil) with no exact release in the
	 * build DB, so detection fell back to the nearest release at or before that
	 * date. The selected BTF is layout-close but not guaranteed identical; warn
	 * so a silent CO-RE mis-relocation (wrong field offset) is at least visible. */
	if (ver.approx_btf)
		fprintf(stderr,
			"warning: %s embeds a non-release SQLite snapshot (source_id %s);\n"
			"         no exact BTF, using nearest release %s. Field offsets may\n"
			"         differ if the snapshot changed a struct after that release.\n",
			target_path, ver.source_id, ver.triple);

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
	struct bpf_link *prep_link = NULL;
	struct bpf_link *prep_v3_link = NULL;
	struct bpf_link *prep_ret_link = NULL;
	struct bpf_link *prep_v3_ret_link = NULL;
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

	/* Supply the real sizeof(Mem) so the BPF program can stride stmt->aVar[].
	 * Must be set after open (rodata exists) and before load (rodata is frozen
	 * into a read-only map at load). 0 => bound-byte scan disabled, sql_bytes
	 * still reported. */
	skel->rodata->mem_stride = mem_size_from_btf(sqlite_btf);
	if (skel->rodata->mem_stride == 0)
		fprintf(stderr, "warning: could not read sizeof(Mem) from %s; "
			"bound-parameter sizes will be unavailable\n", sqlite_btf);

	skel->rodata->capture_values = capture_values ? 1 : 0;
	if (capture_values)
		fprintf(stderr, "capturing bound parameter VALUES (may include "
			"secrets/PII); text/blob truncated to %d bytes, first %d "
			"params per statement.\n", MAX_VAL_BYTES, MAX_VALS_EMIT);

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

	/* Optional prepare hook: captures SQL text at prepare time, keyed by the
	 * returned stmt pointer, so step events whose stmt->zSql is NULL (statements
	 * prepared without SAVESQL, FTS5/trigger sub-statements) can still report
	 * their SQL. Both public entry points are hooked — v3 is what modern callers
	 * (incl. the sqlite3 CLI) use, and without it their statements (e.g. CREATE
	 * TABLE) are never captured. They share one return probe via the inflight map.
	 * Attaches by symbol name only — a stripped static embedder (fossil, cgo
	 * authelia) exports no prepare symbol, so this is a dynamic-build feature.
	 * Best-effort: the return probe is required, the two entry probes are not (a
	 * build may export only one), and on total failure we log and continue. */
	LIBBPF_OPTS(bpf_uprobe_opts, prep_uopts,
		    .func_name = "sqlite3_prepare_v2",
		    .retprobe = false,
		    .attach_mode = PROBE_ATTACH_MODE_LINK);
	prep_link = bpf_program__attach_uprobe_opts(
		skel->progs.handle_prepare, pid, target_path, 0, &prep_uopts);

	LIBBPF_OPTS(bpf_uprobe_opts, prep_v3_uopts,
		    .func_name = "sqlite3_prepare_v3",
		    .retprobe = false,
		    .attach_mode = PROBE_ATTACH_MODE_LINK);
	prep_v3_link = bpf_program__attach_uprobe_opts(
		skel->progs.handle_prepare_v3, pid, target_path, 0, &prep_v3_uopts);

	/* One return probe per entry point; uretprobes are placed per function, so v2
	 * and v3 each need their own. Attach the return probe at whichever entry
	 * points resolved. */
	LIBBPF_OPTS(bpf_uprobe_opts, prep_ret_uopts,
		    .func_name = "sqlite3_prepare_v2",
		    .retprobe = true,
		    .attach_mode = PROBE_ATTACH_MODE_LINK);
	if (prep_link)
		prep_ret_link = bpf_program__attach_uprobe_opts(
			skel->progs.handle_prepare_ret, pid, target_path, 0,
			&prep_ret_uopts);

	LIBBPF_OPTS(bpf_uprobe_opts, prep_v3_ret_uopts,
		    .func_name = "sqlite3_prepare_v3",
		    .retprobe = true,
		    .attach_mode = PROBE_ATTACH_MODE_LINK);
	if (prep_v3_link)
		prep_v3_ret_link = bpf_program__attach_uprobe_opts(
			skel->progs.handle_prepare_ret, pid, target_path, 0,
			&prep_v3_ret_uopts);

	if (!prep_link && !prep_v3_link) {
		fprintf(stderr,
			"note: no sqlite3_prepare_v2/v3 symbol to hook; SQL for statements "
			"with a NULL zSql won't be recovered (stripped static build).\n");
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
	bpf_link__destroy(prep_v3_ret_link);
	bpf_link__destroy(prep_ret_link);
	bpf_link__destroy(prep_v3_link);
	bpf_link__destroy(prep_link);
	bpf_link__destroy(ret_link);
	bpf_link__destroy(link);
	if (skel)
		sqlite_trace_bpf__destroy(skel);
	if (ndjson_out && ndjson_out != stdout)
		fclose(ndjson_out);
	unlink(merged_btf);
	return err < 0 ? -err : err;
}
