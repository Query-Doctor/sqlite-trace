#ifndef SQLITE_TRACE_H
#define SQLITE_TRACE_H

/* Shared between the BPF program (sqlite_trace.bpf.c) and the userspace loader
 * (sqlite_trace.c). The BPF side writes struct sql_event into the ring buffer
 * and the loader reads it back, so the layout MUST be identical on both sides
 * — that's the whole reason this lives in one header. __u32 is provided by
 * vmlinux.h on the BPF side and by <linux/types.h> on the userspace side. */

#define MAX_SQL 4096

/* Both record types share one ringbuf; the first field of each is a `kind`
 * discriminator so the single userspace callback can demux. EVENT is the
 * per-execution sql_event; BOUND_VALUE is one captured parameter. */
enum rec_kind {
	REC_EVENT = 0,
	REC_BOUND_VALUE = 1,
};

/* Bound-value capture (opt-in, --capture-values). Each captured parameter is
 * emitted as its OWN ringbuf record (struct bound_value) keyed by stmt_ptr, so
 * the fixed-size sql_event is unaffected and a statement with thousands of
 * parameters doesn't bloat one record. Text/blob payloads are truncated to
 * MAX_VAL_BYTES per value; at most MAX_VALS_EMIT values are emitted per
 * statement (a batch insert can bind thousands — we cap to keep ringbuf
 * pressure bounded and flag the cap to userspace). Scalars (int/real) are
 * carried exactly in the record's scalar field, not the byte buffer. */
#define MAX_VAL_BYTES 64
#define MAX_VALS_EMIT 256

/* bound_value.type — how to interpret the record. Mirrors the MEM_* class of the
 * slot, collapsed to the SQLite fundamental types. */
enum bound_type {
	BOUND_NULL = 0,
	BOUND_INT = 1,	  /* scalar.i is the i64 value */
	BOUND_REAL = 2,	  /* scalar.r is the double value */
	BOUND_TEXT = 3,	  /* data[0..len) is UTF-8 text (truncated to MAX_VAL_BYTES) */
	BOUND_BLOB = 4,	  /* data[0..len) is raw bytes (truncated) */
	BOUND_UNKNOWN = 5, /* flags matched none of the above */
};

/* One captured bound parameter. Emitted only when value capture is enabled.
 * Correlate to a sql_event by stmt_ptr; idx is the 0-based parameter position. */
struct bound_value {
	__u32 kind;	  /* REC_BOUND_VALUE */
	__u64 stmt_ptr;	  /* same Vdbe pointer as sql_event.stmt_ptr */
	__u32 idx;	  /* parameter index, 0-based */
	__u32 type;	  /* enum bound_type */
	__u32 full_len;	  /* true byte length of the value before truncation */
	__u32 len;	  /* bytes actually present in data[] (<= MAX_VAL_BYTES) */
	__u32 truncated;  /* 1 if full_len > len */
	union {
		__s64 i;  /* BOUND_INT */
		double r; /* BOUND_REAL */
	} scalar;
	char data[MAX_VAL_BYTES]; /* TEXT/BLOB payload; unused for scalars/null */
};

/* Target database file path (db->aDb[0].pBt->pBt->pPager->zFilename). Bounded by
 * PATH_MAX in practice; an empty string means an in-memory or temp database. */
#define MAX_DB_PATH 512

/* Max user-stack frames the stackmap retains per captured stack. The event only
 * carries the stack id (stack_id below); userspace looks the frames up in the
 * stackmap on demand, so this bounds the kernel-side stackmap value, not the
 * event size. */
#define MAX_STACK_DEPTH 32

/* Why sql[] is empty, captured at the first step so a "(null)" line can be
 * diagnosed without guessing:
 *   SQLSTATE_OK            zSql was non-NULL and the string read succeeded
 *   SQLSTATE_NULLPTR       stmt->zSql itself was NULL (not retained for this stmt)
 *   SQLSTATE_READERR       zSql was non-NULL but bpf_probe_read_user_str failed
 *   SQLSTATE_FROM_PREPARE  stmt->zSql was NULL, but the SQL was recovered from the
 *                          sqlite3_prepare_v2 hook (text captured at prepare time,
 *                          keyed by the returned stmt pointer) */
enum sql_state {
	SQLSTATE_OK = 0,
	SQLSTATE_NULLPTR = 1,
	SQLSTATE_READERR = 2,
	SQLSTATE_FROM_PREPARE = 3,
};

struct sql_event {
	__u32 kind;	/* REC_EVENT */
	__u32 pid;
	__u32 tgid;
	__u32 btreeMask;
	__u32 rows;	/* SQLITE_ROW steps observed for this execution */
	__s32 rc;	/* terminal sqlite3_step return code (SQLITE_DONE/error) */
	__u64 ns;	/* wall time from first step entry to terminal return */
	__u64 start_boot_ns;	/* bpf_ktime_get_boot_ns() at the first step: when this
				 * execution began, in the boot clock. Userspace adds the
				 * host's boot->CLOCK_REALTIME offset to get an absolute
				 * wall-clock timestamp; 0 means unavailable. */
	__u64 stmt_ptr;	/* the sqlite3_stmt (Vdbe) pointer, for diagnosis */
	__u64 zsql_ptr;	/* raw stmt->zSql pointer value, for diagnosis */
	__s32 read_ret;	/* bpf_probe_read_user_str return (bytes, or <0 errno) */
	__u32 sql_state;	/* enum sql_state */

	/* Input size of this execution, captured at the first step. sql_bytes is the
	 * SQL text length excluding the terminating NUL. bound_bytes is the summed
	 * byte size of every bound parameter value (stmt->aVar[0..nVar-1]): text/blob
	 * contribute their byte length, int/real 8 bytes each, NULL 0. nvar is the
	 * number of parameter slots; nvar_scanned is how many were actually summed
	 * (== nvar unless clamped by the verifier-bounded loop, MAX_VARS_SCAN). */
	__u32 sql_bytes;
	__u32 bound_bytes;
	__u32 nvar;
	__u32 nvar_scanned;

	/* Application-context fields, filled at flush time in the return probe.
	 * These identify *who* ran the query (OS user, container) and *where in
	 * the namespace* — enough to attribute a query to a process/container and,
	 * via stack_id, to the call-site in the application's code. */
	__u32 uid;		/* low 32 bits of bpf_get_current_uid_gid() */
	__u32 gid;		/* high 32 bits of the same */
	__u64 cgroup_id;	/* bpf_get_current_cgroup_id(): container/pod key */
	__u32 ns_pid;		/* PID as seen inside the pid namespace (app's view) */
	__u32 ns_tgid;		/* TGID as seen inside the pid namespace */
	__s32 stack_id;		/* bpf_get_stackid() into the stackmap, or <0 on err.
				 * Userspace reads the frames from the stackmap by
				 * this id; the event itself carries no addresses. */

	char comm[16];
	char sql[MAX_SQL];
	char db_path[MAX_DB_PATH];	/* target db file path, "" if in-memory/temp */
};

#endif /* SQLITE_TRACE_H */
