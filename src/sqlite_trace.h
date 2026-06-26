#ifndef SQLITE_TRACE_H
#define SQLITE_TRACE_H

/* Shared by the BPF program and the userspace loader; layout MUST be identical on both sides. */

#define MAX_SQL 4096

/* First field of every record is a `kind` discriminator so userspace can demux the shared ringbuf. */
enum rec_kind {
	REC_EVENT = 0,
	REC_BOUND_VALUE = 1,
};

/* Per-value text/blob payload cap, and max values emitted per statement, to bound ringbuf pressure. */
#define MAX_VAL_BYTES 64
#define MAX_VALS_EMIT 256

enum bound_type {
	BOUND_NULL = 0,
	BOUND_INT = 1,
	BOUND_REAL = 2,
	BOUND_TEXT = 3,
	BOUND_BLOB = 4,
	BOUND_UNKNOWN = 5,
};

/* One captured bound parameter; correlate to a sql_event by stmt_ptr. */
struct bound_value {
	__u32 kind;
	__u64 stmt_ptr;
	__u32 idx;
	__u32 type;
	__u32 full_len;	  /* true byte length before truncation */
	__u32 len;	  /* bytes present in data[] */
	__u32 truncated;
	union {
		__s64 i;
		double r;
	} scalar;
	char data[MAX_VAL_BYTES];
};

#define MAX_DB_PATH 512

#define MAX_STACK_DEPTH 32

/* Why sql[] is empty, captured at the first step:
 *   SQLSTATE_OK            string read succeeded
 *   SQLSTATE_NULLPTR       stmt->zSql was NULL
 *   SQLSTATE_READERR       read of a non-NULL zSql failed
 *   SQLSTATE_FROM_PREPARE  recovered from the sqlite3_prepare_v2 hook */
enum sql_state {
	SQLSTATE_OK = 0,
	SQLSTATE_NULLPTR = 1,
	SQLSTATE_READERR = 2,
	SQLSTATE_FROM_PREPARE = 3,
};

struct sql_event {
	__u32 kind;
	__u32 pid;
	__u32 tgid;
	__u32 btreeMask;
	__u32 rows;	/* SQLITE_ROW steps observed */
	__s32 rc;	/* terminal sqlite3_step return code */
	__u64 ns;	/* first step entry to terminal return */
	__u64 start_boot_ns;	/* boot-clock time of first step; 0 means unavailable */
	__u64 stmt_ptr;
	__u64 zsql_ptr;
	__s32 read_ret;	/* bpf_probe_read_user_str return */
	__u32 sql_state;

	/* nvar_scanned == nvar unless clamped by MAX_VARS_SCAN. */
	__u32 sql_bytes;
	__u32 bound_bytes;
	__u32 nvar;
	__u32 nvar_scanned;

	__u32 uid;
	__u32 gid;
	__u64 cgroup_id;	/* container/pod key */
	__u32 ns_pid;		/* PID inside the pid namespace */
	__u32 ns_tgid;
	__s32 stack_id;		/* index into the stackmap, or <0 on err */

	char comm[16];
	char sql[MAX_SQL];
	char db_path[MAX_DB_PATH];	/* "" if in-memory/temp */
};

#endif /* SQLITE_TRACE_H */
