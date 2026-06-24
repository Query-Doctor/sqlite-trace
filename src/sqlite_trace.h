#ifndef SQLITE_TRACE_H
#define SQLITE_TRACE_H

/* Shared between the BPF program (sqlite_trace.bpf.c) and the userspace loader
 * (sqlite_trace.c). The BPF side writes struct sql_event into the ring buffer
 * and the loader reads it back, so the layout MUST be identical on both sides
 * — that's the whole reason this lives in one header. __u32 is provided by
 * vmlinux.h on the BPF side and by <linux/types.h> on the userspace side. */

#define MAX_SQL 4096

/* Max user-stack frames the stackmap retains per captured stack. The event only
 * carries the stack id (stack_id below); userspace looks the frames up in the
 * stackmap on demand, so this bounds the kernel-side stackmap value, not the
 * event size. */
#define MAX_STACK_DEPTH 32

/* Why sql[] is empty, captured at the first step so a "(null)" line can be
 * diagnosed without guessing:
 *   SQLSTATE_OK       zSql was non-NULL and the string read succeeded
 *   SQLSTATE_NULLPTR  stmt->zSql itself was NULL (not retained for this stmt)
 *   SQLSTATE_READERR  zSql was non-NULL but bpf_probe_read_user_str failed */
enum sql_state {
	SQLSTATE_OK = 0,
	SQLSTATE_NULLPTR = 1,
	SQLSTATE_READERR = 2,
};

struct sql_event {
	__u32 pid;
	__u32 tgid;
	__u32 btreeMask;
	__u32 rows;	/* SQLITE_ROW steps observed for this execution */
	__s32 rc;	/* terminal sqlite3_step return code (SQLITE_DONE/error) */
	__u64 ns;	/* wall time from first step entry to terminal return */
	__u64 stmt_ptr;	/* the sqlite3_stmt (Vdbe) pointer, for diagnosis */
	__u64 zsql_ptr;	/* raw stmt->zSql pointer value, for diagnosis */
	__s32 read_ret;	/* bpf_probe_read_user_str return (bytes, or <0 errno) */
	__u32 sql_state;	/* enum sql_state */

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
};

#endif /* SQLITE_TRACE_H */
