#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "sqlite_trace.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Minimal CO-RE views of SQLite's internal structs. Only the fields we read need
 * to be present; libbpf relocates their offsets at load time against the
 * version-matched BTF we pass as targ_btf, matching fields by NAME. Each struct
 * is marked preserve_access_index so every field access becomes a CO-RE
 * relocation rather than a hardcoded offset. Field names must match SQLite's. */
struct Pager {
	char *zFilename;
} __attribute__((preserve_access_index));

struct BtShared {
	struct Pager *pPager;
} __attribute__((preserve_access_index));

struct Btree {
	struct BtShared *pBt;
} __attribute__((preserve_access_index));

/* Db is the aDb[] element: { zDbSName, pBt, ... }. We read aDb[0] (the "main"
 * database) and follow its btree to the pager filename. */
struct Db {
	char *zDbSName;
	struct Btree *pBt;
} __attribute__((preserve_access_index));

struct sqlite3 {
	struct Db *aDb;
} __attribute__((preserve_access_index));

/* A bound parameter slot. In SQLite this struct is tagged `sqlite3_value` and
 * Mem is a typedef of it (src/vdbeInt.h: `typedef struct sqlite3_value Mem`),
 * so the CO-RE view MUST use the struct tag `sqlite3_value` — a view tagged
 * `Mem` finds only the typedef in the target BTF and the field relocation fails
 * with "<invalid CO-RE relocation> ... struct Mem.flags". We read only flags
 * (selects the type) and n (byte length for text/blob); their offsets are
 * relocated by name, so the omitted fields between them don't matter.
 * https://www.sqlite.org/draft/c3ref/value.html */
struct sqlite3_value {
	union {
		double r;	/* MEM_Real value */
		long long i;	/* MEM_Int value (i64) */
	} u;
	char *z;		/* string/blob payload pointer */
	int n;			/* byte length of string/blob value, excludes '\0' */
	unsigned short flags;	/* MEM_* type bits */
} __attribute__((preserve_access_index));

struct Vdbe {
	struct sqlite3 *db;
	char *zSql;
	unsigned int btreeMask;
	short nVar;			/* ynVar: number of entries in aVar[] (i16) */
	struct sqlite3_value *aVar;	/* bound parameter values, length nVar */
} __attribute__((preserve_access_index));

/* Mem.flags type bits (stable within a version; relocation not needed — these
 * are value tests, not field offsets). src/vdbeInt.h. */
#define MEM_Null 0x0001
#define MEM_Str  0x0002
#define MEM_Int  0x0004
#define MEM_Real 0x0008
#define MEM_Blob 0x0010

/* Hard cap on parameter slots summed per execution. Unlike the old #pragma
 * unroll loop (which forced a small compile-time bound because every iteration
 * was emitted inline), the scan now runs via bpf_loop(), whose body is verified
 * ONCE regardless of trip count — so this can be large enough to cover real
 * batch inserts (a 100-row × 11-col INSERT binds 1100+ params) without bloating
 * the program. Still bounded so a pathological nVar can't spin unbounded; capped
 * below SQLite's default SQLITE_MAX_VARIABLE_NUMBER (32766). nvar_scanned records
 * the actual count so any clamp is visible. */
#define MAX_VARS_SCAN 32768

/* Real sizeof(struct sqlite3_value) in the traced SQLite, supplied by the loader
 * at load time from the version-matched SQLite BTF. The truncated view above
 * gives the wrong (too-small) compile-time size, so aVar[i] can't be indexed
 * normally; we step the array by this many bytes per element instead. 0 means
 * the loader didn't set it, in which case the bound-byte scan is skipped. */
const volatile __u32 mem_stride = 0;

/* Set by the loader when --capture-values is passed: emit a bound_value record
 * per parameter alongside the size accounting. Off by default because the values
 * are application secrets (passwords, tokens, PII). */
const volatile __u8 capture_values = 0;

/* sqlite3_step return codes we care about (stable public ABI, never change).
 * https://www.sqlite.org/rescode.html */
#define SQLITE_ROW  100
#define SQLITE_DONE 101

/* Resolve the calling task's PID and TGID *as seen inside its own PID namespace*
 * — the numbers the application itself prints in its logs, which differ from the
 * host-global pid/tgid whenever the app runs in a container. The kernel helper
 * bpf_get_ns_current_pid_tgid() needs the target pidns's dev+inode up front; we
 * avoid that by reading the level-correct pid out of task_struct directly via
 * CO-RE, which works for any namespace depth.
 *
 * A task's struct pid records its number at every namespace level it's visible
 * in (numbers[level].nr). The deepest level (level == pid->level) is the
 * innermost namespace the task lives in — the container's view. We read the
 * thread pid for ns_pid and the thread-group leader's pid for ns_tgid.
 * https://github.com/torvalds/linux/blob/master/include/linux/pid.h */
static __always_inline __u32 ns_pid_of(struct pid *pid)
{
	if (!pid)
		return 0;
	unsigned int level = BPF_CORE_READ(pid, level);
	return BPF_CORE_READ(pid, numbers[level].nr);
}

static __always_inline __u64 task_ns_pid_tgid(struct task_struct *task)
{
	if (!task)
		return 0;
	/* thread_pid is this thread's struct pid; group_leader->thread_pid is the
	 * process's. Both are namespace-resolved by ns_pid_of. */
	struct pid *tpid = BPF_CORE_READ(task, thread_pid);
	struct task_struct *leader = BPF_CORE_READ(task, group_leader);
	struct pid *gpid = BPF_CORE_READ(leader, thread_pid);
	__u64 ns_pid = ns_pid_of(tpid);
	__u64 ns_tgid = ns_pid_of(gpid);
	return (ns_tgid << 32) | ns_pid;
}

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} rb SEC(".maps");

/* Context for the bound-parameter scan callback. bpf_loop() invokes the callback
 * with (index, ctx); we carry the array base, the per-element stride, the trip
 * bound, and the running totals. base is a user pointer into the traced process;
 * each element's flags/n are read with CO-RE user reads at base + index*stride. */
struct var_scan_ctx {
	char *base;		/* aVar, as a byte pointer for stride arithmetic */
	__u32 stride;		/* real sizeof(sqlite3_value) from the loader */
	__u32 nvar;		/* number of slots to sum */
	__u32 bound_bytes;	/* accumulated total */
	__u32 scanned;		/* slots actually visited */
	__u64 stmt_ptr;		/* for correlating emitted bound_value records */
	__u32 emitted;		/* bound_value records emitted (capped) */
};

/* Emit one captured parameter value into the ringbuf. Only called when
 * capture_values is set. Truncates text/blob to MAX_VAL_BYTES; carries scalars
 * exactly. Best-effort: a faulting payload read just yields len 0. */
static __always_inline void emit_bound_value(struct var_scan_ctx *c, __u32 idx,
					     struct sqlite3_value *m,
					     unsigned short flags, int n)
{
	struct bound_value *bv = bpf_ringbuf_reserve(&rb, sizeof(*bv), 0);
	if (!bv)
		return;
	bv->kind = REC_BOUND_VALUE;
	bv->stmt_ptr = c->stmt_ptr;
	bv->idx = idx;
	bv->full_len = 0;
	bv->len = 0;
	bv->truncated = 0;
	bv->scalar.i = 0;

	if (flags & MEM_Null) {
		bv->type = BOUND_NULL;
	} else if (flags & (MEM_Int | MEM_Real)) {
		/* The MemValue union is the FIRST member of Mem (offset 0), and both r
		 * and i sit at offset 0 of the union, so the scalar is simply the first
		 * 8 bytes of the element. Read them directly rather than via a CO-RE
		 * field path (struct.u.r) — the nested anonymous-union relocation
		 * "sqlite3_value.u.r" fails to resolve, and the offset is invariant (0)
		 * so no per-version relocation is needed here anyway. */
		__u64 raw = 0;
		bpf_probe_read_user(&raw, sizeof(raw), m);
		bv->scalar.i = (__s64)raw; /* same 8 bytes reinterpreted by the reader */
		bv->type = (flags & MEM_Int) ? BOUND_INT : BOUND_REAL;
	} else if (flags & (MEM_Str | MEM_Blob)) {
		bv->type = (flags & MEM_Str) ? BOUND_TEXT : BOUND_BLOB;
		__u32 full = n > 0 ? (__u32)n : 0;
		bv->full_len = full;
		__u32 take = full > MAX_VAL_BYTES ? MAX_VAL_BYTES : full;
		bv->truncated = full > take;
		const char *z = BPF_CORE_READ_USER(m, z);
		if (z && take) {
			/* clamp again right before the read so the verifier sees the
			 * copy size bounded by the destination buffer. */
			if (take > MAX_VAL_BYTES)
				take = MAX_VAL_BYTES;
			if (bpf_probe_read_user(bv->data, take, z) == 0)
				bv->len = take;
		}
	} else {
		bv->type = BOUND_UNKNOWN;
	}
	bpf_ringbuf_submit(bv, 0);
	c->emitted++;
}

/* Sum one parameter slot's byte size. Returns 0 to continue, 1 to stop the loop.
 * bpf_loop verifies this body ONCE, so the trip count (nvar, up to thousands for
 * a batch insert) costs nothing in program size. */
static __u64 var_scan_cb(__u32 i, void *vctx)
{
	struct var_scan_ctx *c = vctx;
	if (i >= c->nvar)
		return 1;	/* done */
	struct sqlite3_value *m = (struct sqlite3_value *)(c->base + (__u64)i * c->stride);
	unsigned short flags = BPF_CORE_READ_USER(m, flags);
	int n = BPF_CORE_READ_USER(m, n);
	__u32 sz = 0;
	if (flags & (MEM_Str | MEM_Blob))
		sz = n > 0 ? (__u32)n : 0;
	else if (flags & (MEM_Int | MEM_Real))
		sz = 8;
	/* MEM_Null and anything else contribute 0 */
	c->bound_bytes += sz;
	c->scanned = i + 1;

	if (capture_values && c->emitted < MAX_VALS_EMIT)
		emit_bound_value(c, i, m, flags, n);
	return 0;
}

/* User-stack storage. bpf_get_stackid() hashes the captured stack and stores its
 * frames here keyed by the returned id; userspace reads the frames back by id.
 * value_size is MAX_STACK_DEPTH * sizeof(__u64) — one return address per frame.
 * Sized generously since many distinct call-sites issue queries. */
struct {
	__uint(type, BPF_MAP_TYPE_STACK_TRACE);
	__uint(max_entries, 16384);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, MAX_STACK_DEPTH * sizeof(__u64));
} stackmap SEC(".maps");

/* Per-statement accumulator. A single SQL execution drives sqlite3_step in a
 * loop — once per returned row (SQLITE_ROW) then a final non-ROW return. We key
 * by the stmt pointer so concurrent statements don't collide, count the ROW
 * steps, and cache the SQL text + btreeMask captured at the first step. One
 * sql_event is emitted only when the loop terminates (non-ROW return), so a
 * query is reported once with its total row count instead of once per row. */
struct step_acc {
	__u32 rows;
	__u32 btreeMask;
	__u64 engine_ns;	/* sum of (return - entry) over all steps: in-engine
				 * time only, excluding application work between steps */
	__u64 start_boot_ns;	/* bpf_ktime_get_boot_ns() at the first step: the wall-
				 * clock instant the execution began. boot-based (not
				 * the monotonic engine_ns clock) so userspace can map it
				 * to CLOCK_REALTIME via the boot/real offset. */
	__u64 zsql_ptr;		/* raw stmt->zSql, captured for "(null)" diagnosis */
	__s32 read_ret;		/* bpf_probe_read_user_str return code */
	__u32 sql_state;	/* enum sql_state */
	__s32 stack_id;		/* user stack captured at the first step (call-site) */
	__u32 sql_bytes;	/* SQL text length, excludes NUL */
	__u32 bound_bytes;	/* summed byte size of bound params (see header) */
	__u32 nvar;		/* stmt->nVar */
	__u32 nvar_scanned;	/* slots actually summed (clamped by MAX_VARS_SCAN) */
	char sql[MAX_SQL];
	char db_path[MAX_DB_PATH]; /* target db file: db->aDb[0].pBt->pBt->pPager->zFilename */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);		/* stmt pointer */
	__type(value, struct step_acc);
} accs SEC(".maps");

/* step_acc is larger than the 512-byte BPF stack, so it can't be a local. This
 * single-slot per-CPU array is a zeroed template used to seed new hash entries
 * without ever placing a step_acc on the stack. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct step_acc);
} acc_zero SEC(".maps");

/* Correlate entry->return within one sqlite3_step call: the uretprobe can't see
 * the entry argument, so stash the stmt pointer AND the entry timestamp per
 * thread at entry and recover them at return. The timestamp lets the return
 * probe add just this step's duration (return - entry) to engine_ns, so time
 * the application spends between steps is never counted. Keyed by pid_tgid (one
 * in-flight step per thread). */
struct inflight_step {
	__u64 stmt;
	__u64 entry_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);		/* pid_tgid */
	__type(value, struct inflight_step);
} inflight SEC(".maps");

/* SQL text captured at sqlite3_prepare_v2 time, keyed by the prepared stmt
 * pointer. Recovers SQL for executions where stmt->zSql is NULL at step time —
 * statements prepared without SAVESQL, FTS5/trigger sub-statements, etc. The
 * stmt pointer is only known at prepare *return* (written to *ppStmt), so the
 * entry probe stashes (zSql, ppStmt) per-thread and the return probe resolves
 * the pointer and stores the text here. Entries are refreshed on every prepare;
 * a reused stmt pointer is always re-prepared before it is stepped, so the entry
 * is current by the time handle_step reads it. */
struct prepared_sql {
	char sql[MAX_SQL];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);		/* stmt pointer */
	__type(value, struct prepared_sql);
} prepared SEC(".maps");

/* Same oversized-value trick as acc_zero: a zeroed per-CPU template to seed
 * prepared entries without a prepared_sql on the BPF stack. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct prepared_sql);
} prepared_zero SEC(".maps");

/* Per-thread stash for in-flight sqlite3_prepare calls. The entry probe has zSql
 * and ppStmt but not the resulting stmt pointer, which is written to *ppStmt only
 * when the call returns. sqlite3_prepare RECURSES: compiling CREATE TABLE (and
 * any statement that triggers a schema load) prepares nested sqlite_master reads
 * on the SAME thread, before the outer prepare returns. A single per-thread slot
 * would be overwritten by the nested prepares, losing the outer statement's SQL.
 * So we keep a per-thread STACK: entry pushes, the LIFO return pops, naturally
 * pairing each return with its own entry. Depth 8 — schema-init nesting is 1-2
 * levels; trigger/vtab chains stay well under 8. Overflow just drops capture for
 * that (very deep) statement, never corrupts a sibling. */
#define PREP_STACK_DEPTH 8

struct inflight_prepare {
	__u64 zsql;		/* const char *zSql argument */
	__u64 ppstmt;		/* sqlite3_stmt **ppStmt argument */
};

struct prepare_stack {
	__u32 depth;		/* number of live entries; index of the next push */
	struct inflight_prepare frames[PREP_STACK_DEPTH];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);		/* pid_tgid */
	__type(value, struct prepare_stack);
} inflight_prepare SEC(".maps");

/* Zeroed template so a new per-thread stack is seeded without putting the
 * oversized prepare_stack on the BPF stack. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct prepare_stack);
} prepare_stack_zero SEC(".maps");

/* Push one in-flight prepare onto the calling thread's stack. Attached by symbol
 * name, so only dynamic / symbol-bearing builds get this — stripped static
 * embedders have no prepare symbol and no reliable way to locate the internal
 * chokepoint structurally, so their NULL-zSql statements stay unrecovered (see
 * handle_step / SQLSTATE_NULLPTR). https://www.sqlite.org/c3ref/prepare.html */
static __always_inline void stash_prepare(__u64 zSql, __u64 ppStmt)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct prepare_stack *st = bpf_map_lookup_elem(&inflight_prepare, &id);
	if (!st) {
		__u32 zero = 0;
		struct prepare_stack *tmpl =
			bpf_map_lookup_elem(&prepare_stack_zero, &zero);
		if (!tmpl)
			return;
		bpf_map_update_elem(&inflight_prepare, &id, tmpl, BPF_ANY);
		st = bpf_map_lookup_elem(&inflight_prepare, &id);
		if (!st)
			return;
	}
	__u32 d = st->depth;
	if (d >= PREP_STACK_DEPTH)	/* too deep: drop this frame, keep siblings */
		return;
	st->frames[d].zsql = zSql;
	st->frames[d].ppstmt = ppStmt;
	st->depth = d + 1;
}

/* sqlite3_prepare_v2(db, zSql, nByte, ppStmt, pzTail): ppStmt is arg4. */
SEC("uprobe")
int BPF_KPROBE(handle_prepare, void *db, const char *zSql, int nByte,
	       void *ppStmt)
{
	stash_prepare((__u64)zSql, (__u64)ppStmt);
	return 0;
}

/* sqlite3_prepare_v3(db, zSql, nByte, prepFlags, ppStmt, pzTail): the prepFlags
 * argument pushes ppStmt to arg5. This is the variant modern callers (incl. the
 * sqlite3 CLI) use, so without it DDL like CREATE TABLE is never captured. Both
 * variants feed the same inflight stack; the shared return probe pops it.
 * https://www.sqlite.org/c3ref/prepare.html */
SEC("uprobe")
int BPF_KPROBE(handle_prepare_v3, void *db, const char *zSql, int nByte,
	       unsigned int prepFlags, void *ppStmt)
{
	stash_prepare((__u64)zSql, (__u64)ppStmt);
	return 0;
}

SEC("uretprobe")
int BPF_KRETPROBE(handle_prepare_ret, int rc)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct prepare_stack *st = bpf_map_lookup_elem(&inflight_prepare, &id);
	if (!st || st->depth == 0)
		return 0;
	/* Pop: returns are LIFO with entries on one thread (it's a call stack), so
	 * the top frame is this call's own. */
	__u32 d = st->depth - 1;
	st->depth = d;
	if (d >= PREP_STACK_DEPTH)
		return 0;	/* unreachable; satisfies the verifier's bound check */
	__u64 zsql = st->frames[d].zsql;
	__u64 ppstmt = st->frames[d].ppstmt;

	/* A failed prepare or a NULL zSql/ppStmt has nothing usable to store. */
	if (rc != 0 || !zsql || !ppstmt)
		return 0;

	/* *ppStmt holds the prepared stmt pointer (the same value handle_step keys
	 * on). It lives in the traced process's memory: a user read. */
	__u64 stmt = 0;
	if (bpf_probe_read_user(&stmt, sizeof(stmt), (void *)ppstmt) != 0 || !stmt)
		return 0;

	__u32 zero = 0;
	struct prepared_sql *tmpl = bpf_map_lookup_elem(&prepared_zero, &zero);
	if (!tmpl)
		return 0;
	bpf_map_update_elem(&prepared, &stmt, tmpl, BPF_ANY);
	struct prepared_sql *ps = bpf_map_lookup_elem(&prepared, &stmt);
	if (!ps)
		return 0;
	bpf_probe_read_user_str(&ps->sql, sizeof(ps->sql), (void *)zsql);
	return 0;
}

/* Fill the application-context fields of an event from current task context.
 * Shared by every emit path (step flush, exec). */
static __always_inline void fill_app_context(struct sql_event *e)
{
	__u64 id = bpf_get_current_pid_tgid();
	e->tgid = id >> 32;
	e->pid = (__u32)id;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	__u64 uid_gid = bpf_get_current_uid_gid();
	e->uid = (__u32)uid_gid;
	e->gid = (__u32)(uid_gid >> 32);
	e->cgroup_id = bpf_get_current_cgroup_id();
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u64 ns_id = task_ns_pid_tgid(task);
	e->ns_pid = (__u32)ns_id;
	e->ns_tgid = (__u32)(ns_id >> 32);
}

/* CO-RE both pt_regs (from kernel half of the merged BTF) and Vdbe (from the
 * SQLite half). The loader passes a merged kernel+sqlite BTF as btf_custom_path,
 * so both relocations resolve. */
SEC("uprobe")
int BPF_KPROBE(handle_step, struct Vdbe *stmt)
{
	if (!stmt)
		return 0;

	__u64 id = bpf_get_current_pid_tgid();
	__u64 key = (__u64)stmt;

	/* Remember which stmt this thread's in-flight step is for, and when this
	 * step entered, so the return probe can add only this step's duration. */
	struct inflight_step ifs = {
		.stmt = key,
		.entry_ns = bpf_ktime_get_ns(),
	};
	bpf_map_update_elem(&inflight, &id, &ifs, BPF_ANY);

	/* First step of this execution: create the accumulator and capture the
	 * SQL text + btreeMask once. Subsequent steps reuse it. */
	if (!bpf_map_lookup_elem(&accs, &key)) {
		__u32 zero = 0;
		struct step_acc *tmpl = bpf_map_lookup_elem(&acc_zero, &zero);
		if (!tmpl)
			return 0;
		/* Seed a zeroed entry, then write fields through the in-map pointer so
		 * the oversized step_acc never lands on the stack. */
		bpf_map_update_elem(&accs, &key, tmpl, BPF_ANY);
		struct step_acc *acc = bpf_map_lookup_elem(&accs, &key);
		if (!acc)
			return 0;
		acc->rows = 0;
		acc->engine_ns = 0;
		/* When this execution started, in the boot clock. bpf_ktime_get_boot_ns
		 * counts wall-time across suspend (unlike bpf_ktime_get_ns), so adding it
		 * to the host's boot->realtime offset yields a true CLOCK_REALTIME instant.
		 * https://docs.ebpf.io/linux/helper-function/bpf_ktime_get_boot_ns/ */
		acc->start_boot_ns = bpf_ktime_get_boot_ns();

		/* Capture the application's user stack at the first step: this is the
		 * call-site that issued the query. BPF_F_USER_STACK walks the user (not
		 * kernel) frames; the entry probe is the right place because the app's
		 * frames calling into sqlite3_step are live on the stack now. Stored as
		 * an id; userspace reads the frames from the stackmap. A negative id
		 * (e.g. -EEXIST is non-negative reuse, but -EFAULT on a broken stack)
		 * is carried through so userspace can tell "no stack" from a real one. */
		acc->stack_id = bpf_get_stackid(ctx, &stackmap, BPF_F_USER_STACK);

		/* CO-RE read of stmt->zSql. Must use the _USER variant: stmt points
		 * into the traced process's user memory, so the field load needs
		 * bpf_probe_read_user (plain BPF_CORE_READ uses bpf_probe_read_kernel
		 * and would read garbage from a user pointer). The offset is still
		 * relocated per version against the merged BTF. */
		const char *zsql = BPF_CORE_READ_USER(stmt, zSql);
		acc->zsql_ptr = (__u64)zsql;
		if (!zsql) {
			/* stmt->zSql not retained for this statement (prepared without
			 * SAVESQL, or an internal sub-statement). Recover the text from the
			 * prepare hook if it captured this stmt pointer. */
			struct prepared_sql *ps = bpf_map_lookup_elem(&prepared, &key);
			if (ps) {
				bpf_probe_read_kernel(&acc->sql, sizeof(acc->sql), &ps->sql);
				acc->sql_state = SQLSTATE_FROM_PREPARE;
				acc->read_ret = 0;
			} else {
				acc->sql_state = SQLSTATE_NULLPTR;
				acc->read_ret = 0;
			}
		} else {
			long r = bpf_probe_read_user_str(&acc->sql, sizeof(acc->sql), zsql);
			acc->read_ret = (__s32)r;
			/* r < 0: read faulted. r >= 0: bytes copied incl. NUL; a non-NULL
			 * pointer to an empty string yields r == 1 and sql[0] == '\0'. */
			acc->sql_state = r < 0 ? SQLSTATE_READERR : SQLSTATE_OK;
		}

		/* SQL text byte length. bpf_probe_read_user_str returns bytes copied
		 * INCLUDING the NUL, so the text length is read_ret - 1. For the prepare-
		 * recovered path read_ret is 0 (we did a kernel copy, not a str read), so
		 * sql_bytes stays 0; the SQL text is still present in acc->sql. */
		acc->sql_bytes = acc->read_ret > 0 ? (__u32)(acc->read_ret - 1) : 0;

		/* Total bytes of ALL bound parameter values. The real bound is the live
		 * stmt->nVar (exact slot count for this statement); MAX_VARS_SCAN is only
		 * a backstop against a garbage nVar. bpf_loop runs var_scan_cb up to that
		 * many times with its body verified once, so even a 1000+-parameter batch
		 * insert is summed in full without unrolling. nvar_scanned == nvar on the
		 * normal path; a smaller value (only on the backstop clamp) flags a partial
		 * sum. https://docs.kernel.org/bpf/bpf_iterators.html */
		short nvar = BPF_CORE_READ_USER(stmt, nVar);
		struct sqlite3_value *aVar = BPF_CORE_READ_USER(stmt, aVar);
		acc->nvar = nvar > 0 ? (__u32)nvar : 0;
		acc->bound_bytes = 0;
		acc->nvar_scanned = 0;
		if (aVar && nvar > 0 && mem_stride) {
			__u32 trips = acc->nvar;
			if (trips > MAX_VARS_SCAN)
				trips = MAX_VARS_SCAN;
			struct var_scan_ctx vc = {
				.base = (char *)aVar,
				.stride = mem_stride,
				.nvar = trips,
				.bound_bytes = 0,
				.scanned = 0,
				.stmt_ptr = key,
				.emitted = 0,
			};
			bpf_loop(trips, var_scan_cb, &vc, 0);
			acc->bound_bytes = vc.bound_bytes;
			acc->nvar_scanned = vc.scanned;
		}

		/* btreeMask genuinely moved between versions (3.40: byte 200, 3.46:
		 * byte 204), so it's a discriminator: with the matching BTF the
		 * relocated offset reads the real bitmask; with the wrong BTF it reads
		 * 4 bytes from the neighbouring field. Proves CO-RE relocates per
		 * version. */
		acc->btreeMask = BPF_CORE_READ_USER(stmt, btreeMask);

		/* Target database file path. Walk the user-space chain
		 *   stmt->db->aDb[0].pBt->pBt->pPager->zFilename
		 * aDb[0] is the "main" database. BPF_CORE_READ_USER chains the
		 * dereferences with per-version relocated offsets. zFilename is a
		 * NUL-terminated path, or "" for in-memory/temp databases. Any broken
		 * link leaves db_path empty (it was zero-seeded from the template). */
		struct sqlite3 *db = BPF_CORE_READ_USER(stmt, db);
		if (db) {
			struct Db *aDb = BPF_CORE_READ_USER(db, aDb);
			if (aDb) {
				/* aDb is an array; aDb[0] is the first element, so the Btree
				 * pointer is read from the base element directly. */
				struct Btree *bt = BPF_CORE_READ_USER(aDb, pBt);
				const char *zf = NULL;
				if (bt)
					zf = BPF_CORE_READ_USER(bt, pBt, pPager, zFilename);
				if (zf)
					bpf_probe_read_user_str(&acc->db_path,
								sizeof(acc->db_path), zf);
			}
		}
	}

	return 0;
}

/* Return probe: classify this step by its return code and either count a row or
 * flush the completed execution as a single event. */
SEC("uretprobe")
int BPF_KRETPROBE(handle_step_ret, int rc)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct inflight_step *ifs = bpf_map_lookup_elem(&inflight, &id);
	if (!ifs)
		return 0;
	__u64 key = ifs->stmt;
	__u64 entry_ns = ifs->entry_ns;
	bpf_map_delete_elem(&inflight, &id);

	struct step_acc *acc = bpf_map_lookup_elem(&accs, &key);
	if (!acc)
		return 0;

	/* Add only this step's in-engine duration; the time the application spent
	 * between this return and the next entry is never included. */
	acc->engine_ns += bpf_ktime_get_ns() - entry_ns;

	if (rc == SQLITE_ROW) {
		acc->rows++;
		return 0;
	}

	/* Non-ROW return ends the loop (SQLITE_DONE, or an error/misuse code):
	 * emit one event for the whole execution, then drop the accumulator so a
	 * re-step of the same stmt starts a fresh count. */
	struct sql_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (e) {
		e->kind = REC_EVENT;
		/* Application-context (pid/comm/uid/cgroup/ns), resolved from current
		 * task context at flush; shared with the exec emit path. */
		fill_app_context(e);
		e->rows = acc->rows;
		e->rc = rc;
		e->btreeMask = acc->btreeMask;
		e->ns = acc->engine_ns;
		e->start_boot_ns = acc->start_boot_ns;
		e->stmt_ptr = key;
		e->zsql_ptr = acc->zsql_ptr;
		e->read_ret = acc->read_ret;
		e->sql_state = acc->sql_state;
		e->stack_id = acc->stack_id;
		e->sql_bytes = acc->sql_bytes;
		e->bound_bytes = acc->bound_bytes;
		e->nvar = acc->nvar;
		e->nvar_scanned = acc->nvar_scanned;
		/* acc lives in map (kernel) memory; copy the SQL into the ringbuf
		 * reservation with a fixed-size kernel read (builtin memcpy of this
		 * size isn't supported by the BPF backend). */
		bpf_probe_read_kernel(&e->sql, sizeof(e->sql), &acc->sql);
		bpf_probe_read_kernel(&e->db_path, sizeof(e->db_path), &acc->db_path);
		bpf_ringbuf_submit(e, 0);
	}

	bpf_map_delete_elem(&accs, &key);
	return 0;
}
