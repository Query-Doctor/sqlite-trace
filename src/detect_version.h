#ifndef DETECT_VERSION_H
#define DETECT_VERSION_H

/* How SQLite is built into the target, which decides whether (and how) a uprobe
 * on sqlite3_step can attach:
 *   SQLITE_FLAVOR_NONE     no SQLite found at all (not a target)
 *   SQLITE_FLAVOR_C        real C SQLite -- a dynamic libsqlite3.so, a vendored
 *                          amalgamation (fossil), or a cgo/Rust binary linking
 *                          the C library (mattn/go-sqlite3, rusqlite). The
 *                          opcode interpreter's error strings are referenced
 *                          from machine code, sqlite3_step is a normal C
 *                          function, and the C-amalgamation BTF describes Vdbe.
 *                          THIS is the hookable case.
 *   SQLITE_FLAVOR_MODERNC  modernc.org/sqlite, the pure-Go transpilation. The
 *                          SQLite source strings (incl. SOURCE_ID) are present
 *                          as data, but there is no C sqlite3_step function: the
 *                          transpiled code is Go with Go calling conventions and
 *                          a Go-side Vdbe layout. The C uprobe backend cannot
 *                          hook it; reported so the tool refuses cleanly instead
 *                          of attaching to a wrong offset. */
enum sqlite_flavor {
	SQLITE_FLAVOR_NONE = 0,
	SQLITE_FLAVOR_C,
	SQLITE_FLAVOR_MODERNC,
};

struct sqlite_version {
	int number;            /* e.g. 3046001, -1 if unknown */
	char triple[16];       /* "3.46.1" */
	char source_id[96];    /* "2024-08-13 09:16:08 <64-hex>" (full source id) or "" */
	unsigned long step_offset; /* file offset of sqlite3_step for a stripped
				    * static build, from the build DB; 0 if the
				    * symbol is present or the build is unknown */
	enum sqlite_flavor flavor; /* how SQLite is linked; gates hookability */
	int approx_btf;            /* 1 if `number` came from the nearest-date
				    * fallback (a trunk/prerelease snapshot whose
				    * SOURCE_ID date isn't an official release), so
				    * the selected BTF is the closest release, not an
				    * exact match. 0 for an exact identification. */
};

const char *sqlite_flavor_name(enum sqlite_flavor f);

/* Detect the SQLite version embedded in an ELF file (a libsqlite3.so or a
 * statically-linked binary). Tiers: exported sqlite3_version symbol, then a
 * SOURCE_ID scan of read-only data, then resolving that SOURCE_ID's date to a
 * version number via the build manifest. `manifest` is the path to
 * sqlite-sources.tsv (the "<date> <hash>\t<number>" table emitted alongside the
 * BTF blobs); pass NULL to skip the manifest tier (number stays unknown for a
 * stripped binary that has only a SOURCE_ID). Returns 0 on success. */
int detect_sqlite_version(const char *path, const char *manifest,
                          struct sqlite_version *v);

#endif /* DETECT_VERSION_H */
