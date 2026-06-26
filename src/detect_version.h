#ifndef DETECT_VERSION_H
#define DETECT_VERSION_H

/* How SQLite is built into the target, gating uprobe attach. Only SQLITE_FLAVOR_C
 * (dynamic .so, vendored amalgamation, or cgo/Rust linking the C lib) is hookable.
 * SQLITE_FLAVOR_MODERNC is pure-Go: SOURCE_ID strings exist but there's no C
 * sqlite3_step, so it's reported to refuse cleanly rather than hit a wrong offset. */
enum sqlite_flavor {
	SQLITE_FLAVOR_NONE = 0,
	SQLITE_FLAVOR_C,
	SQLITE_FLAVOR_MODERNC,
};

struct sqlite_version {
	int number;            /* e.g. 3046001, -1 if unknown */
	char triple[16];
	char source_id[96];    /* "2024-08-13 09:16:08 <64-hex>" or "" */
	unsigned long step_offset; /* file offset of sqlite3_step for a stripped static
				    * build; 0 if the symbol is present or build unknown */
	enum sqlite_flavor flavor;
	int approx_btf;            /* 1 if `number` came from the nearest-date fallback
				    * (trunk/prerelease snapshot), so the BTF is the
				    * closest release, not an exact match */
};

const char *sqlite_flavor_name(enum sqlite_flavor f);

/* Detect the SQLite version in an ELF file. Tiers: exported sqlite3_version
 * symbol, SOURCE_ID scan of rodata, then resolving that SOURCE_ID's date via the
 * manifest. `manifest` is sqlite-sources.tsv ("<date> <hash>\t<number>"); NULL
 * skips the manifest tier (number stays unknown for a stripped SOURCE_ID-only
 * binary). Returns 0 on success. */
int detect_sqlite_version(const char *path, const char *manifest,
                          struct sqlite_version *v);

#endif /* DETECT_VERSION_H */
