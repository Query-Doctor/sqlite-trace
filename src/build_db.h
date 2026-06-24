#ifndef BUILD_DB_H
#define BUILD_DB_H

/* A registry of known SQLite builds, keyed by the SOURCE_ID string baked into
 * every binary. Each entry records the version number (so the matching BTF blob
 * can be selected) and, for stripped statically-linked embedders that export no
 * sqlite3_step symbol, the file offset of sqlite3_step within that exact build.
 *
 * The SOURCE_ID alone does not encode the version triple, and downstream
 * embedders (fossil, language runtimes) frequently ship pre-release snapshots
 * whose source_id differs from the matching public release. So the mapping is a
 * table populated per build that is precompiled/profiled ahead of time, not a
 * formula. step_offset is 0 when the build exports the symbol (dynamic
 * libsqlite3) and the offset is unnecessary. */
struct build_entry {
	const char *source_id;	/* full "YYYY-MM-DD HH:MM:SS <40-hex>" */
	int number;		/* SQLITE_VERSION_NUMBER, e.g. 3500000 */
	unsigned long step_offset;	/* file offset of sqlite3_step, 0 if unknown/symbol present */
};

/* Look up a build by its SOURCE_ID. Returns the entry or NULL if unknown. */
const struct build_entry *build_db_lookup(const char *source_id);

#endif /* BUILD_DB_H */
