#ifndef DETECT_VERSION_H
#define DETECT_VERSION_H

struct sqlite_version {
	int number;            /* e.g. 3046001, -1 if unknown */
	char triple[16];       /* "3.46.1" */
	char source_id[64];    /* "2024-08-13 09:16:08 c9c2..." or "" */
};

/* Detect the SQLite version embedded in an ELF file (a libsqlite3.so or a
 * statically-linked binary). Two-tier: exported sqlite3_version symbol first,
 * then a SOURCE_ID scan of read-only data. Returns 0 on success. */
int detect_sqlite_version(const char *path, struct sqlite_version *v);

#endif /* DETECT_VERSION_H */
