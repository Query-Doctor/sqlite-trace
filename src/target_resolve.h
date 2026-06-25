#ifndef TARGET_RESOLVE_H
#define TARGET_RESOLVE_H

#include <stddef.h>

/* Resolve the ELF file carrying SQLite code for a running PID (the mapped
 * libsqlite3.so, or the executable if statically linked). 0 on success. */
int resolve_sqlite_file(int pid, char *out, size_t out_sz);

/* If `path` is a binary that dynamically links SQLite (a libsqlite3 soname in
 * DT_NEEDED) rather than embedding it, resolve that soname to the actual
 * libsqlite3.so path via the ld.so cache. 0 on success; -1 when `path` has no
 * libsqlite3 dependency (caller keeps using `path`). */
int resolve_dynamic_libsqlite(const char *path, char *out, size_t out_sz);

#endif /* TARGET_RESOLVE_H */
