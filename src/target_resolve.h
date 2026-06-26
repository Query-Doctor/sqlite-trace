#ifndef TARGET_RESOLVE_H
#define TARGET_RESOLVE_H

#include <stddef.h>

/* ELF file carrying SQLite code for a PID (mapped libsqlite3.so, or the
 * executable if statically linked). 0 on success. */
int resolve_sqlite_file(int pid, char *out, size_t out_sz);

/* If `path` dynamically links SQLite (libsqlite3 soname in DT_NEEDED), resolve it
 * to the libsqlite3.so path via the ld.so cache. 0 on success; -1 when there's
 * no libsqlite3 dependency (caller keeps using `path`). */
int resolve_dynamic_libsqlite(const char *path, char *out, size_t out_sz);

#endif /* TARGET_RESOLVE_H */
