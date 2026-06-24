#ifndef TARGET_RESOLVE_H
#define TARGET_RESOLVE_H

#include <stddef.h>

/* Resolve the ELF file carrying SQLite code for a running PID (the mapped
 * libsqlite3.so, or the executable if statically linked). 0 on success. */
int resolve_sqlite_file(int pid, char *out, size_t out_sz);

#endif /* TARGET_RESOLVE_H */
