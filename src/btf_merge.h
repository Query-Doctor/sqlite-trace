#ifndef BTF_MERGE_H
#define BTF_MERGE_H

#include <stddef.h>

/* Merge the running kernel's vmlinux BTF with a SQLite BTF blob, writing the
 * result to a temp file whose path is returned in out_path (caller unlinks).
 * 0 on success. */
int merge_btf_with_kernel(const char *sqlite_btf_path, char *out_path, size_t out_path_sz);

#endif /* BTF_MERGE_H */
