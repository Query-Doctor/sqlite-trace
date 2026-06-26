#ifndef BTF_MERGE_H
#define BTF_MERGE_H

#include <stddef.h>

/* Merge vmlinux BTF with a SQLite BTF blob into a temp file returned in out_path
 * (caller unlinks). 0 on success. */
int merge_btf_with_kernel(const char *sqlite_btf_path, char *out_path, size_t out_path_sz);

#endif /* BTF_MERGE_H */
