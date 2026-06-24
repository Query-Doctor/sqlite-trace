#include "btf_merge.h"
#include <bpf/btf.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Build a BTF that combines the running kernel's vmlinux BTF with a SQLite BTF
 * blob (so one CO-RE target BTF satisfies both pt_regs and Vdbe relocations)
 * and write it to a temp file. libbpf's btf_custom_path takes a path, so we
 * materialise the merged blob; the path is returned in out_path. The merge runs
 * against THIS machine's kernel BTF, which is why it must run on the target
 * host. Caller should unlink(out_path) when done. 0 on success. */
int merge_btf_with_kernel(const char *sqlite_btf_path, char *out_path,
                          size_t out_path_sz) {
  struct btf *base = btf__load_vmlinux_btf();
  if (!base) {
    fprintf(stderr, "load vmlinux btf: %s\n", strerror(errno));
    return -1;
  }

  struct btf *sqlite = btf__parse_raw(sqlite_btf_path);
  if (!sqlite) {
    fprintf(stderr, "parse %s: %s\n", sqlite_btf_path, strerror(errno));
    btf__free(base);
    return -1;
  }

  int first = btf__add_btf(base, sqlite);
  if (first < 0) {
    fprintf(stderr, "add_btf: %s\n", strerror(-first));
    btf__free(sqlite);
    btf__free(base);
    return -1;
  }

  struct btf_dedup_opts dopts = {.sz = sizeof(dopts)};
  btf__dedup(base, &dopts); /* non-fatal if it fails; just larger */

  unsigned int size;
  const void *data = btf__raw_data(base, &size);
  if (!data) {
    btf__free(sqlite);
    btf__free(base);
    return -1;
  }

  snprintf(out_path, out_path_sz, "/tmp/sqlite-trace-btf-%d.btf", getpid());
  FILE *f = fopen(out_path, "wb");
  int rc = -1;
  if (f) {
    if (fwrite(data, 1, size, f) == size)
      rc = 0;
    fclose(f);
  }

  btf__free(sqlite);
  btf__free(base);
  return rc;
}
