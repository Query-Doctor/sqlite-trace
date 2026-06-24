#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <bpf/btf.h>

/* Merge the running kernel's vmlinux BTF with a SQLite BTF blob into one
 * self-contained BTF file, so it can be passed to libbpf as a single
 * btf_custom_path that satisfies BOTH pt_regs (kernel) and Vdbe (sqlite)
 * CO-RE relocations.
 *
 * usage: merge_btf <sqlite.btf> <out.btf> */
int main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "usage: %s <sqlite.btf> <out.btf>\n", argv[0]);
		return 2;
	}
	const char *sqlite_path = argv[1];
	const char *out_path = argv[2];

	struct btf *base = btf__load_vmlinux_btf();
	if (!base) {
		fprintf(stderr, "load vmlinux btf: %s\n", strerror(errno));
		return 1;
	}

	struct btf *sqlite = btf__parse_raw(sqlite_path);
	if (!sqlite) {
		fprintf(stderr, "parse %s: %s\n", sqlite_path, strerror(errno));
		btf__free(base);
		return 1;
	}

	int first = btf__add_btf(base, sqlite);
	if (first < 0) {
		fprintf(stderr, "add_btf: %s\n", strerror(-first));
		btf__free(sqlite);
		btf__free(base);
		return 1;
	}

	/* Dedup so the merged blob doesn't carry two copies of common types
	 * (char, etc.) that exist in both inputs. */
	struct btf_dedup_opts dopts = { .sz = sizeof(dopts) };
	int err = btf__dedup(base, &dopts);
	if (err) {
		fprintf(stderr, "dedup: %s (continuing without dedup)\n",
			strerror(-err));
		/* non-fatal: a non-deduped blob still works, just larger */
	}

	__u32 size;
	const void *data = btf__raw_data(base, &size);
	if (!data) {
		fprintf(stderr, "raw_data failed\n");
		btf__free(sqlite);
		btf__free(base);
		return 1;
	}

	FILE *f = fopen(out_path, "wb");
	if (!f) {
		fprintf(stderr, "open %s: %s\n", out_path, strerror(errno));
		btf__free(sqlite);
		btf__free(base);
		return 1;
	}
	if (fwrite(data, 1, size, f) != size) {
		fprintf(stderr, "write failed\n");
		fclose(f);
		btf__free(sqlite);
		btf__free(base);
		return 1;
	}
	fclose(f);

	printf("merged: kernel vmlinux + %s -> %s (%u bytes, first sqlite id=%d)\n",
	       sqlite_path, out_path, size, first);

	btf__free(sqlite);
	btf__free(base);
	return 0;
}
