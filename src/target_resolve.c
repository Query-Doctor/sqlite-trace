#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <gelf.h>
#include "target_resolve.h"

/* Find the file carrying SQLite code for a running PID:
 *  - dynamic linking: the mapped libsqlite3.so path
 *  - static linking : no libsqlite3.so mapped, so the executable itself
 * Returns 0 and fills out[] on success. */
int resolve_sqlite_file(int pid, char *out, size_t out_sz)
{
	char maps[64];
	snprintf(maps, sizeof(maps), "/proc/%d/maps", pid);
	FILE *f = fopen(maps, "r");
	if (!f)
		return -1;

	char line[4096];
	char found[4096] = "";
	while (fgets(line, sizeof(line), f)) {
		/* a mapped file path is the last field, starting with '/' */
		char *slash = strchr(line, '/');
		if (!slash)
			continue;
		/* Match the libsqlite3 shared object by basename. Real installs use
		 * libsqlite3.so.0 / .so.0.8.6; match the "libsqlite3" stem so any
		 * soname variant (and test fixtures like libsqlite3-3400000.so) hit. */
		const char *base = strrchr(slash, '/');
		base = base ? base + 1 : slash;
		if (strncmp(base, "libsqlite3", 10) == 0) {
			/* trim trailing newline */
			size_t n = strcspn(slash, "\n");
			slash[n] = '\0';
			strncpy(found, slash, sizeof(found) - 1);
			break;
		}
	}
	fclose(f);

	if (found[0]) {
		strncpy(out, found, out_sz - 1);
		out[out_sz - 1] = '\0';
		return 0;
	}

	/* No libsqlite3.so mapped -> statically linked; use the executable. */
	char exe[64];
	snprintf(exe, sizeof(exe), "/proc/%d/exe", pid);
	ssize_t r = readlink(exe, out, out_sz - 1);
	if (r < 0)
		return -1;
	out[r] = '\0';
	return 0;
}

/* Resolve a soname (e.g. "libsqlite3.so.0") to an absolute path via the dynamic
 * linker's own cache, queried through `ldconfig -p`. Using ldconfig keeps us
 * faithful to what ld.so would load at runtime without reparsing the binary
 * ld.so.cache format ourselves. Returns 0 and fills out[] on the first match. */
static int resolve_soname(const char *soname, char *out, size_t out_sz)
{
	FILE *p = popen("ldconfig -p 2>/dev/null", "r");
	if (!p)
		return -1;

	char line[4096];
	int found = -1;
	while (fgets(line, sizeof(line), p)) {
		/* lines look like:  "\tlibsqlite3.so.0 (libc6,AArch64) => /lib/.../libsqlite3.so.0" */
		char *name = line;
		while (*name == ' ' || *name == '\t')
			name++;
		if (strncmp(name, soname, strlen(soname)) != 0)
			continue;
		/* the name must be terminated by space (not a longer soname) */
		char *after = name + strlen(soname);
		if (*after != ' ' && *after != '\t')
			continue;
		char *arrow = strstr(line, "=> ");
		if (!arrow)
			continue;
		char *path = arrow + 3;
		size_t n = strcspn(path, "\n");
		path[n] = '\0';
		strncpy(out, path, out_sz - 1);
		out[out_sz - 1] = '\0';
		found = 0;
		break;
	}
	pclose(p);
	return found;
}

/* If `path` is an ELF that imports SQLite from a shared object (it lists a
 * libsqlite3 soname in DT_NEEDED) rather than carrying the code itself, resolve
 * that soname to the actual libsqlite3.so path. This lets `--lib <program>`
 * accept a dynamically-linked consumer (e.g. newsboat) and follow it to the
 * library where sqlite3_step is actually defined. Returns 0 and fills out[] when
 * a libsqlite3 dependency is found and resolved; -1 when there is none (the
 * caller should keep using `path` as-is). */
int resolve_dynamic_libsqlite(const char *path, char *out, size_t out_sz)
{
	if (elf_version(EV_CURRENT) == EV_NONE)
		return -1;
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	Elf *elf = elf_begin(fd, ELF_C_READ, NULL);
	if (!elf) {
		close(fd);
		return -1;
	}

	char soname[256] = "";
	Elf_Scn *scn = NULL;
	while (!soname[0] && (scn = elf_nextscn(elf, scn)) != NULL) {
		GElf_Shdr sh;
		if (gelf_getshdr(scn, &sh) == NULL || sh.sh_type != SHT_DYNAMIC)
			continue;
		Elf_Data *data = elf_getdata(scn, NULL);
		if (!data)
			continue;
		int n = sh.sh_entsize ? (int)(sh.sh_size / sh.sh_entsize) : 0;
		for (int i = 0; i < n; i++) {
			GElf_Dyn dyn;
			if (gelf_getdyn(data, i, &dyn) == NULL)
				continue;
			if (dyn.d_tag != DT_NEEDED)
				continue;
			const char *dep = elf_strptr(elf, sh.sh_link, dyn.d_un.d_val);
			if (dep && strncmp(dep, "libsqlite3", 10) == 0) {
				strncpy(soname, dep, sizeof(soname) - 1);
				soname[sizeof(soname) - 1] = '\0';
				break;
			}
		}
	}

	elf_end(elf);
	close(fd);

	if (!soname[0])
		return -1;
	return resolve_soname(soname, out, out_sz);
}
