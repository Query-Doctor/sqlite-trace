#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <fcntl.h>
#include <limits.h>
#include <gelf.h>
#include "target_resolve.h"

/* Case-insensitive substring search; <strings.h> has no strcasestr on every
 * libc, so spell it out. Returns nonzero if `needle` occurs in `hay`. */
static int icontains(const char *hay, const char *needle)
{
	size_t nl = strlen(needle);
	for (; *hay; hay++)
		if (strncasecmp(hay, needle, nl) == 0)
			return 1;
	return 0;
}

/* File carrying SQLite code for a PID: the mapped libsqlite3.so, or the
 * executable itself if statically linked. 0 on success. */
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
		char *slash = strchr(line, '/');
		if (!slash)
			continue;
		/* match any basename CONTAINING "sqlite3" so soname variants
		 * (.so.0, .so.0.8.6, fixtures like libsqlite3-3400000.so) and
		 * prefixed sonames (libe_sqlite3.so from SQLitePCLRaw) all hit */
		const char *base = strrchr(slash, '/');
		base = base ? base + 1 : slash;
		if (icontains(base, "sqlite3")) {
			size_t n = strcspn(slash, "\n");
			slash[n] = '\0';
			strncpy(found, slash, sizeof(found) - 1);
			break;
		}
	}
	fclose(f);

	/* The map path is the target's own view of its filesystem; for a process in
	 * another mount namespace (a container) it is not openable from here. Reach
	 * it through /proc/<pid>/root, which the kernel resolves into that namespace.
	 * For a host process /proc/<pid>/root is just "/", so the path is unchanged. */
	if (found[0]) {
		int n = snprintf(out, out_sz, "/proc/%d/root%s", pid, found);
		return (n < 0 || (size_t)n >= out_sz) ? -1 : 0;
	}

	/* no SQLite library mapped -> statically linked; use the executable. Hand
	 * back the /proc/<pid>/exe symlink path itself rather than its readlink
	 * target: opening the magic symlink resolves to the real inode regardless of
	 * mount namespace (a container's /app/foo target string would not open from
	 * here), and also works when the file was replaced or deleted. Confirm the
	 * link resolves first so a bad PID still errors. */
	char exe[64];
	int n = snprintf(exe, sizeof(exe), "/proc/%d/exe", pid);
	if (n < 0 || (size_t)n >= sizeof(exe))
		return -1;
	char tmp[PATH_MAX];
	if (readlink(exe, tmp, sizeof(tmp) - 1) < 0)
		return -1;
	if ((size_t)snprintf(out, out_sz, "%s", exe) >= out_sz)
		return -1;
	return 0;
}

/* Resolve a soname to an absolute path via `ldconfig -p`, which mirrors what
 * ld.so would load without us reparsing the ld.so.cache binary format. 0 on
 * first match. */
static int resolve_soname(const char *soname, char *out, size_t out_sz)
{
	FILE *p = popen("ldconfig -p 2>/dev/null", "r");
	if (!p)
		return -1;

	char line[4096];
	int found = -1;
	while (fgets(line, sizeof(line), p)) {
		/* line: "\tlibsqlite3.so.0 (libc6,AArch64) => /lib/.../libsqlite3.so.0" */
		char *name = line;
		while (*name == ' ' || *name == '\t')
			name++;
		if (strncmp(name, soname, strlen(soname)) != 0)
			continue;
		/* must be terminated by space, not a longer soname */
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

/* If `path` lists a libsqlite3 soname in DT_NEEDED (a dynamically-linked consumer
 * like newsboat) rather than carrying the code, resolve that soname to the real
 * libsqlite3.so where sqlite3_step is defined. 0 when found; -1 when there is no
 * libsqlite3 dependency (caller keeps using `path`). */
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
