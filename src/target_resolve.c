#include <stdio.h>
#include <string.h>
#include <unistd.h>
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
