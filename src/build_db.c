#include "build_db.h"
#include <string.h>

/* Known builds. Extend this as new versions/embedders are profiled offline:
 *   1. detect the SOURCE_ID (tools/detect_version or `strings`)
 *   2. find sqlite3_step's file offset (symbol if present, else structural
 *      analysis verified with the 1:1-rows-per-step uprobe check)
 *   3. add a row here and bundle the matching sqlite-<number>.btf
 *
 * step_offset is meaningful only for stripped static binaries; for a build that
 * exports the sqlite3_step symbol leave it 0 and let libbpf resolve by name. */
static const struct build_entry builds[] = {
	/* fossil 2.26 bundles a 3.50.0 pre-release snapshot. Stripped, statically
	 * linked, PIE: no sqlite3_step symbol, so the offset is required. Verified
	 * on aarch64; see step_offset note below. */
	{ "2025-04-30 14:37:00 20abf1ec107f942e4527901685d61283c9c2fe7bcefad63dbf5c6cbf050da849",
	  3500000, 0x5e400 },

	/* Public 3.50.0 release amalgamation. Dynamic libsqlite3 exports the
	 * symbol, so no offset is needed; recorded for version selection. */
	{ "2025-05-29 14:26:00 dfc790f998f450d9c35e3ba1c8c89c17466cb559f87b0239e4aab9d34e28f742",
	  3500000, 0 },

	/* authelia v4.39.20 (linux-arm64) embeds SQLite 3.53.0 via
	 * mattn/go-sqlite3 v1.14.44. Stripped Go PIE: no symbol. The opcode
	 * interpreter is inlined into sqlite3_step; offset found by the structural
	 * resolver (tools/resolve_step.py) and verified live -- arg0->zSql at byte
	 * 248 reads the executed SQL. Same source-id as the 3.53.0 release. */
	{ "2026-04-09 11:41:38 4525003a53a7fc63ca75c59b22c79608659ca12f0131f52c18637f829977f20b",
	  3053000, 0x17360f0 },

	/* atuin v18.16.1 (aarch64-unknown-linux-gnu) embeds SQLite 3.46.0 via
	 * rusqlite (bundled) behind sqlx. Stripped Rust PIE, LLVM-built: no symbol,
	 * exec inlined into sqlite3_step. Offset from the structural resolver,
	 * verified live (zSql@248 reads sqlx migration SQL). 3.46.0 and the bundled
	 * 3.46.1 BTF share the Vdbe layout, so sqlite-3046001.btf is reused. */
	{ "2024-05-23 13:25:27 96c92aba00c8375bc32fafcdf12429c58bd8aabfcadab6683e35bbb9cdebf19e",
	  3046001, 0x13534e0 },
};

const struct build_entry *build_db_lookup(const char *source_id)
{
	if (!source_id || !source_id[0])
		return NULL;
	for (size_t i = 0; i < sizeof(builds) / sizeof(builds[0]); i++) {
		if (strcmp(builds[i].source_id, source_id) == 0)
			return &builds[i];
	}
	return NULL;
}
