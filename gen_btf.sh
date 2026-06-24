#!/usr/bin/env bash
set -euo pipefail

# Generates per-version BTF blobs for the internal SQLite structs (sqlite3, Vdbe, ...)
# by compiling each release's amalgamation with debug info and running pahole -J.
# Run this INSIDE the Linux VM (needs cc, pahole, curl, unzip).

OUT_DIR="${OUT_DIR:-$HOME/build/sqlite-hook/btf}"
WORK_DIR="${WORK_DIR:-/tmp/sqlite-btf-build}"
# -O1 not -O2: BTF only needs the debug type info from -g, and struct layout is
# identical across optimisation levels, so the cheaper compile saves the bulk of
# the per-version build time. Override CFLAGS to change.
CFLAGS="${CFLAGS:--g -O1 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_RTREE}"

# version<TAB>amalgamation-year (year is the path component sqlite.org uses)
VERSIONS=(
	"3530000	2025"
	"3500000	2025"
	"3460100	2024"
	"3400000	2022"
)

mkdir -p "$OUT_DIR" "$WORK_DIR"

for entry in "${VERSIONS[@]}"; do
	num="${entry%%	*}"
	year="${entry##*	}"
	name="sqlite-amalgamation-${num}"
	dir="$WORK_DIR/$name"

	echo "==> $num"
	# Unpack first (cheap, and needed to read the version number); the download
	# is already cached by the directory guard.
	if [ ! -d "$dir" ]; then
		curl -fsSL -o "$WORK_DIR/$name.zip" \
			"https://www.sqlite.org/$year/$name.zip"
		unzip -q -o "$WORK_DIR/$name.zip" -d "$WORK_DIR"
	fi

	# Name the blob by SQLITE_VERSION_NUMBER (the runtime encoding returned by
	# sqlite3_libversion_number, e.g. 3040000), NOT the amalgamation download
	# number (3400000) — the loader looks blobs up by the detected runtime number.
	vnum=$(grep -oE '#define SQLITE_VERSION_NUMBER +[0-9]+' "$dir/sqlite3.h" \
		| grep -oE '[0-9]+$')
	out="$OUT_DIR/sqlite-${vnum}.btf"

	# Skip the expensive amalgamation compile if the blob already exists. This
	# is what makes reruns (and `make test` after the first build) fast: only
	# newly-added versions are compiled. Set FORCE=1 to rebuild regardless.
	if [ -z "${FORCE:-}" ] && [ -f "$out" ]; then
		echo "    skip $out (exists; FORCE=1 to rebuild)"
		continue
	fi

	# shellcheck disable=SC2086
	cc $CFLAGS -c "$dir/sqlite3.c" -o "$dir/sqlite3.o"
	pahole -J "$dir/sqlite3.o"
	objcopy --dump-section .BTF="$out" "$dir/sqlite3.o" /dev/null
	echo "    wrote $out (version $vnum, $(stat -c %s "$out") bytes)"
done

echo "done. blobs in $OUT_DIR"
