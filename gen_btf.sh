#!/usr/bin/env bash
set -euo pipefail

# Generates per-version BTF blobs for the internal SQLite structs (sqlite3, Vdbe, ...)
# by compiling each release's amalgamation with debug info and running pahole -J.
# Run this INSIDE the Linux VM (needs cc, pahole, curl, unzip).
#
# The version list is derived automatically from SQLite's chronology page
# (https://www.sqlite.org/chronology.html), which lists every release as a
# (version-number, release-date) pair. The amalgamation for a release lives at
# https://www.sqlite.org/<release-year>/sqlite-amalgamation-<number>.zip, so the
# year directory is taken from the release date. Versions below MIN_VERSION are
# skipped; set MIN_VERSION=0 to attempt every release on record.

# Default to the project's build tree so the blobs land where the loader's
# --btf-dir build/btf reads them; no overrides needed for the common case.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${OUT_DIR:-$SCRIPT_DIR/build/btf}"
WORK_DIR="${WORK_DIR:-$SCRIPT_DIR/build/sqlite-btf-build}"
# Floor on SQLITE_VERSION_NUMBER (e.g. 3400000 == 3.40.0). Older amalgamations
# predate FTS5/RTREE and some don't compile cleanly with the CFLAGS below; the
# realistically-deployed range starts around 3.40. Override to widen/narrow.
MIN_VERSION="${MIN_VERSION:-3390000}"
CHRONOLOGY_URL="${CHRONOLOGY_URL:-https://www.sqlite.org/chronology.html}"
# -O1 not -O2: BTF only needs the debug type info from -g, and struct layout is
# identical across optimisation levels, so the cheaper compile saves the bulk of
# the per-version build time. Override CFLAGS to change.
CFLAGS="${CFLAGS:--g -O1 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_RTREE}"
# Space-separated DOWNLOAD numbers to build regardless of MIN_VERSION, for
# specific old releases outside the auto range (e.g. EXTRA_VERSIONS="3060300"
# for SQLite 3.6.3). These predate the per-year amalgamation layout: their zip
# lives at the site root as sqlite-amalgamation-<major>_<minor>_<patch>.zip and
# unpacks sqlite3.{c,h} at the zip root rather than into a versioned subdir, so
# they take a separate fetch path below. The number here is the packed DOWNLOAD
# version major*1e6+minor*1e4+patch*1e2 (3.6.3 -> 3060300), the same packing the
# chronology uses and what MIN_VERSION compares against — NOT the runtime
# SQLITE_VERSION_NUMBER (major*1e6+minor*1e3+patch, 3006003 for 3.6.3). The
# output blob is still named by the SQLITE_VERSION_NUMBER read from the header.
EXTRA_VERSIONS="${EXTRA_VERSIONS:-}"

mkdir -p "$OUT_DIR" "$WORK_DIR"

# Manifest mapping each build's SQLITE_SOURCE_ID ("<date> <hash>") to its
# SQLITE_VERSION_NUMBER, written next to the blobs. The loader keys BTF selection
# on the source_id baked into the target binary (the only reliable per-build
# identity in a fat static binary; a bare "3.x.y" string can match unrelated
# data), so it needs this table to map that source_id back to a version number.
# Rewritten fresh each run and appended to by build_one even when the blob
# compile is skipped, so an all-cached rerun still yields a complete manifest.
MANIFEST="$OUT_DIR/sqlite-sources.tsv"
: >"$MANIFEST"

# Parse the chronology page into "<download-number><TAB><release-year>" lines.
# Each release is two consecutive cells: a date cell (data-sortkey is a day
# count; the visible text is YYYY-MM-DD) followed by a version cell whose
# data-sortkey is the DOWNLOAD number (major*1e6+minor*1e4+patch*1e2, used in
# sqlite.org URLs) — not the runtime SQLITE_VERSION_NUMBER. We pair them by
# remembering the most recent year seen while walking the rows top to bottom.
build_version_list() {
	curl -fsSL "$CHRONOLOGY_URL" \
		| grep -oE "(timeline\?c=[0-9a-f]+&y=ci'>[0-9]{4}-[0-9]{2}-[0-9]{2}|data-sortkey='[0-9]{5,7}'>[^<]*<a href=\"releaselog/)" \
		| awk '
			/timeline\?c=/ {
				match($0, /[0-9]{4}-[0-9]{2}-[0-9]{2}$/)
				year = substr($0, RSTART, 4)
				next
			}
			/data-sortkey=/ {
				match($0, /[0-9]{5,7}/)
				num = substr($0, RSTART, RLENGTH)
				if (year != "") print num "\t" year
			}
		' \
		| sort -u
}

# Resolve vnum, skip-if-exists, compile, and extract BTF for one already-unpacked
# amalgamation at $2 (containing sqlite3.{c,h}); $1 is the download number used
# only for log lines. Bumps the global built/skipped/failed counters and returns
# nonzero on any failure so callers can keep going.
build_one() {
	local dlnum="$1" dir="$2"

	# Name the blob by SQLITE_VERSION_NUMBER (the value sqlite3_libversion_number
	# returns and the loader detects), read from the header — this differs from
	# the download number above, so it MUST come from sqlite3.h, not dlnum.
	local vnum
	vnum=$(grep -oE '#define SQLITE_VERSION_NUMBER +[0-9]+' "$dir/sqlite3.h" \
		| grep -oE '[0-9]+$')
	if [ -z "$vnum" ]; then
		echo "    FAIL $dlnum (no SQLITE_VERSION_NUMBER in $dir/sqlite3.h)"
		failed=$((failed + 1))
		return 1
	fi
	local out="$OUT_DIR/sqlite-${vnum}.btf"

	# Record source_id -> version for the loader's manifest, on every path that
	# leaves a usable blob (here and the success path below) so a fully-cached
	# rerun still produces a complete table. SQLITE_SOURCE_ID is "<date> <hash>";
	# strip the surrounding quotes from the #define.
	local sid
	sid=$(grep -oE '#define SQLITE_SOURCE_ID +"[^"]+"' "$dir/sqlite3.h" \
		| sed -E 's/.*"([^"]+)".*/\1/')

	# Skip the expensive compile if the blob already exists (the download/unzip
	# above is already cached). FORCE=1 rebuilds regardless.
	if [ -z "${FORCE:-}" ] && [ -f "$out" ]; then
		echo "    skip $out (exists; FORCE=1 to rebuild)"
		[ -n "$sid" ] && printf '%s\t%s\n' "$sid" "$vnum" >>"$MANIFEST"
		skipped=$((skipped + 1))
		return 0
	fi

	# Skip-and-continue on a failed compile/extract so an all-versions sweep
	# isn't blocked by one bad release. Cleared partial artifacts avoid a stale
	# .o being mistaken for a good build on rerun.
	# shellcheck disable=SC2086
	if ! cc $CFLAGS -c "$dir/sqlite3.c" -o "$dir/sqlite3.o" 2>"$dir/build.log"; then
		echo "    FAIL $dlnum (compile error; see $dir/build.log)"
		rm -f "$dir/sqlite3.o"
		failed=$((failed + 1))
		return 1
	fi
	if ! pahole -J "$dir/sqlite3.o" 2>>"$dir/build.log" \
		|| ! objcopy --dump-section .BTF="$out" "$dir/sqlite3.o" /dev/null 2>>"$dir/build.log"; then
		echo "    FAIL $dlnum (BTF extraction error; see $dir/build.log)"
		rm -f "$out"
		failed=$((failed + 1))
		return 1
	fi
	echo "    wrote $out (version $vnum, $(stat -c %s "$out") bytes)"
	[ -n "$sid" ] && printf '%s\t%s\n' "$sid" "$vnum" >>"$MANIFEST"
	built=$((built + 1))
}

mapfile -t VERSIONS < <(build_version_list)

if [ "${#VERSIONS[@]}" -eq 0 ]; then
	echo "error: could not parse any versions from $CHRONOLOGY_URL" >&2
	exit 1
fi
echo "==> ${#VERSIONS[@]} releases on record; building those >= $MIN_VERSION"

built=0 skipped=0 failed=0
for entry in "${VERSIONS[@]}"; do
	# dlnum is the chronology data-sortkey, packed major*1e6+minor*1e4+patch*1e2
	# (e.g. 3.46.1 -> 3460100). It names the amalgamation DOWNLOAD (URL/zip), and
	# it is what the MIN_VERSION floor compares against. It is NOT the runtime
	# SQLITE_VERSION_NUMBER — that packing is major*1e6+minor*1e3+patch (3046001)
	# and is read from sqlite3.h below.
	dlnum="${entry%%	*}"
	year="${entry##*	}"

	if [ "$dlnum" -lt "$MIN_VERSION" ]; then
		continue
	fi

	echo "==> $dlnum ($year)"
	name="sqlite-amalgamation-${dlnum}"
	dir="$WORK_DIR/$name"

	# Unpack first (cheap, and the download is cached by the directory guard).
	# A version with no amalgamation at the expected path is skipped, not fatal.
	if [ ! -d "$dir" ]; then
		if ! curl -fsSL -o "$WORK_DIR/$name.zip" \
			"https://www.sqlite.org/$year/$name.zip"; then
			echo "    skip $dlnum (no amalgamation at $year/$name.zip)"
			failed=$((failed + 1))
			continue
		fi
		unzip -q -o "$WORK_DIR/$name.zip" -d "$WORK_DIR"
	fi

	build_one "$dlnum" "$dir"
done

# Build any explicitly-requested old versions outside the auto range. These use
# the legacy root-level zip whose members are not nested in a versioned subdir,
# so unpack into a per-version dir to keep sqlite3.{c,h} from colliding.
for dlnum in $EXTRA_VERSIONS; do
	echo "==> $dlnum (extra)"
	# Legacy URL: digits of the download number re-split into major_minor_patch
	# (3060300 -> 3_6_3), since dlnum packs them as major*1e6+minor*1e4+patch*1e2.
	maj=$((dlnum / 1000000))
	min=$(((dlnum / 10000) % 100))
	pat=$(((dlnum / 100) % 100))
	name="sqlite-amalgamation-${maj}_${min}_${pat}"
	dir="$WORK_DIR/sqlite-extra-${dlnum}"

	if [ ! -d "$dir" ]; then
		if ! curl -fsSL -o "$WORK_DIR/$name.zip" \
			"https://www.sqlite.org/$name.zip"; then
			echo "    skip $dlnum (no amalgamation at $name.zip)"
			failed=$((failed + 1))
			continue
		fi
		mkdir -p "$dir"
		unzip -q -o "$WORK_DIR/$name.zip" -d "$dir"
	fi

	build_one "$dlnum" "$dir"
done

echo "done. built=$built skipped=$skipped failed=$failed; blobs in $OUT_DIR"
