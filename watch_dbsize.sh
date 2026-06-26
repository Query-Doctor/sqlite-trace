#!/usr/bin/env bash
set -euo pipefail

DB="${1:-/home/xetera.guest/.codex/logs_2.sqlite}"
INTERVAL="${2:-0.1}"
OUT="${3:-dbsize.ndjson}"

size() { stat -c %s "$1" 2>/dev/null || echo 0; }
rows() { sqlite3 "$DB" 'SELECT count(*) FROM logs' 2>/dev/null || echo 0; }

echo "watching $DB (+ -wal/-shm) every ${INTERVAL}s -> $OUT" >&2

while true; do
  main=$(size "$DB")
  wal=$(size "${DB}-wal")
  shm=$(size "${DB}-shm")
  total=$((main + wal + shm))
  n=$(rows)
  printf '{"epoch":%s,"main":%s,"wal":%s,"shm":%s,"total":%s,"rows":%s}\n' "$(date +%s.%N)" "$main" "$wal" "$shm" "$total" "$n" | tee -a "$OUT"
  sleep "$INTERVAL"
done
