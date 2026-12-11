#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
set -a
source .env
set +a

mkdir -p backups
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="backups/aurora_manager_${STAMP}.sql.gz"
pg_dump --no-owner --no-acl "$DATABASE_URL" | gzip -9 > "$OUT"
chmod 600 "$OUT"
echo "[backup] Created $OUT ($(du -h "$OUT" | awk '{print $1}'))"
