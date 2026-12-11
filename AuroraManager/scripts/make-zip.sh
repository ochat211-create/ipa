#!/usr/bin/env bash
set -euo pipefail
cd /root
OUT="/root/AuroraManager_FullSource.zip"
rm -f "$OUT"
zip -r "$OUT" AuroraManager \
  -x "AuroraManager/node_modules/*" \
  -x "AuroraManager/.env" \
  -x "AuroraManager/secrets/*" \
  -x "AuroraManager/logs/*" \
  -x "AuroraManager/backups/*" \
  -x "*.log"
echo "[zip] Created $OUT ($(du -h "$OUT" | awk '{print $1}'))"
