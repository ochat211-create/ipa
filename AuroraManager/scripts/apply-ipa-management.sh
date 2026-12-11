#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Apply on the AuroraManager host after installing this source revision.
# Existing dependencies and credentials are preserved; no seed/password reset.
node scripts/verify-license-signing.js --backup
bash backup.sh
npm run migrate
pm2 restart ecosystem.config.cjs --update-env
pm2 save
node scripts/verify-ipa-management.js
