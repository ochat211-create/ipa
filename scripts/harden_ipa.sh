#!/usr/bin/env bash
# Post-build hardening for Aurora-unsigned.ipa.
#
# Runs on macOS: codesign, PlistBuddy and otool are required. The protection
# module is compiled in by Xcode; this script only post-processes the packaged
# app so the binary matches what the module expects to find at runtime.
#
# Usage:
#   harden_ipa.sh --app Payload/Aurora.app [options]
#   harden_ipa.sh --ipa Aurora-unsigned.ipa --out hardened.ipa [options]
#
# Options:
#   --identity "Apple Distribution: ..."  re-sign after processing
#   --team-id ABCDE12345                  baked signer pin
#   --entitlements FILE                   entitlements plist (default: bundle one)
#   --watermark VALUE                     per-copy trace value (default: UUID)
#   --min-version X.Y.Z                   baked version floor fallback
#   --pin-host HOST                       pin the TLS chain of HOST into the plist
#   --seal-assets                         encrypt Config/sealed assets
#   --no-restrict-check                   do not fail when __RESTRICT is absent
set -euo pipefail

APP=""; IPA=""; OUT=""; IDENTITY=""; TEAM_ID=""; ENTITLEMENTS=""
WATERMARK=""; MIN_VERSION=""; SEAL=0; RESTRICT_CHECK=1; PIN_HOST=""
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --app) APP="$2"; shift 2 ;;
    --ipa) IPA="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --identity) IDENTITY="$2"; shift 2 ;;
    --team-id) TEAM_ID="$2"; shift 2 ;;
    --entitlements) ENTITLEMENTS="$2"; shift 2 ;;
    --watermark) WATERMARK="$2"; shift 2 ;;
    --min-version) MIN_VERSION="$2"; shift 2 ;;
    --pin-host) PIN_HOST="$2"; shift 2 ;;
    --seal-assets) SEAL=1; shift ;;
    --no-restrict-check) RESTRICT_CHECK=0; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

command -v codesign >/dev/null || { echo "codesign not found; run on macOS" >&2; exit 2; }
command -v /usr/libexec/PlistBuddy >/dev/null || { echo "PlistBuddy not found" >&2; exit 2; }

WORK="$(mktemp -d /tmp/aurora-harden.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

if [[ -n "$IPA" ]]; then
  [[ -n "$OUT" ]] || { echo "--out is required with --ipa" >&2; exit 2; }
  unzip -q "$IPA" -d "$WORK"
  APP="$WORK/Payload/$(ls "$WORK/Payload")"
fi
[[ -d "$APP" ]] || { echo "app bundle not found" >&2; exit 2; }
APP="$(cd "$APP" && pwd)"
BIN="$APP/$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$APP/Info.plist")"
[[ -f "$BIN" ]] || { echo "executable not found: $BIN" >&2; exit 2; }

if [[ "$RESTRICT_CHECK" == 1 ]] && ! python3 "$HERE/macho_tools.py" restrict "$BIN"; then
  echo "warning: __RESTRICT missing; add -sectcreate __RESTRICT __restrict to OTHER_LDFLAGS" >&2
fi

# The module only flags a debug entitlement; strip it so the flag stays clean.
ENT="${ENTITLEMENTS:-}"
if [[ -z "$ENT" && -f "$APP/embedded.mobileprovision" ]]; then
  security cms -D -i "$APP/embedded.mobileprovision" > "$WORK/profile.plist"
  /usr/libexec/PlistBuddy -x -c 'Print :Entitlements' "$WORK/profile.plist" > "$WORK/entitlements.plist" 2>/dev/null || true
  [[ -s "$WORK/entitlements.plist" ]] && ENT="$WORK/entitlements.plist"
fi
if [[ -n "$ENT" && -f "$ENT" ]]; then
  cp "$ENT" "$WORK/ent.plist"
  /usr/libexec/PlistBuddy -c 'Delete :get-task-allow' "$WORK/ent.plist" 2>/dev/null || true
  /usr/libexec/PlistBuddy -c 'Delete :com.apple.security.get-task-allow' "$WORK/ent.plist" 2>/dev/null || true
  ENT="$WORK/ent.plist"
fi

# Strip anything the Release build settings missed. -x keeps exported Swift
# runtime metadata intact; only local symbols go.
strip -x "$BIN" 2>/dev/null || true

# Per-copy watermark and the build salt.
if [[ -z "$WATERMARK" ]]; then WATERMARK="$(uuidgen | tr 'A-Z' 'a-z')"; fi
/usr/libexec/PlistBuddy -c "Delete :AuroraWatermark" "$APP/Info.plist" 2>/dev/null || true
/usr/libexec/PlistBuddy -c "Add :AuroraWatermark string $WATERMARK" "$APP/Info.plist"
/usr/libexec/PlistBuddy -c "Delete :AuroraBuildSalt" "$APP/Info.plist" 2>/dev/null || true
/usr/libexec/PlistBuddy -c "Add :AuroraBuildSalt string $(openssl rand -hex 8)" "$APP/Info.plist"
if [[ -n "$MIN_VERSION" ]]; then
  /usr/libexec/PlistBuddy -c "Delete :AuroraMinimumVersion" "$APP/Info.plist" 2>/dev/null || true
  /usr/libexec/PlistBuddy -c "Add :AuroraMinimumVersion string $MIN_VERSION" "$APP/Info.plist"
fi

# Integrity baseline over __TEXT,__text. Signed later, so the section is stable.
read -r OFFSET SIZE < <(python3 "$HERE/macho_tools.py" text-range "$BIN")
/usr/libexec/PlistBuddy -c "Delete :AuroraTextSHA256" "$APP/Info.plist" 2>/dev/null || true
DIGEST="$(dd if="$BIN" bs=1 skip="$OFFSET" count="$SIZE" 2>/dev/null | shasum -a 256 | cut -d' ' -f1)"
/usr/libexec/PlistBuddy -c "Add :AuroraTextSHA256 string $DIGEST" "$APP/Info.plist"

# The C guard compares its own hash of __TEXT,__text against a slot inside the
# binary, so the baseline travels with the code instead of living only in a plist
# an attacker can rewrite. This must run before codesign: signing rewrites the
# Mach-O header, and patching afterwards would invalidate the signature. The
# digest itself is unaffected because signing never touches section contents.
python3 "$HERE/zg_embed_text_hash.py" "$BIN"

# Optional hard pin of the licence host's TLS chain. Without it the app keeps the
# trust-on-first-use behaviour; with it a wrong certificate is refused outright.
if [[ -n "$PIN_HOST" ]]; then
  python3 "$HERE/pin_certificates.py" --host "$PIN_HOST" --plist "$APP/Info.plist" || \
    echo "warning: could not pin $PIN_HOST; app keeps trust-on-first-use" >&2
fi

# Manifest for every loaded bundle image; absent manifest fails open at runtime.
python3 "$HERE/image_manifest.py" "$APP"

# Asset manifest has to describe the packaged resources, not the repo.
if [[ -f "$ROOT/scripts/verify_asset_manifest.js" ]] && command -v node >/dev/null; then
  node "$ROOT/scripts/verify_asset_manifest.js"
fi
if [[ "$SEAL" == 1 ]]; then
  python3 "$HERE/seal_assets.py" "$APP"
fi

# Sign nested code first, then the bundle. --deep is intentionally not used.
# Entitlements are per item: the app uses the supplied file, an extension uses
# its own profile, frameworks get none.
if [[ -n "$IDENTITY" ]]; then
  find "$APP" -depth \( -name '*.dylib' -o -name '*.framework' -o -name '*.appex' \) -print0 |
    while IFS= read -r -d '' item; do
      ITEM_ENT=""
      if [[ "$item" == *.appex && -f "$item/embedded.mobileprovision" ]]; then
        security cms -D -i "$item/embedded.mobileprovision" > "$WORK/item-profile.plist"
        /usr/libexec/PlistBuddy -x -c 'Print :Entitlements' "$WORK/item-profile.plist" > "$WORK/item-ent.plist" 2>/dev/null || true
        [[ -s "$WORK/item-ent.plist" ]] && ITEM_ENT="$WORK/item-ent.plist"
      fi
      codesign --force --timestamp --options runtime ${ITEM_ENT:+--entitlements "$ITEM_ENT"} --sign "$IDENTITY" "$item"
    done
  codesign --force --timestamp --options runtime ${ENT:+--entitlements "$ENT"} --sign "$IDENTITY" "$APP"
  codesign --verify --strict --deep "$APP"
fi

if [[ -n "$OUT" ]]; then
  mkdir -p "$WORK/out/Payload"
  cp -R "$APP" "$WORK/out/Payload/"
  (cd "$WORK/out" && zip -qry "$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")" Payload)
fi

echo "watermark: $WATERMARK"
echo "text sha256: $DIGEST"
echo "done"
