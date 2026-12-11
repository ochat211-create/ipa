#!/usr/bin/env bash
# Post-build hardening for Aurora-unsigned.ipa.
#
# Plist edits, hashing and watermark generation are portable (plistlib + GNU
# coreutils equivalents), so the whole pass can run on Linux for testing. Only
# --identity needs macOS: codesign and security cms ship with the Apple
# toolchain. Without --identity the bundle is processed and repacked unsigned,
# which is exactly what the CI box does.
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

# --- portable plist / hash / uuid helpers -----------------------------------
# PlistBuddy is macOS-only, so every plist edit goes through one shim: the real
# PlistBuddy when it exists (identical behaviour to before), plistlib when it
# does not. Same for shasum (BSD/macOS) vs sha256sum (Linux).
PLIST_TOOL="$ROOT/scripts/plist_tool.py"
PLISTBUDDY="/usr/libexec/PlistBuddy"
have_plistbuddy() { [[ -x "$PLISTBUDDY" ]]; }
have_plist_tool() { [[ -f "$PLIST_TOOL" ]]; }

plist_get() {
  if have_plistbuddy; then
    "$PLISTBUDDY" -c "Print :$2" "$1"
  else
    python3 "$PLIST_TOOL" get "$1" "$2"
  fi
}

plist_has() {
  if have_plistbuddy; then
    "$PLISTBUDDY" -c "Print :$2" "$1" >/dev/null 2>&1
  else
    python3 "$PLIST_TOOL" has "$1" "$2" >/dev/null 2>&1
  fi
}

plist_set() {
  if have_plistbuddy; then
    "$PLISTBUDDY" -c "Delete :$2" "$1" >/dev/null 2>&1 || true
    "$PLISTBUDDY" -c "Add :$2 string $3" "$1"
  else
    python3 "$PLIST_TOOL" set "$1" "$2" "$3" string
  fi
}

plist_delete() {
  if have_plistbuddy; then
    "$PLISTBUDDY" -c "Delete :$2" "$1" >/dev/null 2>&1 || true
  else
    python3 "$PLIST_TOOL" delete "$1" "$2" || true
  fi
}

plist_export_key() {
  if have_plistbuddy; then
    "$PLISTBUDDY" -x -c "Print :$2" "$1"
  else
    local tmp rc
    tmp="$(mktemp)"
    python3 "$PLIST_TOOL" export "$1" "$2" "$tmp"
    rc=$?
    if [[ $rc -eq 0 ]]; then cat "$tmp"; fi
    rm -f "$tmp"
    return $rc
  fi
}

sha256_file() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
  fi
}

gen_uuid() {
  if command -v uuidgen >/dev/null 2>&1; then
    uuidgen | tr 'A-Z' 'a-z'
  else
    python3 -c 'import uuid;print(uuid.uuid4())'
  fi
}
# ---------------------------------------------------------------------------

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

if [[ -n "$IDENTITY" ]]; then
  command -v codesign >/dev/null || { echo "codesign not found; signing needs macOS" >&2; exit 2; }
fi
python3 --version >/dev/null 2>&1 || { echo "python3 is required for the portable plist step" >&2; exit 2; }
if ! have_plistbuddy && ! have_plist_tool; then
  echo "neither PlistBuddy nor $PLIST_TOOL found; cannot edit plists" >&2
  exit 2
fi

WORK="$(mktemp -d /tmp/aurora-harden.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

if [[ -n "$IPA" ]]; then
  [[ -n "$OUT" ]] || { echo "--out is required with --ipa" >&2; exit 2; }
  unzip -q "$IPA" -d "$WORK"
  APP="$WORK/Payload/$(ls "$WORK/Payload")"
fi
[[ -d "$APP" ]] || { echo "app bundle not found" >&2; exit 2; }
APP="$(cd "$APP" && pwd)"
BIN="$APP/$(plist_get "$APP/Info.plist" CFBundleExecutable)"
[[ -f "$BIN" ]] || { echo "executable not found: $BIN" >&2; exit 2; }

if [[ "$RESTRICT_CHECK" == 1 ]] && ! python3 "$HERE/macho_tools.py" restrict "$BIN"; then
  echo "warning: __RESTRICT missing; add -sectcreate __RESTRICT __restrict to OTHER_LDFLAGS" >&2
fi

# The module only flags a debug entitlement; strip it so the flag stays clean.
ENT="${ENTITLEMENTS:-}"
if [[ -z "$ENT" && -f "$APP/embedded.mobileprovision" ]] && command -v security >/dev/null 2>&1; then
  security cms -D -i "$APP/embedded.mobileprovision" > "$WORK/profile.plist"
  plist_export_key "$WORK/profile.plist" Entitlements > "$WORK/entitlements.plist" 2>/dev/null || true
  [[ -s "$WORK/entitlements.plist" ]] && ENT="$WORK/entitlements.plist"
fi
if [[ -n "$ENT" && -f "$ENT" ]]; then
  cp "$ENT" "$WORK/ent.plist"
  plist_delete "$WORK/ent.plist" get-task-allow
  plist_delete "$WORK/ent.plist" com.apple.security.get-task-allow
  ENT="$WORK/ent.plist"
fi

# Strip anything the Release build settings missed. -x keeps exported Swift
# runtime metadata intact; only local symbols go. GNU strip cannot read Mach-O,
# so this stays a Darwin-only step.
if [[ "$(uname -s)" == Darwin ]]; then
  strip -x "$BIN" 2>/dev/null || true
fi

# Per-copy watermark and the build salt.
if [[ -z "$WATERMARK" ]]; then WATERMARK="$(gen_uuid)"; fi
if command -v openssl >/dev/null 2>&1; then
  BUILD_SALT="$(openssl rand -hex 8)"
else
  BUILD_SALT="$(python3 -c 'import secrets;print(secrets.token_hex(8))')"
fi
plist_set "$APP/Info.plist" AuroraWatermark "$WATERMARK"
plist_set "$APP/Info.plist" AuroraBuildSalt "$BUILD_SALT"
if [[ -n "$MIN_VERSION" ]]; then
  plist_set "$APP/Info.plist" AuroraMinimumVersion "$MIN_VERSION"
fi

# Integrity baseline over __TEXT,__text. Signed later, so the section is stable.
read -r OFFSET SIZE < <(python3 "$HERE/macho_tools.py" text-range "$BIN")
dd if="$BIN" bs=1 skip="$OFFSET" count="$SIZE" of="$WORK/text-section.bin" 2>/dev/null
DIGEST="$(sha256_file "$WORK/text-section.bin")"
plist_set "$APP/Info.plist" AuroraTextSHA256 "$DIGEST"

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
      if [[ "$item" == *.appex && -f "$item/embedded.mobileprovision" ]] && command -v security >/dev/null 2>&1; then
        security cms -D -i "$item/embedded.mobileprovision" > "$WORK/item-profile.plist"
        plist_export_key "$WORK/item-profile.plist" Entitlements > "$WORK/item-ent.plist" 2>/dev/null || true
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
