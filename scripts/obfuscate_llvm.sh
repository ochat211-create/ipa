#!/usr/bin/env bash
# Toolchain obfuscation reference. Requires an obfuscator-llvm fork with the
# classic OLLVM flags (-fla -sub -bcf -split) or Hikari's equivalent. A stock
# Apple clang rejects them, so this is opt-in and CI keeps the stock build.
#
# Usage:
#   obfuscate_llvm.sh [--fla] [--bcf] [--sub] [--split] [--swift] [--dry-run]
#
# What each pass does and costs:
#   -fla   control-flow flattening   biggest size cost, strong on branches
#   -bcf   bogus control flow        opaque predicates with dead blocks
#   -sub   instruction substitution  MBA-expanded arithmetic
#   -split function splitting        breaks call-graph shape
#
# Swift note: SwiftShield renames symbols before the Swift pass. Run it first,
# then build with the obfuscator toolchain. Renaming has to happen before
# -Osize inlines the names away; see docs/protection.md.
set -euo pipefail

FLAGS=()
SWIFT=0
DRY=0
for arg in "$@"; do
  case "$arg" in
    --fla) FLAGS+=("-mllvm" "-fla") ;;
    --bcf) FLAGS+=("-mllvm" "-bcf") ;;
    --sub) FLAGS+=("-mllvm" "-sub") ;;
    --split) FLAGS+=("-mllvm" "-split") ;;
    --swift) SWIFT=1 ;;
    --dry-run) DRY=1 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done
[[ ${#FLAGS[@]} -gt 0 ]] || { echo "pick at least one pass" >&2; exit 2; }

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
printf 'OTHER_CFLAGS += %s\n' "${FLAGS[*]}" > "$ROOT/Config/obfuscation.xcconfig"

if [[ "$SWIFT" == 1 ]]; then
  cat <<'EOF'
Swift step (manual):
  1. Install SwiftShield and set SWIFTSHIELD_PROJECT to ThreeOneOSSix.xcodeproj.
  2. Run it in dry-run, fix every string-based class reference it reports.
  3. Run it for real; keep the mapping file out of the IPA.
  4. Build with the obfuscator toolchain and the xcconfig below.
EOF
fi

cat <<EOF
xcconfig written: Config/obfuscation.xcconfig
Flags: ${FLAGS[*]}

Wire it in:
  xcodebuild -project ThreeOneOSSix.xcodeproj -scheme Aurora -configuration Release \\
    -sdk iphoneos -xcconfig Config/obfuscation.xcconfig \\
    CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" build
EOF

[[ "$DRY" == 1 ]] || exit 0
