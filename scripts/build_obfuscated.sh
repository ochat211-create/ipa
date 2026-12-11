#!/usr/bin/env bash
# Build with an Obfuscator-LLVM toolchain, applying -fla -bcf -sub to the C,
# C++ and Objective-C translation units (exploit, kernel bridge, protection).
# Swift is compiled by swiftc and is not passed through OLLVM; the VM,
# flattening and MBA for Swift code are in AuroraVerdictVM and AuroraPremiumGate.
#
# Usage:
#   OLLVM_TOOLCHAIN=/path/Hikari.xctoolchain build_obfuscated.sh [xcodebuild args]
#   build_obfuscated.sh --toolchain /path/OLLVM.xctoolchain -- -project ... build
#
# The toolchain must be a full LLVM fork directory with usr/bin/clang, not just
# a plugin. Verify first:
#   "$OLLVM_TOOLCHAIN/usr/bin/clang" --version | grep -i obfuscat
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOLCHAIN="${OLLVM_TOOLCHAIN:-}"

if [[ "${1:-}" == "--toolchain" ]]; then
  TOOLCHAIN="$2"
  shift 2
fi
[[ "${1:-}" == "--" ]] && shift
[[ ${#} -gt 0 ]] || set -- -project ThreeOneOSSix.xcodeproj -scheme Aurora \
  -configuration Release -sdk iphoneos -derivedDataPath /tmp/aurora-ollvm \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" build

[[ -n "$TOOLCHAIN" ]] || { echo "set OLLVM_TOOLCHAIN or pass --toolchain" >&2; exit 2; }
CLANG="$TOOLCHAIN/usr/bin/clang"
[[ -x "$CLANG" ]] || { echo "no clang at $CLANG" >&2; exit 2; }
"$CLANG" --version | grep -qiE 'obfuscat|hikari|ollvm' || { echo "toolchain does not report Obfuscator-LLVM" >&2; exit 2; }

cd "$ROOT"
ORDER="$ROOT/Config/link-order.txt"
python3 "$ROOT/scripts/link_order.py" "$ORDER" "$(uuidgen | tr 'A-Z' 'a-z')"
export CC="$CLANG"
export CXX="$TOOLCHAIN/usr/bin/clang++"
export LD="$CLANG"
export AR="$TOOLCHAIN/usr/bin/llvm-ar"
export RANLIB="$TOOLCHAIN/usr/bin/llvm-ranlib"

xcodebuild -xcconfig "$ROOT/Config/obfuscation.xcconfig" \
  CC="$CLANG" CXX="$CXX" LD="$LD" AR="$AR" RANLIB="$RANLIB" "$@"
