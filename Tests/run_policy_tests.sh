#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PLIST="$ROOT/ThreeOneOSSix/Info.plist"
PROJECT="$ROOT/ThreeOneOSSix.xcodeproj/project.pbxproj"

# PlistBuddy only exists on macOS. Everything this suite needs from a plist is
# a plistlib call, so on Linux (containers, CI, WSL) the Python tool takes over
# and the same assertions run. Without this the suite dies with "No such file or
# directory" on the very first line and every gate after it is skipped.
PLIST_TOOL="$ROOT/scripts/plist_tool.py"
[[ -f "$PLIST_TOOL" ]] || { echo "FAIL: missing $PLIST_TOOL" >&2; exit 1; }

plist_has() {
  if [[ -x /usr/libexec/PlistBuddy ]]; then
    /usr/libexec/PlistBuddy -c "Print :$2" "$1" >/dev/null 2>&1
  else
    python3 "$PLIST_TOOL" has "$1" "$2" >/dev/null 2>&1
  fi
}

plist_get() {
  if [[ -x /usr/libexec/PlistBuddy ]]; then
    /usr/libexec/PlistBuddy -c "Print :$2" "$1"
  else
    python3 "$PLIST_TOOL" get "$1" "$2"
  fi
}

# A stale AppReleaseDisplayVersion (3.1.4) used to make the update checker
# report a newer version forever. Keep the single source of truth.
if plist_has "$PLIST" AppReleaseDisplayVersion; then
  echo "FAIL: Info.plist still contains AppReleaseDisplayVersion" >&2
  exit 1
fi

PLIST_VERSION=$(plist_get "$PLIST" CFBundleShortVersionString)
PROJECT_VERSION=$(grep -m1 "MARKETING_VERSION = " "$PROJECT" | sed -E 's/.*MARKETING_VERSION = ([^;]+);.*/\1/')
if [[ "$PLIST_VERSION" != "$PROJECT_VERSION" ]]; then
  echo "FAIL: Info.plist version $PLIST_VERSION != project $PROJECT_VERSION" >&2
  exit 1
fi

PLIST_BUILD=$(plist_get "$PLIST" CFBundleVersion)
PROJECT_BUILD=$(grep -m1 "CURRENT_PROJECT_VERSION = " "$PROJECT" | sed -E 's/.*CURRENT_PROJECT_VERSION = ([^;]+);.*/\1/')
if [[ "$PLIST_BUILD" != "$PROJECT_BUILD" ]]; then
  echo "FAIL: Info.plist build $PLIST_BUILD != project $PROJECT_BUILD" >&2
  exit 1
fi

# update.json is what installed apps read for update checks; a release that
# bumps Info.plist but forgets the manifest silently serves a stale version.
MANIFEST="$ROOT/update.json"
MANIFEST_VERSION=$(grep -o '"version"[[:space:]]*:[[:space:]]*"[^"]*"' "$MANIFEST" | head -1 | sed -E 's/.*"([^"]*)"$/\1/')
MANIFEST_BUILD=$(grep -o '"build"[[:space:]]*:[[:space:]]*[0-9][0-9]*' "$MANIFEST" | head -1 | sed -E 's/[^0-9]*([0-9]+)$/\1/')
if [[ "$MANIFEST_VERSION" != "$PLIST_VERSION" ]]; then
  echo "FAIL: update.json version $MANIFEST_VERSION != Info.plist $PLIST_VERSION" >&2
  exit 1
fi
if [[ "$MANIFEST_BUILD" != "$PLIST_BUILD" ]]; then
  echo "FAIL: update.json build $MANIFEST_BUILD != Info.plist $PLIST_BUILD" >&2
  exit 1
fi

# Localization keys must be identical across the three language bundles;
# a missing key renders the raw key string in the UI.
bash "$ROOT/Tests/check_strings_alignment.sh"

# Issue #3 regression: a bare `Set.contains` function reference passed to
# allSatisfy can resolve to a different overload under whole-module -O.
# ripgrep is not everywhere; plain grep -E finds the same shape.
if command -v rg >/dev/null 2>&1; then
  CONTAINS_HIT=$(rg -n '\.allSatisfy\([A-Za-z0-9_.]+\.contains\)' "$ROOT/ThreeOneOSSix" --glob '*.swift' || true)
else
  CONTAINS_HIT=$(grep -rnE '\.allSatisfy\([A-Za-z0-9_.]+\.contains\)' "$ROOT/ThreeOneOSSix" --include='*.swift' || true)
fi
if [[ -n "$CONTAINS_HIT" ]]; then
  echo "FAIL: bare contains function reference remains (issue #3)" >&2
  exit 1
fi

# iOS 27 grant-chain hardening guardrails (spec 02-00-ios27-grant-hardening):
# grep-level assertions that lstat/probe/flags/retry hardening stays in place.
bash "$ROOT/Tests/run_sandbox_static_tests.sh"

# The harness above is plain shell + python and runs anywhere; this last stage
# compiles Swift, so it needs the Apple toolchain. `command -v swiftc` is not
# the test: ubuntu-latest ships Swift for Linux, so it answers yes there and the
# compile below dies on `import Darwin`. The shared probe asks the compiler.
source "$ROOT/Tests/lib/swift_toolchain.sh"
if ! aurora_swift_apple_toolchain_available; then
  echo "SKIP: Swift policy harness needs Xcode ($AURORA_SWIFT_SKIP_REASON); static gates above passed" >&2
  exit 0
fi

swiftc -O \
  "$ROOT/ThreeOneOSSix/helpers/SupportPolicy.swift" \
  "$ROOT/ThreeOneOSSix/helpers/GrantRetry.swift" \
  "$ROOT/ThreeOneOSSix/helpers/LaunchServicesStore.swift" \
  "$ROOT/ThreeOneOSSix/helpers/ContainerBrowserLogic.swift" \
  "$ROOT/ThreeOneOSSix/helpers/FileBrowserMetadata.swift" \
  "$ROOT/ThreeOneOSSix/helpers/CleanerCatalog.swift" \
  "$ROOT/ThreeOneOSSix/helpers/CleanerSafetyPolicy.swift" \
  "$ROOT/ThreeOneOSSix/helpers/CleanerHistory.swift" \
  "$ROOT/ThreeOneOSSix/helpers/ActivityHistory.swift" \
  "$ROOT/ThreeOneOSSix/helpers/AltStoreSourceAdapter.swift" \
  "$ROOT/ThreeOneOSSix/helpers/AppVersionComparison.swift" \
  "$ROOT/ThreeOneOSSix/helpers/PackageRepositoryModels.swift" \
  "$ROOT/ThreeOneOSSix/helpers/PatchProjectModels.swift" \
  "$ROOT/ThreeOneOSSix/helpers/BackupCenter.swift" \
  "$ROOT/ThreeOneOSSix/helpers/Pathleak.swift" \
  "$ROOT/ThreeOneOSSix/helpers/WallpaperLabModels.swift" \
  "$ROOT/ThreeOneOSSix/helpers/TaskCancellation.swift" \
  "$ROOT/ThreeOneOSSix/helpers/TempSpaceRegistry.swift" \
  "$ROOT/ThreeOneOSSix/helpers/TextPagination.swift" \
  "$ROOT/ThreeOneOSSix/helpers/AppUpdateChecker.swift" \
  "$ROOT/ThreeOneOSSix/helpers/IdentityComparator.swift" \
  "$ROOT/ThreeOneOSSix/helpers/GestaltValueParser.swift" \
  "$ROOT/ThreeOneOSSix/helpers/GestaltPlistMerge.swift" \
  "$ROOT/ThreeOneOSSix/helpers/BackupMetadataPolicy.swift" \
  "$ROOT/ThreeOneOSSix/helpers/GestaltEditPolicy.swift" \
  "$ROOT/ThreeOneOSSix/helpers/IOSurfaceUAFProbe.swift" \
  "$ROOT/ThreeOneOSSix/helpers/NotificationSoundPolicy.swift" \
  "$ROOT/ThreeOneOSSix/helpers/LanguageResolver.swift" \
  "$ROOT/ThreeOneOSSix/helpers/OnboardingStore.swift" \
  "$ROOT/ThreeOneOSSix/helpers/SQLiteSidecarPolicy.swift" \
  "$ROOT/ThreeOneOSSix/helpers/PlistDatePolicy.swift" \
  "$ROOT/ThreeOneOSSix/helpers/PermissionPolicy.swift" \
  "$ROOT/ThreeOneOSSix/helpers/DeviceCPU.swift" \
  "$ROOT/ThreeOneOSSix/helpers/JailbreakDetector.swift" \
  "$ROOT/ThreeOneOSSix/helpers/RegionKeyPolicy.swift" \
  "$ROOT/ThreeOneOSSix/helpers/RegionTargets.swift" \
  "$ROOT/ThreeOneOSSix/helpers/WiFiSharePolicy.swift" \
  "$ROOT/Tests/main.swift" \
  -o "$TMP/policy-tests"

"$TMP/policy-tests"
