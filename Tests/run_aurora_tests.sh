#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
python3 "$ROOT/scripts/build_aurora_assets.py"
python3 "$ROOT/Tests/check_aurora_project.py"
python3 "$ROOT/Tests/check_vpn_profile.py"
python3 "$ROOT/Tests/check_release_security.py"
source "$ROOT/Tests/lib/swift_toolchain.sh"
if aurora_swift_apple_toolchain_available; then
  swiftc -O -swift-version 5 -parse-as-library \
    "$ROOT/ThreeOneOSSix/helpers/AuroraLicenseTrust.swift" \
    "$ROOT/ThreeOneOSSix/helpers/AuroraVPNConfiguration.swift" \
    "$ROOT/ThreeOneOSSix/helpers/AuroraEmbeddedResources.swift" \
    -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __aurora_assets \
    -Xlinker "$ROOT/Vendor/AuroraHostAssets.bin" \
    "$ROOT/Tests/vpn/main.swift" -o "$TMP/vpn-tests"
  "$TMP/vpn-tests" "$ROOT"
  swiftc -O -swift-version 5 -parse-as-library \
    "$ROOT/ThreeOneOSSix/helpers/AuroraModels.swift" \
    "$ROOT/ThreeOneOSSix/helpers/AuroraLicenseClient.swift" \
  "$ROOT/ThreeOneOSSix/helpers/AuroraLicenseTrust.swift" \
  "$ROOT/ThreeOneOSSix/helpers/AuroraLicenseReceipt.swift" \
  "$ROOT/Tests/LicenseProofFixture.swift" \
    "$ROOT/ThreeOneOSSix/helpers/AuroraRemotePolicy.swift" \
    "$ROOT/ThreeOneOSSix/helpers/AuroraRemotePolicyStore.swift" \
    "$ROOT/ThreeOneOSSix/helpers/AuroraCredentialStore.swift" \
    "$ROOT/ThreeOneOSSix/helpers/AuroraSession.swift" \
    "$ROOT/ThreeOneOSSix/helpers/AuroraVPNAccess.swift" \
    "$ROOT/Tests/session/main.swift" -o "$TMP/session-tests"
  "$TMP/session-tests"
fi

# The licence/remote-policy harness is the last Swift stage. It used to sit
# outside the host check, so on a Linux box that happens to have swiftc it ran
# after every expensive stage had already passed and then failed on the first
# `import Darwin`. Same probe, one answer.
if aurora_swift_apple_toolchain_available; then
  swiftc -O -swift-version 5 -parse-as-library \
    "$ROOT/ThreeOneOSSix/helpers/AuroraModels.swift" \
    "$ROOT/ThreeOneOSSix/helpers/AuroraLicenseClient.swift" \
    "$ROOT/ThreeOneOSSix/helpers/AuroraLicenseTrust.swift" \
    "$ROOT/ThreeOneOSSix/helpers/AuroraLicenseReceipt.swift" \
    "$ROOT/Tests/LicenseProofFixture.swift" \
    "$ROOT/ThreeOneOSSix/helpers/AuroraRemotePolicy.swift" \
    "$ROOT/ThreeOneOSSix/helpers/AuroraFileTransaction.swift" \
    "$ROOT/Tests/aurora/main.swift" \
    -o "$TMP/aurora-tests"
  "$TMP/aurora-tests"
else
  echo "SKIP: aurora Swift harness needs Xcode ($AURORA_SWIFT_SKIP_REASON); python gates above passed" >&2
fi
