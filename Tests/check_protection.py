#!/usr/bin/env python3
"""Static wiring checks for the protection layer. Runs on Linux; the compile
and runtime checks stay with xcodebuild on macOS."""
from pathlib import Path
import json
import plistlib
import sys

root = Path(__file__).resolve().parent.parent
project = (root / "ThreeOneOSSix.xcodeproj/project.pbxproj").read_text()

swift = sorted(p.name for p in (root / "ThreeOneOSSix/Protection").glob("*.swift"))
objc = sorted(p.name for p in (root / "ThreeOneOSSix/Protection").glob("*.m"))
assert len(swift) == 14, swift
assert len(objc) == 1, objc

for name in swift + objc:
    assert name in project, f"not registered in pbxproj: {name}"
    assert project.count(name) >= 2, f"missing build-file or group entry: {name}"

bridge = (root / "ThreeOneOSSix/ThreeOneOSSix-Bridging-Header.h").read_text()
assert '#import "Protection/AuroraProtection.h"' in bridge

app = (root / "ThreeOneOSSix/App.swift").read_text()
assert "AuroraProtectionCenter.start()" in app
content = (root / "ThreeOneOSSix/ContentView.swift").read_text()
assert "AuroraProtectionCenter.recheck()" in content

entitlements = plistlib.loads((root / "ThreeOneOSSix/ThreeOneOSSix.entitlements").read_bytes())
assert entitlements.get("com.apple.developer.devicecheck.appattest-environment") == "production"

assert '"-sectcreate", "__RESTRICT", "__restrict"' in project
assert (root / "Vendor/__restrict").is_file()
assert (root / "scripts/harden_ipa.sh").is_file()
assert (root / "scripts/macho_tools.py").is_file()
assert (root / "scripts/seal_assets.py").is_file()
assert (root / "scripts/build_obfuscated.sh").is_file()
assert (root / "scripts/image_manifest.py").is_file()
assert (root / "scripts/link_order.py").is_file()
vmsrc = (root / "ThreeOneOSSix/Protection/AuroraVerdictVM.swift").read_text()
assert "case loadAsset" in vmsrc and "mbaAdd" in vmsrc
center = (root / "ThreeOneOSSix/Protection/AuroraProtectionCenter.swift").read_text()
assert "AuroraVerdictVM.verdict" in center
assert "AuroraFridaWatch.evaluate()" in center
gate = (root / "ThreeOneOSSix/Protection/AuroraPremiumGate.swift").read_text()
assert "case .refuse" in gate and "while true" in gate

for rel in ["ThreeOneOSSix/Protection/AuroraProtection.m",
            "ThreeOneOSSix/Protection/AuroraProtectionCenter.swift"]:
    text = (root / rel).read_text()
    assert "TODO" not in text and "fatalError" not in text, rel

# The C guard core lives in Protection/Guard so the counts above keep describing
# the original Swift/ObjC layer only. Every file there must still be registered,
# and the layer must be reachable from the one header the Swift side imports.
guard_dir = root / "ThreeOneOSSix/Protection/Guard"
guard_names = sorted(p.name for p in guard_dir.iterdir() if p.is_file())
assert guard_names == ["Aurora.zvm", "ZGCrypto.c", "ZGCrypto.h", "ZGEvidence.c",
                       "ZGGate.c", "ZGGuard.c", "ZGGuard.h", "ZGInternal.h",
                       "ZGLicense.c", "ZGLicense.h", "ZGProbe.c", "ZGTamper.c",
                       "ZGUtil.c", "ZGVM.c", "ZGVM.h", "zgvm_map.h"], guard_names
for name in guard_names:
    assert name in project, f"guard file not registered in pbxproj: {name}"
for source in ["ZGGuard.c", "ZGProbe.c", "ZGEvidence.c", "ZGUtil.c", "ZGTamper.c",
               "ZGGate.c", "ZGCrypto.c", "ZGLicense.c", "ZGVM.c"]:
    assert project.count(f"/* {source} in Sources */") == 1, source
assert '#import "Protection/Guard/ZGGuard.h"' in bridge

objc = (root / "ThreeOneOSSix/Protection/AuroraProtection.m").read_text()
assert "zg_guard_install(" in objc and "aurora_guard_mask" in objc
frida = (root / "ThreeOneOSSix/Protection/AuroraFridaWatch.swift").read_text()
assert "zg_guard_frida_seen()" in frida
assert "AuroraThreat.hostile" in center
assert "zg_guard_last_evidence()" in center

# The probes must not be able to kill a launch: no exit/abort in the guard.
for name in ["ZGGuard.c", "ZGProbe.c", "ZGEvidence.c", "ZGUtil.c", "ZGTamper.c",
             "ZGGate.c", "ZGCrypto.c", "ZGLicense.c", "ZGVM.c"]:
    text = (guard_dir / name).read_text()
    for forbidden in ["exit(", "abort(", "assert(", "__builtin_trap", "kill("]:
        assert forbidden not in text, (name, forbidden)

# Evidence must never be written where the user (and therefore the attacker) can
# browse it: UIFileSharingEnabled is on, so Documents is a visible folder.
evidence = (guard_dir / "ZGEvidence.c").read_text()
assert '"/Documents"' not in evidence and '"/Documents/VLIZER"' not in evidence
assert "/Library/Caches/VLIZER" in evidence and "VLIZER" in evidence

# The premium decision must be taken in C, not in a Swift property.
gate = (guard_dir / "ZGGate.c").read_text()
assert "zg_gate_open(" in gate and "zg_gate_check(" in gate
assert "zg_gate_allow(UInt32(ZGGateOpPremium))" in center
premium = (root / "ThreeOneOSSix/Protection/AuroraPremiumGate.swift").read_text()
assert "zg_gate_open(UInt32(ZGGateOpPremium))" in premium and "zg_gate_check(UInt32(ZGGateOpPremium), token)" in premium

# Endpoints are sealed in C. The plaintext fallback in these two files only
# exists for the standalone Swift test build, which has no bridging header, so it
# must sit inside the branch the app target never compiles.
for relative in ["ThreeOneOSSix/helpers/AuroraLicenseClient.swift",
                 "ThreeOneOSSix/helpers/AuroraRemotePolicy.swift"]:
    text = (root / relative).read_text()
    assert "zg_sealed(" in text, relative
    head, separator, tail = text.partition("#else")
    assert separator, relative
    assert "sslip.io" not in head, relative
    assert "sslip.io" in tail, relative
assert "zg_sealed" in (guard_dir / "ZGGate.c").read_text()
assert "AURORA_GUARD," in project, "app target must define the AURORA_GUARD condition"

# The post-build step that fills the baseline slot must exist and be referenced.
assert (root / "scripts/zg_embed_text_hash.py").is_file()
assert (root / "scripts/seal_runtime_strings.py").is_file()
assert (root / "scripts/check_sealed_endpoints.py").is_file()
harden = (root / "scripts/harden_ipa.sh").read_text()
assert "zg_embed_text_hash.py" in harden
workflow = (root / ".github/workflows/build-unsigned-ipa.yml").read_text()
assert "zg_embed_text_hash.py" in workflow and "check_sealed_endpoints.py" in workflow

# Balanced braces in the pbxproj is the cheapest parse proxy available offline.
assert project.count("{") == project.count("}"), "unbalanced pbxproj braces"
print("PASS: protection layer is wired, registered and free of stubs")

# The licence decision must be C + bytecode, not a Swift method. The program
# image ships as a bundle resource, so a build that forgets it is caught here
# rather than shipping a binary whose premium gate denies everybody.
assert project.count("/* Aurora.zvm in Resources */") == 1
assert (guard_dir / "Aurora.zvm").is_file()
assert (guard_dir / "zgvm_map.h").is_file()
assembly = (root / "tools/zaka-vm/programs/entitlement.zvm").read_text()
assert "host #0" in assembly and "cmpgt" in assembly
license = (guard_dir / "ZGLicense.c").read_text()
assert "zg_ed25519_verify(" in license and "zg_vm_run(" in license
bridge_gate = (root / "ThreeOneOSSix/Protection/AuroraLicenseGate.swift").read_text()
assert "zg_gate_open_license(" in bridge_gate and "zg_gate_check_license(" in bridge_gate
assert "AuroraLicenseGate.evaluate(" in premium
assert "AuroraLicenseGate.hasGrant" in premium
