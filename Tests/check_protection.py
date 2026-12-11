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
assert len(swift) == 13, swift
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
assert guard_names == ["ZGEvidence.c", "ZGGuard.c", "ZGGuard.h",
                       "ZGInternal.h", "ZGProbe.c", "ZGUtil.c"], guard_names
for name in guard_names:
    assert name in project, f"guard file not registered in pbxproj: {name}"
assert project.count("/* ZGGuard.c in Sources */") == 1
assert project.count("/* ZGProbe.c in Sources */") == 1
assert project.count("/* ZGEvidence.c in Sources */") == 1
assert project.count("/* ZGUtil.c in Sources */") == 1
assert '#import "Protection/Guard/ZGGuard.h"' in bridge

objc = (root / "ThreeOneOSSix/Protection/AuroraProtection.m").read_text()
assert "zg_guard_install(" in objc and "aurora_guard_mask" in objc
frida = (root / "ThreeOneOSSix/Protection/AuroraFridaWatch.swift").read_text()
assert "zg_guard_frida_seen()" in frida
assert "AuroraThreat.hostile" in center
assert "zg_guard_last_evidence()" in center

# The probes must not be able to kill a launch: no exit/abort in the guard.
for name in ["ZGGuard.c", "ZGProbe.c", "ZGEvidence.c", "ZGUtil.c"]:
    text = (guard_dir / name).read_text()
    for forbidden in ["exit(", "abort(", "assert(", "__builtin_trap", "kill("]:
        assert forbidden not in text, (name, forbidden)

# Balanced braces in the pbxproj is the cheapest parse proxy available offline.
assert project.count("{") == project.count("}"), "unbalanced pbxproj braces"
print("PASS: protection layer is wired, registered and free of stubs")
