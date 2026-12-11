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

# Evidence must be collectable from the device itself: UIFileSharingEnabled is
# on, so Documents is browsable in Files.app and the trail has to be there.
# All five locations are contractual — dropping one is a silent regression.
evidence = (guard_dir / "ZGEvidence.c").read_text()
for location in ['"/Documents"', '"/Documents/VLIZER"', '"/Library/Caches/VLIZER"',
                 '"/Library/Application Support/VLIZER"']:
    assert location in evidence, location
assert 'TMPDIR' in evidence or 'VLIZER"' in evidence

# The body must stay counters-only: a document that names the probe that fired
# is a map to the patch.
assert '\\"c0\\":%u' in evidence and '\\"c1\\":%u' in evidence and '\\"c4\\":%u' in evidence
for probe_name in ["frida", "gum-js-loop", "inline-hook", "proxy"]:
    assert probe_name not in evidence, probe_name

# The licence chain must be reachable from the install path. Nothing in the app
# calls AuroraPremiumGate, so if the guard stops referencing the licence layer
# the linker quietly drops ZGLicense -> ZGVM -> ZGCrypto and the .zvm ships as
# an unread resource: a binary with a VM that is not in it.
guard_core = (guard_dir / "ZGGuard.c").read_text()
assert "zg_license_install" in guard_core, "licence layer is not linked from the guard"
assert "zg_vm_load_bundle" in (guard_dir / "ZGLicense.c").read_text()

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

# The session seal must be stamped by the store and demanded by every paid call
# site. Before this existed the licence chain compiled and did nothing: the app
# asked a Swift boolean, so one patched property opened the paid surface.
assert "zg_access_stamp(" in bridge_gate and "zg_access_allow(" in bridge_gate
session_store = (root / "ThreeOneOSSix/helpers/AuroraSession.swift").read_text()
assert session_store.count("AuroraAccess.stamp(") == 2, \
    "login and every heartbeat must stamp the session"
assert "AuroraAccess.clear()" in session_store, "sign-out must drop the seal"
vpn_manager = (root / "ThreeOneOSSix/helpers/AuroraVPNManager.swift").read_text()
assert "AuroraAccess.require(UInt32(ZGAccessOpVPN))" in vpn_manager
models = (root / "ThreeOneOSSix/helpers/AuroraModels.swift").read_text()
assert "AuroraAccess.require(UInt32(ZGAccessOpPremium))" in models
assert "AuroraAccess.isUnlocked" in content, "the root view must consult the seal"
gate_source = (guard_dir / "ZGGate.c").read_text()
assert "zg_access_open(" in gate_source and "zg_access_check(" in gate_source
assert "if (expires_unix <= (int64_t)time(NULL)) return false;" in gate_source, \
    "an expired session must never seal"
assert (root / "Tests/access_seal_harness.c").is_file()
assert (root / "Tests/check_access_seal.py").is_file()
assert "check_access_seal.py" in workflow
