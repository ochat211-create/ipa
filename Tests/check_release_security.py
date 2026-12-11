"""Release packaging checks, not authentic-binary attestation or anti-analysis."""
from pathlib import Path
import json, plistlib, re, sys

root = Path(__file__).resolve().parent.parent
for relative in ['ThreeOneOSSix/ThreeOneOSSix.entitlements', 'AuroraVPN/AuroraVPN.entitlements']:
    entitlements = plistlib.loads((root/relative).read_bytes())
    for flag in ['get-task-allow', 'com.apple.security.get-task-allow', 'task_for_pid-allow', 'run-unsigned-code', 'dynamic-codesigning', 'com.apple.security.cs.allow-jit', 'com.apple.security.cs.disable-library-validation']:
        assert entitlements.get(flag) is not True, (relative, 'debug entitlement', flag)

trust = json.loads((root/'Config/license-public-key.json').read_text())
swift = (root/'ThreeOneOSSix/helpers/AuroraLicenseTrust.swift').read_text()
assert f'keyID = "{trust["key_id"]}"' in swift
assert f'publicKeyBase64URL = "{trust["raw_base64url"]}"' in swift
assert trust['algorithm'] == 'Ed25519'

if len(sys.argv) > 1:
    app = Path(sys.argv[1])
    assert app.is_dir()
    for path in app.rglob('*'):
        if not path.is_file(): continue
        name = path.name.lower()
        assert not name.startswith('.env') and path.suffix.lower() not in {'.p12','.p8','.key','.o','.a','.dsym','.map'}, ('private/development file in IPA', path)
        raw = path.read_bytes()
        assert not re.search(rb'-----BEGIN (?:RSA |EC )?PRIVATE KEY-----\s+[A-Za-z0-9+/=\r\n]{40,}\s+-----END (?:RSA |EC )?PRIVATE KEY-----', raw), ('private key in IPA', path)
    vpn = (app/'PlugIns/AuroraVPN.appex/AuroraVPN').read_bytes()
    assert b'VPN engine: %{private}@' not in vpn, 'Detailed engine diagnostics remain in Release'
    print('PASS: Release contains no private key material, developer artifacts or detailed engine logs')
print('PASS: source entitlements exclude debugging privileges; native/server public verification pins match')
