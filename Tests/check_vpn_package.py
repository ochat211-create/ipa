from pathlib import Path
import hashlib, importlib.util, plistlib, struct, sys

root = Path(__file__).resolve().parent.parent
app = Path(sys.argv[1])
extension = app/'PlugIns/AuroraVPN.appex'
assert (extension/'AuroraVPN').is_file(), 'VPN executable missing'
info = plistlib.loads((extension/'Info.plist').read_bytes())
assert info['CFBundleIdentifier'] == 'com.aurora.ios.vpn'
assert info['NSExtension']['NSExtensionPointIdentifier'] == 'com.apple.networkextension.packet-tunnel'
assert info['NSExtension']['NSExtensionPrincipalClass'] == 'AuroraVPN.PacketTunnelProvider'
host = plistlib.loads((app/'Info.plist').read_bytes())
assert info['CFBundleVersion'] == host['CFBundleVersion']
spec = importlib.util.spec_from_file_location('assets', root/'scripts/build_aurora_assets.py')
assets = importlib.util.module_from_spec(spec)
spec.loader.exec_module(assets)

def section(binary):
    raw = binary.read_bytes()
    assert struct.unpack_from('<I', raw)[0] == 0xfeedfacf, 'Expected a thin 64-bit Mach-O executable'
    count = struct.unpack_from('<I', raw, 16)[0]
    cursor = 32
    for _ in range(count):
        command, size = struct.unpack_from('<II', raw, cursor)
        assert size >= 8 and cursor + size <= len(raw)
        if command == 0x19:
            sections = struct.unpack_from('<I', raw, cursor + 64)[0]
            assert 72 + sections * 80 <= size
            for index in range(sections):
                start = cursor + 72 + index * 80
                name = raw[start:start+16].split(b'\0')[0]
                segment = raw[start+16:start+32].split(b'\0')[0]
                if segment == b'__TEXT' and name == b'__aurora_assets':
                    length = struct.unpack_from('<Q', raw, start+40)[0]
                    offset = struct.unpack_from('<I', raw, start+48)[0]
                    assert 0 < length <= 4*1024*1024 and offset+length <= len(raw)
                    return raw[offset:offset+length]
        cursor += size
    raise AssertionError('Embedded asset section missing: '+str(binary))

for bundle, executable, role in [(app,'Aurora','host'), (extension,'AuroraVPN','vpn')]:
    for forbidden in ['file','VPN','Legal']:
        assert not (bundle/forbidden).exists(), forbidden+' directory must not be copied into '+bundle.name
    binary_assets = section(bundle/executable)
    assert binary_assets == assets.archive(role), role+' archive differs from source'
    archive = plistlib.loads(binary_assets)
    for name, source in assets.inputs(role).items():
        data = archive['files'][name]
        assert data == source.read_bytes(), name+' changed during packaging'
        assert hashlib.sha256(data).hexdigest() == archive['sha256'][name]
for path in ['ThreeOneOSSix/ThreeOneOSSix.entitlements','AuroraVPN/AuroraVPN.entitlements']:
    entitlement = plistlib.loads((root/path).read_bytes())
    assert entitlement['com.apple.developer.networking.networkextension'] == ['packet-tunnel-provider']
    assert entitlement['keychain-access-groups'] == ['$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)', '$(AppIdentifierPrefix)com.aurora.ios.vpn-access']
print('PASS: no file/VPN/Legal directories; host and extension contain exact assets in Mach-O sections; VPN plugin and licenses retained')
