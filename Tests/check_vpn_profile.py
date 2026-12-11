from pathlib import Path
import copy, hashlib, importlib.util, json

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('profile', root/'scripts/prepare_aurora_vpn.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
raw = (root/'VPN/Tubebong.bpf').read_bytes()
name, original = module.decode(raw)
normalized, changes = module.normalize(copy.deepcopy(original))
manifest = json.loads((root/'VPN/manifest.json').read_bytes())
config = (root/'VPN/config.json').read_bytes()
assert manifest['name'] == 'AURORA BYPASS'
assert manifest['source_name'] == name == 'Tubebong'
assert manifest['source_sha256'] == hashlib.sha256(raw).hexdigest()
assert manifest['configuration_sha256'] == hashlib.sha256(config).hexdigest()
assert json.loads(config) == normalized
assert normalized['route'] == original['route'] and normalized['dns'] == original['dns']
assert changes == manifest['normalizations']
assert any(value['type'] == 'tun' for value in normalized['inbounds'])
assert normalized['outbounds'][0]['default'] == 'direct'
assert module.jsonc('{"url":"https://example.test/a//b", /* comment */ "x":[1,2,],}') == {'url':'https://example.test/a//b', 'x':[1,2]}
for invalid in [b'', b'\x03\x02'+raw[2:], raw[:20]]:
    try:
        module.decode(invalid)
        raise AssertionError('Invalid BPF accepted')
    except (ValueError, EOFError):
        pass
referenced = copy.deepcopy(original)
referenced['route']['final'] = 'block'
try:
    module.normalize(referenced)
    raise AssertionError('Referenced block outbound silently removed')
except ValueError:
    pass
print('PASS: original BPF, normalized configuration, hashes, preserved rules and invalid profile rejection')
