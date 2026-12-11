#!/usr/bin/env python3
"""Build deterministic binary plists for the host and VPN Mach-O sections.

These are linked data, not encryption or a secret store. Source inputs remain
in the repository; Xcode must not copy their directories into the app bundle.
"""
from pathlib import Path
import argparse, hashlib, plistlib, json, subprocess

ROOT = Path(__file__).resolve().parent.parent

def inputs(role):
    files = {
        'vpn/manifest.json': ROOT/'VPN/manifest.json',
        'vpn/profile.bpf': ROOT/'VPN/Tubebong.bpf',
        'vpn/config.json': ROOT/'VPN/config.json',
    }
    if role == 'host':
        for name in ['manifest.json', 'Assembly-CSharp-patch.bytes', 'localConfig.json']:
            files['patch/'+name] = ROOT/'file'/name
        for name in ['LICENSE', 'NOTICE.md', 'sing-box-LICENSE.txt', 'Go-LICENSE.txt']:
            files['legal/'+name] = ROOT/'Legal'/name
    elif role != 'vpn':
        raise ValueError('Unknown archive role')
    return files

def archive(role):
    files = {name: path.read_bytes() for name, path in inputs(role).items()}
    if any(not value for value in files.values()):
        raise ValueError('Empty embedded asset')
    subprocess.run(['node', str(ROOT/'scripts/verify_asset_manifest.js')], check=True, capture_output=True)
    signature = json.loads((ROOT/'Config/asset-manifest.json').read_text())
    signed_hashes = json.loads(signature['payload'])['files']
    if any(signed_hashes.get(name) != hashlib.sha256(data).hexdigest() for name,data in files.items()):
        raise ValueError('Asset bytes do not match their signed manifest; owner must sign the updated assets')
    return plistlib.dumps({'version': 1, 'files': files, 'signed_manifest': signature,
                          'sha256': {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}},
                         fmt=plistlib.FMT_BINARY, sort_keys=True)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output-dir', type=Path, default=ROOT/'Vendor')
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for role, name in [('host', 'AuroraHostAssets.bin'), ('vpn', 'AuroraVPNAssets.bin')]:
        data = archive(role)
        (args.output_dir/name).write_bytes(data)
        print(role, len(data), 'bytes;', len(inputs(role)), 'embedded assets')

if __name__ == '__main__':
    main()
