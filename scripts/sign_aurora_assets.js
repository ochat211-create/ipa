#!/usr/bin/env node
'use strict';
// Owner build operation. The private key is never copied into the repository.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const root = path.resolve(__dirname, '..');
const filename = process.argv[2];
if (!filename) throw new Error('Usage: node scripts/sign_aurora_assets.js /absolute/path/to/license-signing.pem');
const key = crypto.createPrivateKey(fs.readFileSync(filename));
const trust = JSON.parse(fs.readFileSync(path.join(root, 'Config/license-public-key.json')));
if (key.asymmetricKeyType !== 'ed25519' || crypto.createPublicKey(key).export({ format: 'jwk' }).x !== trust.raw_base64url) throw new Error('Signing key does not match the pinned public key');
const sources = {
  'vpn/manifest.json': 'VPN/manifest.json', 'vpn/profile.bpf': 'VPN/Tubebong.bpf', 'vpn/config.json': 'VPN/config.json',
  'patch/manifest.json': 'file/manifest.json', 'patch/Assembly-CSharp-patch.bytes': 'file/Assembly-CSharp-patch.bytes',
  'patch/localConfig.json': 'file/localConfig.json', 'legal/LICENSE': 'Legal/LICENSE', 'legal/NOTICE.md': 'Legal/NOTICE.md',
  'legal/sing-box-LICENSE.txt': 'Legal/sing-box-LICENSE.txt', 'legal/Go-LICENSE.txt': 'Legal/Go-LICENSE.txt',
};
const hashes = {};
for (const name of Object.keys(sources).sort()) hashes[name] = crypto.createHash('sha256').update(fs.readFileSync(path.join(root, sources[name]))).digest('hex');
const payload = JSON.stringify({ version: 1, files: hashes });
const signature = crypto.sign(null, Buffer.from('AURORA-ASSETS-V1\n' + payload), key).toString('base64');
fs.writeFileSync(path.join(root, 'Config/asset-manifest.json'), JSON.stringify({ key_id: trust.key_id, payload, signature }, null, 2) + '\n');
console.log('Signed asset manifest with public key ID:', trust.key_id);
