'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { decryptSecret } = require('../backend/utils/crypto');
const { pool } = require('../backend/config/database');
try {
  const backup = process.argv[2];
  if (!backup) throw new Error('Usage: node scripts/restore-license-signing.js encrypted-backup-file');
  const output = process.env.AURORA_LICENSE_SIGNING_KEY_PATH || path.resolve(__dirname, '../secrets/license-signing.pem');
  if (fs.existsSync(output)) throw new Error('Refusing to overwrite an existing signing key');
  const privateKey = crypto.createPrivateKey(decryptSecret(fs.readFileSync(backup, 'utf8')));
  const expected = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../config/license-public-key.json')));
  const raw = crypto.createPublicKey(privateKey).export({ format: 'jwk' }).x;
  if (privateKey.asymmetricKeyType !== 'ed25519' || raw !== expected.raw_base64url) throw new Error('Backup does not match the pinned public key');
  fs.mkdirSync(path.dirname(output), { mode: 0o700, recursive: true });
  fs.writeFileSync(output, privateKey.export({ type: 'pkcs8', format: 'pem' }), { flag: 'wx', mode: 0o600 });
  console.log('Signing key restored and public pin verified');
} catch (error) { console.error(error.message || 'RESTORE_FAILED'); process.exitCode = 1; }
pool.end();
