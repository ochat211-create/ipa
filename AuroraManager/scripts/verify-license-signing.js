'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { signer } = require('../backend/services/licenseProofService');
const { encryptSecret } = require('../backend/utils/crypto');
const { pool } = require('../backend/config/database');
try {
  const { key, keyID } = signer();
  if (process.argv.includes('--backup')) {
    const directory = path.resolve(__dirname, '../backups');
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const filename = path.join(directory, `license-signing_${stamp}.enc`);
    const ciphertext = encryptSecret(key.export({ type: 'pkcs8', format: 'pem' }));
    fs.writeFileSync(filename, ciphertext, { mode: 0o600, flag: 'wx' });
    console.log('Encrypted signing-key backup:', filename);
  }
  console.log('License signing key verified; public key ID:', keyID);
} catch (error) { console.error(error.code || 'SIGNING_UNAVAILABLE'); process.exitCode = 1; }
pool.end();
