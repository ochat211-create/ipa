'use strict';
const { pool } = require('../backend/config/database');
const env = require('../backend/config/env');
const assert = require('node:assert/strict');
async function verify() {
  const id = '9c3df896-5f13-43ea-a135-1f9e53a7bf92';
  const result = await pool.query('SELECT version, build_number FROM ipa_releases WHERE id = $1', [id]);
  assert.equal(result.rows[0]?.version, '1.1');
  assert.equal(result.rows[0]?.build_number, 45);
  const nonce = await pool.query("SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'license_request_nonces'");
  assert.equal(nonce.rowCount, 1, 'License nonce migration missing');
  let response;
  // PM2 returns before Express necessarily finishes its database startup check.
  for (let attempt = 0; attempt < 10; attempt += 1) {
    try {
      response = await fetch(`http://127.0.0.1:${env.port}/api/v1/ipa/status?release_id=${id}`, { signal: AbortSignal.timeout(3000) });
      if (response.ok) break;
    } catch { }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  assert(response?.ok, 'Live IPA status endpoint unavailable');
  const payload = await response.json();
  assert.equal(payload.data?.release?.id, id);
  assert.equal(payload.data?.release?.version, '1.1');
  assert.equal(payload.data?.license_security?.protocol_2_ready, true, 'Signed license protocol is unavailable');
  const { keyID } = require('../backend/services/licenseProofService').signer();
  assert.equal(payload.data.license_security.key_id, keyID);
  console.log(`IPA management active: version 1.1, ${payload.data.access.code}`);
}
verify().catch((error) => { console.error(`IPA management verification failed: ${error.code || error.message}`); process.exitCode = 1; }).finally(() => pool.end());
