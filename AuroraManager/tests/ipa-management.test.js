'use strict';

// Destructive fixtures are restricted to the disposable CI database.
if (process.env.TEST_ISOLATED_DB !== 'true' || new URL(process.env.DATABASE_URL || 'http://invalid').pathname !== '/aurora_ipa_ci') {
  throw new Error('Run only with TEST_ISOLATED_DB=true and the disposable aurora_ipa_ci database');
}
const assert = require('node:assert/strict');
const { once } = require('node:events');
const { randomUUID } = require('node:crypto');
const { pool } = require('../backend/config/database');
const { hashPassword, hashLicenseKey, encryptSecret, generateLicenseKey } = require('../backend/utils/crypto');
const { runMigrations } = require('../database/migrations/run');
const app = require('../backend/app');
const releaseID = '9c3df896-5f13-43ea-a135-1f9e53a7bf92';
let server;
let base;
let count = 0;
async function test(name, body) { await body(); count += 1; console.log(`PASS: ${name}`); }
async function request(method, route, body, session = {}, extra = {}) {
  const headers = { ...extra };
  if (session.cookie) headers.Cookie = session.cookie;
  if (session.csrf) headers['X-CSRF-Token'] = session.csrf;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const response = await fetch(base + route, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  return { status: response.status, data: await response.json(), headers: response.headers };
}
async function login(username, password) {
  const result = await request('POST', '/api/v1/auth/login', { username, password });
  assert.equal(result.status, 200);
  return { cookie: result.headers.get('set-cookie').split(';')[0], csrf: result.data.data.csrf_token };
}
const authBody = (key, extra = {}) => ({ key, hwid: 'synthetic-ipa-installation', platform: 'ios', version: '1.1', release_id: releaseID, ...extra });
async function run() {
  await runMigrations();
  // An already migrated deployment must be safe to migrate a second time.
  await runMigrations();
  await pool.query("UPDATE system_settings SET value = '1000'::jsonb WHERE key = 'api_rate_limit_per_minute'");
  const password = 'SyntheticIpaFixture123!';
  const passwordHash = await hashPassword(password);
  const users = {};
  for (const role of ['developer', 'admin', 'reseller']) {
    const result = await pool.query('INSERT INTO accounts (username, password_hash, role, unlimited_credit) VALUES ($1, $2, $3, TRUE) RETURNING id', [`ipa_ci_${role}`, passwordHash, role]);
    users[role] = result.rows[0].id;
  }
  server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  base = `http://127.0.0.1:${server.address().port}`;
  const dev = await login('ipa_ci_developer', password);
  const admin = await login('ipa_ci_admin', password);
  const reseller = await login('ipa_ci_reseller', password);
  const key = generateLicenseKey();
  await pool.query(`INSERT INTO licenses (key_hash, encrypted_key, plan, duration_seconds, created_by, owner_account_id) VALUES ($1,$2,'1day',86400,$3,$3)`, [hashLicenseKey(key), encryptSecret(key), users.developer]);
  let token;
  let future;
  await test('Management requires developer role and CSRF; sidebar source is developer-only', async () => {
    for (const session of [{}, admin, reseller]) {
      const expected = session.cookie ? 403 : 401;
      assert.equal((await request('GET', '/api/v1/ipa/releases', undefined, session)).status, expected);
      assert.equal((await request('POST', '/api/v1/ipa/releases', { version: '1.2', build_number: 46 }, session)).status, expected);
      assert.equal((await request('PATCH', `/api/v1/ipa/releases/${releaseID}`, { enabled: false }, session)).status, expected);
    }
    assert.equal((await request('PATCH', `/api/v1/ipa/releases/${releaseID}`, { enabled: false }, { cookie: dev.cookie })).status, 403);
    assert.equal((await request('GET', '/api/v1/ipa/releases', undefined, dev)).status, 200);
    const nav = require('node:fs').readFileSync(require('node:path').join(__dirname, '../frontend/js/app.js'), 'utf8');
    assert.match(nav, /path: '\/ipa-manage'.+roles: \['developer'\]/);
  });
  await test('Strict release creation, immutable version and safe HTTPS update links', async () => {
    for (const payload of [{ enabled: 'false' }, { version: '1.2' }, { update_url: 'http://invalid.example/update' }, { update_url: 'https://user:pass@invalid.example/update' }]) {
      assert.equal((await request('PATCH', `/api/v1/ipa/releases/${releaseID}`, payload, dev)).status, 400);
    }
    const created = await request('POST', '/api/v1/ipa/releases', { version: '1.2', build_number: 46, enabled: true }, dev);
    assert.equal(created.status, 201);
    future = created.data.data;
    assert.notEqual(future.id, releaseID);
    assert.equal((await request('POST', '/api/v1/ipa/releases', { version: '1.1', build_number: 999 }, dev)).status, 409);
  });
  await test('Public status shares only active announcements without account metadata', async () => {
    await pool.query('INSERT INTO announcements (title, content, severity, is_active, created_by) VALUES ($1,$2,$3,TRUE,$4),($5,$6,$3,FALSE,$4)', ['IPA announcement', 'Synthetic announcement content', 'warning', users.developer, 'Hidden fixture', 'Private inactive fixture']);
    const result = await request('GET', `/api/v1/ipa/status?release_id=${releaseID}`);
    assert.equal(result.status, 200);
    assert.equal(result.headers.get('cache-control'), 'no-store');
    assert.equal(result.data.data.access.allowed, true);
    assert.equal(result.data.data.release.version, '1.1');
    const announcements = result.data.data.announcements;
    assert(announcements.some((item) => item.title === 'IPA announcement'));
    assert(!announcements.some((item) => item.title === 'Hidden fixture'));
    assert(!announcements.some((item) => 'created_by_username' in item || 'created_by' in item));
    const unknown = await request('GET', `/api/v1/ipa/status?release_id=${randomUUID()}`);
    assert.equal(unknown.data.data.access.code, 'UPDATE_REQUIRED');
  });
  await test('Activation binds server release identity and bypasses unrelated legacy minimum version', async () => {
    await pool.query(`UPDATE system_settings SET value = '"3.2.17"'::jsonb WHERE key = 'min_app_version'`);
    for (const extra of [{ release_id: undefined }, { release_id: randomUUID() }, { version: '1.2' }]) {
      const result = await request('POST', '/api/v1/ipa/license/activate', authBody(key, extra));
      assert.equal(result.status, 426);
    }
    const result = await request('POST', '/api/v1/ipa/license/activate', authBody(key));
    assert.equal(result.status, 200);
    token = result.data.data.session_token;
    assert.equal(result.data.data.ipa_release_id, releaseID);
    assert.equal(result.data.data.ipa_version, '1.1');
    const row = (await pool.query('SELECT ipa_release_id FROM license_sessions WHERE ipa_release_id = $1', [releaseID])).rows[0];
    assert.equal(row.ipa_release_id, releaseID);
  });
  const heartbeat = (extra = {}, path = '/api/v1/ipa/license/heartbeat', usedToken = token) => request('POST', path, authBody(undefined, extra), {}, { Authorization: `Bearer ${usedToken}` });
  await test('Heartbeat requires matching compiled release, including valid future IDs', async () => {
    assert.equal((await heartbeat()).status, 200);
    assert.equal((await heartbeat({ version: '1.2' })).status, 426);
    assert.equal((await heartbeat({ version: '1.2', release_id: future.id })).status, 426);
    const validation = await request('POST', '/api/v1/ipa/license/validate', authBody(key));
    assert.equal(validation.status, 200);
    assert.equal(validation.data.data.ipa_release_id, releaseID);
  });
  await test('Disabling 1.1 blocks new sessions, existing sessions and legacy endpoint replay', async () => {
    assert.equal((await request('PATCH', `/api/v1/ipa/releases/${releaseID}`, { enabled: false, update_url: 'https://example.invalid/aurora/update' }, dev)).status, 200);
    const status = await request('GET', `/api/v1/ipa/status?release_id=${releaseID}`);
    assert.equal(status.data.data.access.code, 'UPDATE_REQUIRED');
    assert.equal(status.data.data.access.allowed, false);
    for (const endpoint of ['activate', 'validate']) {
      const result = await request('POST', `/api/v1/ipa/license/${endpoint}`, authBody(key));
      assert.equal(result.status, 426);
    }
    for (const path of ['/api/v1/ipa/license/heartbeat', '/api/v1/license/heartbeat']) {
      assert.equal((await heartbeat({ version: '1.2', release_id: future.id }, path)).status, 426);
    }
    await request('PATCH', `/api/v1/ipa/releases/${releaseID}`, { enabled: true }, dev);
    assert.equal((await heartbeat()).status, 200);
  });
  await test('Both maintenance switches block IPA and Settings-start heartbeats; expired maintenance clears', async () => {
    for (const scope of ['website', 'api']) {
      await pool.query(`UPDATE maintenance_settings SET ${scope}_enabled = TRUE, ${scope}_message = 'Synthetic IPA maintenance', ${scope}_expires_at = NULL WHERE id = 1`);
      const result = await request('GET', `/api/v1/ipa/status?release_id=${releaseID}`);
      assert.equal(result.data.data.access.code, 'MAINTENANCE');
      assert.equal(result.data.data.maintenance.message, 'Synthetic IPA maintenance');
      assert.equal((await heartbeat()).status, 503);
      assert.equal((await heartbeat({}, '/api/v1/license/heartbeat')).status, 503);
      assert.equal((await request('POST', '/api/v1/ipa/license/activate', authBody(key))).status, 503);
      await pool.query(`UPDATE maintenance_settings SET ${scope}_expires_at = NOW() - INTERVAL '1 second' WHERE id = 1`);
      assert.equal((await request('GET', `/api/v1/ipa/status?release_id=${releaseID}`)).data.data.access.allowed, true);
      await pool.query(`UPDATE maintenance_settings SET ${scope}_enabled = FALSE WHERE id = 1`);
    }
  });
  await test('Legacy clients remain compatible but generic sessions cannot authorize managed IPA', async () => {
    const legacy = await request('POST', '/api/v1/license/activate', authBody(key, { version: '3.2.17', release_id: undefined }));
    assert.equal(legacy.status, 200);
    assert.equal(legacy.data.data.ipa_release_id, undefined);
    assert.equal((await heartbeat({}, '/api/v1/ipa/license/heartbeat', legacy.data.data.session_token)).status, 426);
  });
  const crypto = require('node:crypto');
  const proof = require('../backend/services/licenseProofService');
  const v2root = '/api/v1/ipa/v2/license';
  let v2token;
  async function challenge(action, body, usedToken) {
    const response = await request('POST', `${v2root}/challenge`, { ...body, action }, {}, usedToken ? { Authorization: `Bearer ${usedToken}` } : {});
    assert.equal(response.status, 200);
    return response.data.data.nonce;
  }
  async function protectedCall(action, body, usedToken) {
    const nonce = await challenge(action, body, usedToken);
    return request('POST', `${v2root}/${action}`, { ...body, request_nonce: nonce }, {}, usedToken ? { Authorization: `Bearer ${usedToken}` } : {});
  }
  await test('Protocol 2 signs a fresh, expiring receipt bound to the request, release, device and token', async () => {
    const response = await protectedCall('activate', authBody(key));
    assert.equal(response.status, 200);
    const data = response.data.data;
    v2token = data.session_token;
    assert.equal(data.request_protocol, 2);
    const [header, payload, signature] = data.license_receipt.split('.');
    assert(crypto.verify(null, Buffer.from(`${header}.${payload}`), crypto.createPublicKey(proof.signer().key), Buffer.from(signature, 'base64url')));
    const claims = JSON.parse(Buffer.from(payload, 'base64url'));
    assert.equal(claims.ipa_release_id, releaseID);
    assert.equal(claims.hwid_sha256, proof.sha256(authBody(key).hwid));
    assert.equal(claims.session_sha256, proof.sha256(v2token));
    assert(claims.exp > claims.iat);
    assert.equal(claims.session_expires_at, data.session_expires_at);
  });
  await test('One-time nonce consumption is atomic across concurrent requests', async () => {
    const body = authBody(undefined);
    const nonce = await challenge('heartbeat', body, v2token);
    const responses = await Promise.all([0,1].map(() => request('POST', `${v2root}/heartbeat`, { ...body, request_nonce: nonce }, {}, { Authorization: `Bearer ${v2token}` })));
    assert.deepEqual(responses.map((item) => item.status).sort(), [200, 409]);
    assert.equal(responses.find((item) => item.status === 409).data.code, 'NONCE_REPLAY');
  });
  await test('Nonces reject request-context changes and expire according to the server clock', async () => {
    const body = authBody(undefined);
    const nonce = await challenge('heartbeat', body, v2token);
    const changed = await request('POST', `${v2root}/heartbeat`, { ...body, hwid: 'different-synthetic-device', request_nonce: nonce }, {}, { Authorization: `Bearer ${v2token}` });
    assert.equal(changed.status, 409);
    await pool.query("UPDATE license_request_nonces SET expires_at = NOW() - INTERVAL '1 second' WHERE nonce_hash = $1", [proof.sha256(nonce)]);
    const expired = await request('POST', `${v2root}/heartbeat`, { ...body, request_nonce: nonce }, {}, { Authorization: `Bearer ${v2token}` });
    assert.equal(expired.status, 409);
    assert.equal((await request('POST', `${v2root}/heartbeat`, body, {}, { Authorization: `Bearer ${v2token}` })).data.code, 'NONCE_REQUIRED');
  });
  await test('A stored protocol 2 session cannot downgrade through a legacy endpoint', async () => {
    assert.equal((await heartbeat({}, '/api/v1/ipa/license/heartbeat', v2token)).data.code, 'INVALID_SESSION');
    assert.equal((await heartbeat({}, '/api/v1/license/heartbeat', v2token)).data.code, 'INVALID_SESSION');
    const legacyInV2 = await protectedCall('heartbeat', authBody(undefined), token);
    assert.equal(legacyInV2.data.code, 'INVALID_SESSION');
  });
  await test('Protocol 2 still enforces maintenance and release disable decisions', async () => {
    await request('PATCH', `/api/v1/ipa/releases/${releaseID}`, { enabled: false }, dev);
    const rejected = await protectedCall('heartbeat', authBody(undefined), v2token);
    assert.equal(rejected.data.code, 'UPDATE_REQUIRED');
    await request('PATCH', `/api/v1/ipa/releases/${releaseID}`, { enabled: true }, dev);
    const body = authBody(undefined);
    const nonce = await challenge('heartbeat', body, v2token);
    await pool.query("UPDATE maintenance_settings SET api_enabled = TRUE, api_message = 'Synthetic maintenance', api_expires_at = NULL WHERE id = 1");
    assert.equal((await request('POST', `${v2root}/heartbeat`, { ...body, request_nonce: nonce }, {}, { Authorization: `Bearer ${v2token}` })).data.code, 'MAINTENANCE');
    await pool.query('UPDATE maintenance_settings SET api_enabled = FALSE WHERE id = 1');
    assert.equal((await request('POST', `${v2root}/heartbeat`, { ...body, request_nonce: nonce }, {}, { Authorization: `Bearer ${v2token}` })).data.code, 'NONCE_REPLAY');
  });
  await test('Key ban and logout still revoke managed sessions; developer actions audited', async () => {
    await pool.query("UPDATE licenses SET status = 'banned' WHERE key_hash = $1", [hashLicenseKey(key)]);
    const rejected = await heartbeat();
    assert.equal(rejected.data.code, 'KEY_BANNED');
    assert.equal((await request('POST', '/api/v1/ipa/license/logout', {}, {}, { Authorization: `Bearer ${token}` })).status, 200);
    assert.equal((await heartbeat()).data.code, 'INVALID_SESSION');
    const audit = await pool.query("SELECT * FROM audit_logs WHERE action IN ('ipa.release.updated', 'ipa.release.created')");
    assert(audit.rows.length >= 3);
    assert(!JSON.stringify(audit.rows).includes(token));
  });
  console.log(`PASS: ${count} IPA management integration scenarios on PostgreSQL`);
}
run().catch((error) => { console.error(error); process.exitCode = 1; }).finally(async () => {
  if (server) { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
  await pool.end();
});
