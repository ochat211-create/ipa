'use strict';

const assert = require('node:assert/strict');
const path = require('node:path');
require('dotenv').config({ path: path.resolve(__dirname, '../.env') });
const { pool } = require('../backend/config/database');
const env = require('../backend/config/env');

const BASE = process.env.TEST_BASE_URL || `http://127.0.0.1:${env.port}`;

class SessionClient {
  constructor() {
    this.cookie = '';
    this.csrf = '';
    this.user = null;
  }

  async req(method, urlPath, body = null, extraHeaders = {}) {
    const headers = { ...extraHeaders };
    if (this.cookie) headers.Cookie = this.cookie;
    if (body !== null) headers['Content-Type'] = 'application/json';
    if (!['GET', 'HEAD', 'OPTIONS'].includes(method) && this.csrf && !('X-CSRF-Token' in headers)) {
      headers['X-CSRF-Token'] = this.csrf;
    }

    const res = await fetch(`${BASE}${urlPath}`, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
    });

    const setCookie = res.headers.get('set-cookie');
    if (setCookie) {
      const m = setCookie.match(/aurora_sid=([^;]+)/);
      if (m) this.cookie = `aurora_sid=${m[1]}`;
    }

    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    return { status: res.status, data, headers: res.headers };
  }

  async login(username, password) {
    const r = await this.req('POST', '/api/v1/auth/login', { username, password });
    if (r.status === 200 && r.data?.data?.csrf_token) {
      this.csrf = r.data.data.csrf_token;
      this.user = r.data.data.user;
    }
    return r;
  }
}

let passed = 0;
async function test(name, fn) {
  await fn();
  passed += 1;
  console.log(`  [PASS] ${name}`);
}

async function run() {
  console.log(`\nRunning AURORA IOS Manager integration suite against ${BASE}\n`);

  const dev = new SessionClient();
  const adminA = new SessionClient();
  const adminB = new SessionClient();
  const resA1 = new SessionClient();
  const resB1 = new SessionClient();
  const anon = new SessionClient();

  let adminAId, adminBId, resA1Id, resB1Id, indResId;
  let testKeyObj;

  // 1. Health, status, pages, 8 locales
  await test('GET /api/v1/health and /api/v1/status return healthy operational state', async () => {
    const h = await anon.req('GET', '/api/v1/health');
    assert.equal(h.status, 200);
    assert.equal(h.data.data.database, 'connected');
    const s = await anon.req('GET', '/api/v1/status');
    assert.equal(s.status, 200);
    assert.equal(s.data.data.key_format, '^[A-Z0-9]{17}$');
  });

  await test('All HTML pages and all 8 localized JSON files load cleanly', async () => {
    for (const p of ['/', '/login', '/maintenance', '/dashboard']) {
      const r = await anon.req('GET', p);
      assert.equal(r.status, 200, `Expected 200 on ${p}`);
      assert.ok(String(r.data).includes('AURORA IOS'), `Missing AURORA branding on ${p}`);
      assert.ok(!String(r.data).toLowerCase().includes('monite'), `Leaked Monite branding on ${p}`);
    }
    const langs = ['en', 'id', 'vi', 'th', 'tr', 'ar', 'zh', 'pt'];
    for (const code of langs) {
      const r = await anon.req('GET', `/locales/${code}.json`);
      assert.equal(r.status, 200);
      assert.equal(r.data._meta.code, code);
      if (code === 'ar') assert.equal(r.data._meta.dir, 'rtl');
    }
  });

  // 2. Auth, invalid password, unauthorized access, forced first password change
  await test('Rejects invalid password and unauthorized protected access', async () => {
    const bad = await anon.login('parkerios', 'wrong-password');
    assert.equal(bad.status, 401);
    assert.equal(bad.data.code, 'INVALID_CREDENTIALS');

    const unauth = await anon.req('GET', '/api/v1/dashboard/stats');
    assert.equal(unauth.status, 401);
  });

  await test('Developer initial login enforces mandatory first-login password change & CSRF', async () => {
    const r = await dev.login(env.developer.username, env.developer.password);
    assert.equal(r.status, 200);
    assert.equal(r.data.data.user.role, 'developer');
    assert.equal(r.data.data.user.must_change_password, true);

    // Blocked from management endpoints until password changed
    const blocked = await dev.req('GET', '/api/v1/dashboard/stats');
    assert.equal(blocked.status, 403);
    assert.equal(blocked.data.code, 'PASSWORD_CHANGE_REQUIRED');

    // CSRF rejection without token
    const noCsrf = await dev.req(
      'POST',
      '/api/v1/auth/change-password',
      { current_password: env.developer.password, new_password: 'ParkerNewPassword123!' },
      { 'X-CSRF-Token': '' }
    );
    assert.equal(noCsrf.status, 403);
    assert.equal(noCsrf.data.code, 'CSRF_INVALID');

    // Change password properly
    const ch = await dev.req('POST', '/api/v1/auth/change-password', {
      current_password: env.developer.password,
      new_password: 'ParkerNewPassword123!',
    });
    assert.equal(ch.status, 200);

    // Now dashboard works
    const stats = await dev.req('GET', '/api/v1/dashboard/stats');
    assert.equal(stats.status, 200);
    assert.equal(stats.data.data.available_credit_unlimited, true);
  });

  // 3. Role hierarchy creation & isolation
  await test('Developer creates Admin A, Admin B, and Independent Reseller; Admins create own Resellers', async () => {
    const aA = await dev.req('POST', '/api/v1/accounts', { username: 't_admin_a', password: 'Password123!', role: 'admin' });
    assert.equal(aA.status, 201);
    adminAId = aA.data.data.id;

    const aB = await dev.req('POST', '/api/v1/accounts', { username: 't_admin_b', password: 'Password123!', role: 'admin' });
    assert.equal(aB.status, 201);
    adminBId = aB.data.data.id;

    const ind = await dev.req('POST', '/api/v1/accounts', { username: 't_ind_res', password: 'Password123!', role: 'reseller', initial_credit: '5.00' });
    assert.equal(ind.status, 201);
    indResId = ind.data.data.id;

    assert.equal((await adminA.login('t_admin_a', 'Password123!')).status, 200);
    assert.equal((await adminB.login('t_admin_b', 'Password123!')).status, 200);

    const rA1 = await adminA.req('POST', '/api/v1/accounts', { username: 't_res_a1', password: 'Password123!', role: 'reseller', initial_credit: '0.00' });
    assert.equal(rA1.status, 201);
    resA1Id = rA1.data.data.id;

    const rB1 = await adminB.req('POST', '/api/v1/accounts', { username: 't_res_b1', password: 'Password123!', role: 'reseller', initial_credit: '10.00' });
    assert.equal(rB1.status, 201);
    resB1Id = rB1.data.data.id;

    assert.equal((await resA1.login('t_res_a1', 'Password123!')).status, 200);
    assert.equal((await resB1.login('t_res_b1', 'Password123!')).status, 200);
  });

  await test('Strict RBAC & cross-account isolation (Admin A vs Admin B, Reseller A vs B, privilege escalation)', async () => {
    // Admin A cannot create another Admin
    assert.equal((await adminA.req('POST', '/api/v1/accounts', { username: 't_bad_admin', password: 'Password123!', role: 'admin' })).status, 403);
    // Admin A cannot access Admin B's reseller or Developer's independent reseller
    assert.equal((await adminA.req('GET', `/api/v1/accounts/${resB1Id}`)).status, 403);
    assert.equal((await adminA.req('GET', `/api/v1/accounts/${indResId}`)).status, 403);
    assert.equal((await adminA.req('POST', '/api/v1/credit/add', { account_id: resB1Id, amount: '5.00' })).status, 403);
    // Admin A cannot modify global prices, system settings, maintenance, or Developer audit logs
    assert.equal((await adminA.req('PATCH', '/api/v1/pricing/1day', { price: '0.10' })).status, 403);
    assert.equal((await adminA.req('GET', '/api/v1/system/audit')).status, 403);
    assert.equal((await adminA.req('POST', '/api/v1/maintenance/website', { enabled: true })).status, 403);
    // Reseller cannot modify own credit or create accounts or access Developer endpoints
    assert.equal((await resA1.req('POST', '/api/v1/credit/add', { account_id: resA1Id, amount: '999.00' })).status, 403);
    assert.equal((await resA1.req('POST', '/api/v1/accounts', { username: 't_bad_res', password: 'Password123!', role: 'reseller' })).status, 403);
    assert.equal((await resA1.req('GET', '/api/v1/system/health')).status, 403);
    // Admin A cannot escalate reseller role via PATCH
    assert.equal((await adminA.req('PATCH', `/api/v1/accounts/${resA1Id}`, { role: 'developer' })).status, 403);
  });

  // 4. Pricing, credit arithmetic, insufficient credit, concurrency, idempotency
  await test('Developer sets global prices; unsupported plans are rejected', async () => {
    assert.equal((await dev.req('PATCH', '/api/v1/pricing/hour', { price: '0.05' })).status, 200);
    assert.equal((await dev.req('PATCH', '/api/v1/pricing/1day', { price: '0.50' })).status, 200);
    assert.equal((await dev.req('PATCH', '/api/v1/pricing/7day', { price: '2.00' })).status, 200);
    assert.equal((await dev.req('PATCH', '/api/v1/pricing/31day', { price: '5.00' })).status, 200);
    assert.equal((await dev.req('PATCH', '/api/v1/pricing/custom', { price: '0.50' })).status, 200);
    assert.equal((await dev.req('PATCH', '/api/v1/pricing/3day', { price: '1.00' })).status, 400);
    assert.equal((await dev.req('POST', '/api/v1/keys/generate', { plan: 'lifetime', quantity: 1 })).status, 400);
    assert.equal((await dev.req('POST', '/api/v1/keys/generate', { plan: 'hour', duration_hours: 0, quantity: 1 })).status, 400);
    assert.equal((await dev.req('POST', '/api/v1/keys/generate', { plan: 'hour', duration_hours: 25, quantity: 1 })).status, 400);
    assert.equal((await dev.req('POST', '/api/v1/keys/generate', { plan: 'custom', duration_days: 0, quantity: 1 })).status, 400);
    assert.equal((await dev.req('POST', '/api/v1/keys/generate', { plan: 'custom', duration_days: 31, quantity: 1 })).status, 400);

    // Variable duration key generation (unlimited dev verifies duration_seconds & unit_rate_cents=0)
    const hrRes = await dev.req('POST', '/api/v1/keys/generate', { plan: 'hour', duration_hours: 6, quantity: 2 });
    assert.equal(hrRes.status, 201);
    assert.equal(hrRes.data.data.duration_seconds, 6 * 3600);
    assert.equal(hrRes.data.data.keys[0].duration_seconds, 6 * 3600);

    const custRes = await dev.req('POST', '/api/v1/keys/generate', { plan: 'custom', duration_days: 4, quantity: 1 });
    assert.equal(custRes.status, 201);
    assert.equal(custRes.data.data.duration_seconds, 4 * 86400);
    assert.equal(custRes.data.data.keys[0].duration_seconds, 4 * 86400);

    // Aliases day / week / month resolve cleanly
    const dayAlias = await dev.req('POST', '/api/v1/keys/generate', { plan: 'day', quantity: 1 });
    assert.equal(dayAlias.status, 201);
    assert.equal(dayAlias.data.data.plan, '1day');
  });

  await test('Credit add/remove, insufficient credit rejection, concurrent deduction safety & idempotency', async () => {
    // Admin A adds $10.00, removes $2.00 -> $8.00
    assert.equal((await adminA.req('POST', '/api/v1/credit/add', { account_id: resA1Id, amount: '10.00', note: 'Deposit' })).status, 200);
    const rem = await adminA.req('POST', '/api/v1/credit/remove', { account_id: resA1Id, amount: '2.00', note: 'Adjust' });
    assert.equal(rem.status, 200);
    assert.equal(rem.data.data.balance_after_cents, 800);

    // Reject insufficient credit (5 x $2.00 = $10.00 > $8.00)
    const insuff = await resA1.req('POST', '/api/v1/keys/generate', { plan: '7day', quantity: 5 });
    assert.equal(insuff.status, 400);
    assert.equal(insuff.data.code, 'INSUFFICIENT_CREDIT');

    // Concurrent race: 5 simultaneous requests for 1 x 7day ($2.00 each) against $8.00 balance
    const concurrent = await Promise.all([
      resA1.req('POST', '/api/v1/keys/generate', { plan: '7day', quantity: 1 }),
      resA1.req('POST', '/api/v1/keys/generate', { plan: '7day', quantity: 1 }),
      resA1.req('POST', '/api/v1/keys/generate', { plan: '7day', quantity: 1 }),
      resA1.req('POST', '/api/v1/keys/generate', { plan: '7day', quantity: 1 }),
      resA1.req('POST', '/api/v1/keys/generate', { plan: '7day', quantity: 1 }),
    ]);
    const okCount = concurrent.filter((r) => r.status === 201).length;
    const failCount = concurrent.filter((r) => r.status === 400 && r.data.code === 'INSUFFICIENT_CREDIT').length;
    assert.equal(okCount, 4, `Expected 4 succeeded, got ${okCount}`);
    assert.equal(failCount, 1, `Expected 1 insufficient credit, got ${failCount}`);

    const balAfterRace = await resA1.req('GET', '/api/v1/credit/balance');
    assert.equal(balAfterRace.data.data.credit_cents, 0);

    // Idempotency / duplicate click protection
    assert.equal((await adminA.req('POST', '/api/v1/credit/add', { account_id: resA1Id, amount: '10.00' })).status, 200);
    const idemKey = `idem-test-${Date.now()}`;
    const first = await resA1.req('POST', '/api/v1/keys/generate', { plan: '1day', quantity: 2 }, { 'Idempotency-Key': idemKey });
    const replay = await resA1.req('POST', '/api/v1/keys/generate', { plan: '1day', quantity: 2 }, { 'Idempotency-Key': idemKey });
    assert.equal(first.status, 201);
    assert.equal(replay.status, 200);
    assert.equal(replay.data.idempotent_replay, true);
    assert.deepEqual(
      first.data.data.keys.map((k) => k.license_key),
      replay.data.data.keys.map((k) => k.license_key)
    );
    const balAfterIdem = await resA1.req('GET', '/api/v1/credit/balance');
    assert.equal(balAfterIdem.data.data.credit_cents, 900); // Deducted only $1.00 once!

    // Reseller hourly (6h * $0.05 = $0.30 * 2 = $0.60) & custom (3d * $0.50 = $1.50) credit deduction check
    const rHr = await resA1.req('POST', '/api/v1/keys/generate', { plan: 'hour', duration_hours: 6, quantity: 2 });
    assert.equal(rHr.status, 201);
    assert.equal(rHr.data.data.unit_price_cents, 30);
    assert.equal(rHr.data.data.total_cost_cents, 60);
    const rCust = await resA1.req('POST', '/api/v1/keys/generate', { plan: 'custom', duration_days: 3, quantity: 1 });
    assert.equal(rCust.status, 201);
    assert.equal(rCust.data.data.unit_price_cents, 150);
    assert.equal(rCust.data.data.remaining_credit_cents, 690);
  });

  // 5. Key format, bulk generation, cross-reseller key isolation
  await test('Bulk key generation produces strictly unique 17-char [A-Z0-9] keys & isolates across resellers', async () => {
    const bulk = await dev.req('POST', '/api/v1/keys/generate', { plan: '31day', quantity: 15, notes: 'bulk-test' });
    assert.equal(bulk.status, 201);
    const keys = bulk.data.data.keys;
    assert.equal(keys.length, 15);
    const set = new Set();
    for (const k of keys) {
      assert.match(k.license_key, /^[A-Z0-9]{17}$/);
      assert.equal(k.license_key.length, 17);
      assert.ok(!set.has(k.license_key));
      set.add(k.license_key);
    }

    // Reseller B generates 1 key; Reseller A and Admin A must NOT be able to view it
    const bGen = await resB1.req('POST', '/api/v1/keys/generate', { plan: '1day', quantity: 1 });
    assert.equal(bGen.status, 201);
    const bKeyId = bGen.data.data.keys[0].id;
    assert.equal((await resA1.req('GET', `/api/v1/keys/${bKeyId}`)).status, 404);
    assert.equal((await adminA.req('GET', `/api/v1/keys/${bKeyId}`)).status, 404);

    // Reseller A generates 1 key for lifecycle tests
    const aGen = await resA1.req('POST', '/api/v1/keys/generate', { plan: '7day', quantity: 1 });
    assert.equal(aGen.status, 201);
    testKeyObj = aGen.data.data.keys[0];
    assert.match(testKeyObj.license_key, /^[A-Z0-9]{17}$/);

    // Verify unused key has no activation/expiration timestamp yet
    const details = await resA1.req('GET', `/api/v1/keys/${testKeyObj.id}`);
    assert.equal(details.data.data.status, 'unused');
    assert.equal(details.data.data.activated_at, null);
    assert.equal(details.data.data.expires_at, null);
  });

  // 6. License REST API: format, concurrent HWID binding, validate, heartbeat, pause/resume, ban/unban, extend/reduce, HWID reset, delete
  await test('License REST API enforces format, atomic concurrent HWID binding, heartbeat & full lifecycle', async () => {
    assert.equal((await anon.req('POST', '/api/v1/license/activate', { key: 'BAD-KEY', hwid: 'DEV-1' })).data.code, 'INVALID_KEY_FORMAT');
    assert.equal((await anon.req('POST', '/api/v1/license/activate', { key: 'AAAAAAAAAAAAAAAAA', hwid: 'DEV-1' })).data.code, 'INVALID_KEY');

    // Simultaneous activation from 2 devices on unused key: exactly 1 binds, 1 gets HWID_MISMATCH
    const [act1, act2] = await Promise.all([
      anon.req('POST', '/api/v1/license/activate', { key: testKeyObj.license_key, hwid: 'IOS-DEV-ALPHA', version: '1.0.0', platform: 'ios' }),
      anon.req('POST', '/api/v1/license/activate', { key: testKeyObj.license_key, hwid: 'IOS-DEV-BETA', version: '1.0.0', platform: 'ios' }),
    ]);
    const winner = act1.status === 200 ? { res: act1, hwid: 'IOS-DEV-ALPHA' } : { res: act2, hwid: 'IOS-DEV-BETA' };
    const loser = act1.status === 200 ? act2 : act1;
    assert.equal(winner.res.status, 200);
    assert.equal(winner.res.data.code, 'LICENSE_VALID');
    assert.equal(loser.status, 403);
    assert.equal(loser.data.code, 'HWID_MISMATCH');

    const sessionToken = winner.res.data.data.session_token;
    assert.ok(sessionToken && sessionToken.length >= 32);

    // Heartbeat with valid session
    const hb = await anon.req('POST', '/api/v1/license/heartbeat', { hwid: winner.hwid }, { Authorization: `Bearer ${sessionToken}` });
    assert.equal(hb.status, 200);
    assert.equal(hb.data.code, 'LICENSE_VALID');

    // Reseller cannot pause/extend/unban
    assert.equal((await resA1.req('POST', `/api/v1/keys/${testKeyObj.id}/pause`, {})).status, 403);
    assert.equal((await resA1.req('POST', `/api/v1/keys/${testKeyObj.id}/extend`, { hours: 24 })).status, 403);

    // Admin A pauses -> API returns KEY_PAUSED; Admin A resumes -> API returns LICENSE_VALID
    assert.equal((await adminA.req('POST', `/api/v1/keys/${testKeyObj.id}/pause`, {})).status, 200);
    assert.equal((await anon.req('POST', '/api/v1/license/validate', { key: testKeyObj.license_key, hwid: winner.hwid })).data.code, 'KEY_PAUSED');
    assert.equal((await adminA.req('POST', `/api/v1/keys/${testKeyObj.id}/resume`, {})).status, 200);
    assert.equal((await anon.req('POST', '/api/v1/license/validate', { key: testKeyObj.license_key, hwid: winner.hwid })).status, 200);

    // Extend & reduce time
    const ext = await adminA.req('POST', `/api/v1/keys/${testKeyObj.id}/extend`, { hours: 24 });
    assert.equal(ext.status, 200);
    const red = await dev.req('POST', `/api/v1/keys/${testKeyObj.id}/reduce`, { hours: 1 });
    assert.equal(red.status, 200);

    // Ban & Unban (Reseller can ban own key, cannot unban; Admin A can unban)
    assert.equal((await resA1.req('POST', `/api/v1/keys/${testKeyObj.id}/ban`, { reason: 'Abuse' })).status, 200);
    assert.equal((await anon.req('POST', '/api/v1/license/validate', { key: testKeyObj.license_key, hwid: winner.hwid })).data.code, 'KEY_BANNED');
    assert.equal((await resA1.req('POST', `/api/v1/keys/${testKeyObj.id}/unban`, {})).status, 403);
    assert.equal((await adminA.req('POST', `/api/v1/keys/${testKeyObj.id}/unban`, {})).status, 200);

    // HWID Reset invalidates old session & allows new device binding
    const v1 = await anon.req('POST', '/api/v1/license/validate', { key: testKeyObj.license_key, hwid: winner.hwid });
    const tokBeforeReset = v1.data.data.session_token;
    assert.equal((await resA1.req('POST', `/api/v1/keys/${testKeyObj.id}/reset-hwid`, { reason: 'New iPhone' })).status, 200);
    assert.equal((await anon.req('POST', '/api/v1/license/heartbeat', { hwid: winner.hwid }, { Authorization: `Bearer ${tokBeforeReset}` })).data.code, 'INVALID_SESSION');
    const rebind = await anon.req('POST', '/api/v1/license/validate', { key: testKeyObj.license_key, hwid: 'IOS-DEV-GAMMA', version: '1.0.0', platform: 'ios' });
    assert.equal(rebind.status, 200);

    // License logout revokes token
    const lo = await anon.req('POST', '/api/v1/license/logout', { session_token: rebind.data.data.session_token });
    assert.equal(lo.status, 200);
    assert.equal((await anon.req('POST', '/api/v1/license/heartbeat', { hwid: 'IOS-DEV-GAMMA', session_token: rebind.data.data.session_token })).data.code, 'INVALID_SESSION');

    // Soft delete -> KEY_DELETED
    assert.equal((await resA1.req('DELETE', `/api/v1/keys/${testKeyObj.id}`)).status, 200);
    assert.equal((await anon.req('POST', '/api/v1/license/validate', { key: testKeyObj.license_key, hwid: 'IOS-DEV-GAMMA' })).data.code, 'KEY_DELETED');
  });

  // 7. Independent Website & API Maintenance Modes
  await test('Website maintenance blocks Admin/Reseller while Developer retains full access; API maintenance independent', async () => {
    assert.equal((await dev.req('POST', '/api/v1/maintenance/website', { enabled: true, message: 'Upgrade in progress' })).status, 200);
    assert.equal((await adminA.req('GET', '/api/v1/dashboard/stats')).status, 503);
    assert.equal((await resA1.req('GET', '/api/v1/dashboard/stats')).status, 503);
    assert.equal((await dev.req('GET', '/api/v1/dashboard/stats')).status, 200);

    assert.equal((await dev.req('POST', '/api/v1/maintenance/license-api', { enabled: true, message: 'API maintenance' })).status, 200);
    const apiMaint = await anon.req('POST', '/api/v1/license/activate', { key: 'AAAAAAAAAAAAAAAAA', hwid: 'DEV-1' });
    assert.equal(apiMaint.status, 503);
    assert.equal(apiMaint.data.code, 'MAINTENANCE');

    assert.equal((await dev.req('POST', '/api/v1/maintenance/website', { enabled: false })).status, 200);
    assert.equal((await dev.req('POST', '/api/v1/maintenance/license-api', { enabled: false })).status, 200);
    assert.equal((await adminA.req('GET', '/api/v1/dashboard/stats')).status, 200);
  });

  // 8. Suspension, Safe Account Deletion, Audit Log Immutability & Backup
  await test('Account suspension revokes sessions, deletion preserves licenses, audit logs are immutable, backup works', async () => {
    assert.equal((await adminB.req('POST', `/api/v1/accounts/${resB1Id}/suspend`, {})).status, 200);
    assert.equal((await resB1.req('GET', '/api/v1/dashboard/stats')).status, 401);

    const delRes = await adminB.req('DELETE', `/api/v1/accounts/${resB1Id}`, { license_action: 'transfer' });
    assert.equal(delRes.status, 200);
    assert.equal(delRes.data.data.affected_licenses, 1);

    // Audit log immutability trigger
    let mutationRejected = false;
    try {
      await pool.query(`DELETE FROM audit_logs WHERE id = (SELECT id FROM audit_logs LIMIT 1)`);
    } catch (err) {
      mutationRejected = /append-only/i.test(err.message);
    }
    assert.equal(mutationRejected, true, 'audit_logs trigger must prevent DELETE');

    // Database backup endpoint
    const bk = await dev.req('POST', '/api/v1/system/backup', {});
    assert.equal(bk.status, 200);
    assert.ok(bk.data.data.size_bytes > 500);
  });

  console.log(`\nALL ${passed} INTEGRATION & SECURITY TESTS PASSED!\n`);
}

run()
  .then(() => pool.end())
  .catch((err) => {
    console.error('\n[FAIL]', err);
    pool.end().finally(() => process.exit(1));
  });
