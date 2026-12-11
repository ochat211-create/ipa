'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { pool } = require('../config/database');
const { AppError } = require('../middleware/errorHandler');
const { hashHwid, hashLicenseKey, hashApiSessionToken } = require('../utils/crypto');
const { isUuid } = require('../utils/validation');
const sha256 = (value) => crypto.createHash('sha256').update(value).digest('hex');
let cachedSigner;

function signer() {
  if (cachedSigner) return cachedSigner;
  try {
    const filename = process.env.AURORA_LICENSE_SIGNING_KEY_PATH || path.resolve(__dirname, '../../secrets/license-signing.pem');
    const key = crypto.createPrivateKey(fs.readFileSync(filename));
    if (key.asymmetricKeyType !== 'ed25519') throw new Error('Invalid signing algorithm');
    const raw = crypto.createPublicKey(key).export({ format: 'jwk' }).x;
    const keyID = sha256(Buffer.from(raw, 'base64url')).slice(0, 16);
    const expected = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../config/license-public-key.json'), 'utf8'));
    // CI uses its own isolated test key. Production never accepts a mismatched key.
    const isolated = process.env.TEST_ISOLATED_DB === 'true' && process.env.NODE_ENV === 'test' && new URL(process.env.DATABASE_URL).pathname === '/aurora_ipa_ci';
    if (!isolated && (expected.raw_base64url !== raw || expected.key_id !== keyID)) throw new Error('Signing key mismatch');
    cachedSigner = { key, keyID };
    return cachedSigner;
  } catch {
    throw new AppError(503, 'SIGNING_UNAVAILABLE', 'License signing is unavailable');
  }
}

function token(body, header) {
  const value = typeof body?.session_token === 'string' ? body.session_token.trim()
    : typeof header === 'string' && header.startsWith('Bearer ') ? header.slice(7).trim() : '';
  if (!value || value.length > 512) throw new AppError(400, 'INVALID_REQUEST', 'Valid session token required');
  return value;
}

function context(action, body, header) {
  const hwid = typeof body?.hwid === 'string' ? body.hwid.trim() : '';
  if (!['activate', 'validate', 'heartbeat'].includes(action) || !isUuid(body?.release_id) ||
      typeof body?.version !== 'string' || body.version.length > 32 || hwid.length < 4 || hwid.length > 256 || body.platform !== 'ios') {
    throw new AppError(400, 'INVALID_REQUEST', 'Invalid license request context');
  }
  let credential;
  if (action === 'heartbeat') credential = hashApiSessionToken(token(body, header));
  else {
    if (typeof body.key !== 'string' || !/^[A-Z0-9]{17}$/.test(body.key)) throw new AppError(400, 'INVALID_KEY_FORMAT', 'Invalid key format');
    credential = hashLicenseKey(body.key);
  }
  return sha256(JSON.stringify([2, action, body.release_id, body.version, 'ios', hashHwid(hwid), credential]));
}

async function issue(action, body, header) {
  signer();
  const binding = context(action, body, header);
  const nonce = crypto.randomBytes(32).toString('hex');
  await pool.query(`DELETE FROM license_request_nonces WHERE nonce_hash IN (
    SELECT nonce_hash FROM license_request_nonces WHERE expires_at <= NOW() LIMIT 1000)`);
  await pool.query('INSERT INTO license_request_nonces (nonce_hash, context_hash) VALUES ($1, $2)', [sha256(nonce), binding]);
  return { nonce, expires_in: 60, request_protocol: 2 };
}

async function consume(action, body, header) {
  signer();
  const binding = context(action, body, header);
  if (typeof body.request_nonce !== 'string' || !/^[0-9a-f]{64}$/.test(body.request_nonce)) {
    throw new AppError(409, 'NONCE_REQUIRED', 'A fresh request nonce is required');
  }
  // Independent autocommit: failed authorization must not roll back nonce use.
  const result = await pool.query('DELETE FROM license_request_nonces WHERE nonce_hash = $1 AND context_hash = $2 AND expires_at > NOW() RETURNING nonce_hash', [sha256(body.request_nonce), binding]);
  if (result.rowCount !== 1) throw new AppError(409, 'NONCE_REPLAY', 'Request nonce is expired, mismatched or already used');
}

function signReceipt(data, body, previousToken) {
  const { key, keyID } = signer();
  const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: keyID })).toString('base64url');
  const claims = {
    iss: 'aurora-manager', aud: 'com.aurora.ios', request_protocol: 2,
    ipa_release_id: data.ipa_release_id, ipa_version: data.ipa_version,
    session_sha256: sha256(data.session_token || previousToken),
    hwid_sha256: sha256(body.hwid.trim()), request_nonce: body.request_nonce,
    plan: data.plan, expires_at: data.expires_at, session_expires_at: data.session_expires_at,
    iat: Math.floor(Date.now() / 1000), exp: Math.ceil(new Date(data.session_expires_at).getTime() / 1000),
  };
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const bytes = `${header}.${payload}`;
  return `${bytes}.${crypto.sign(null, Buffer.from(bytes), key).toString('base64url')}`;
}

module.exports = { issue, consume, signReceipt, token, signer, sha256 };
