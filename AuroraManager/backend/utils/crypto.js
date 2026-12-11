'use strict';

const crypto = require('node:crypto');
const argon2 = require('argon2');
const env = require('../config/env');

const KEY_REGEX = /^[A-Z0-9]{17}$/;
const CHARSET = env.licenseKeyCharset; // ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 (36 chars)
const KEY_LEN = env.licenseKeyLength; // 17

function deriveAesKey(hexOrString) {
  return crypto.createHash('sha256').update(String(hexOrString), 'utf8').digest();
}

const ENC_KEY = deriveAesKey(env.licenseEncryptionKey);

async function hashPassword(plain) {
  return argon2.hash(String(plain), {
    type: argon2.argon2id,
    memoryCost: 19456,
    timeCost: 2,
    parallelism: 1,
  });
}

async function verifyPassword(hash, plain) {
  try {
    return await argon2.verify(String(hash), String(plain));
  } catch {
    return false;
  }
}

/**
 * Cryptographically secure, unbiased 17-char uppercase alphanumeric key generator.
 * Uses Node.js crypto.randomInt (rejection sampling, zero modulo bias).
 */
function generateLicenseKey() {
  let out = '';
  for (let i = 0; i < KEY_LEN; i += 1) {
    out += CHARSET[crypto.randomInt(0, CHARSET.length)];
  }
  return out;
}

function isValidLicenseKeyFormat(key) {
  return typeof key === 'string' && KEY_REGEX.test(key);
}

function hashLicenseKey(key) {
  return crypto
    .createHmac('sha256', env.keyHashSecret)
    .update(String(key), 'utf8')
    .digest('hex');
}

function hashHwid(hwid) {
  return crypto
    .createHmac('sha256', env.hwidHashSecret)
    .update(String(hwid).trim(), 'utf8')
    .digest('hex');
}

function hashToken(token) {
  return crypto
    .createHmac('sha256', env.sessionSecret)
    .update(String(token), 'utf8')
    .digest('hex');
}

function hashApiSessionToken(token) {
  return crypto
    .createHmac('sha256', env.apiSessionSecret)
    .update(String(token), 'utf8')
    .digest('hex');
}

function generateSecureToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

function encryptSecret(plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENC_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${encrypted.toString('base64url')}`;
}

function decryptSecret(payload) {
  const parts = String(payload).split('.');
  if (parts.length !== 3) throw new Error('Invalid encrypted payload');
  const [ivB64, tagB64, dataB64] = parts;
  const iv = Buffer.from(ivB64, 'base64url');
  const tag = Buffer.from(tagB64, 'base64url');
  const data = Buffer.from(dataB64, 'base64url');
  const decipher = crypto.createDecipheriv('aes-256-gcm', ENC_KEY, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

// RFC 6238 TOTP (optional 2FA, zero external dependency)
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function generateTotpSecret() {
  const bytes = crypto.randomBytes(20);
  let bits = '';
  for (const b of bytes) bits += b.toString(2).padStart(8, '0');
  let out = '';
  for (let i = 0; i < bits.length; i += 5) {
    out += BASE32_ALPHABET[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)];
  }
  return out;
}

function base32Decode(str) {
  const clean = String(str).toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = '';
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx < 0) continue;
    bits += idx.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

function computeTotpCode(secret, stepOffset = 0) {
  const key = base32Decode(secret);
  const counter = Math.floor(Date.now() / 1000 / 30) + stepOffset;
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    (((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff)) %
    1000000;
  return String(code).padStart(6, '0');
}

function verifyTotpCode(secret, code) {
  if (!/^\d{6}$/.test(String(code || ''))) return false;
  for (const offset of [-1, 0, 1]) {
    if (timingSafeHexEqual(computeTotpCode(secret, offset), String(code))) {
      return true;
    }
  }
  return false;
}

module.exports = {
  KEY_REGEX,
  hashPassword,
  verifyPassword,
  generateLicenseKey,
  isValidLicenseKeyFormat,
  hashLicenseKey,
  hashHwid,
  hashToken,
  hashApiSessionToken,
  generateSecureToken,
  encryptSecret,
  decryptSecret,
  timingSafeHexEqual,
  generateTotpSecret,
  computeTotpCode,
  verifyTotpCode,
};
