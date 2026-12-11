'use strict';

const { pool } = require('../config/database');
const { hashToken } = require('../utils/crypto');
const { AppError } = require('./errorHandler');

async function requirePartnerApiKey(req, _res, next) {
  try {
    let rawKey = req.headers['x-api-key'];
    if (!rawKey && typeof req.headers.authorization === 'string' && req.headers.authorization.startsWith('Bearer ')) {
      rawKey = req.headers.authorization.slice(7).trim();
    }
    if (!rawKey || typeof rawKey !== 'string' || !rawKey.startsWith('aur_')) {
      return next(new AppError(401, 'INVALID_API_KEY', 'Missing or invalid X-API-Key header'));
    }

    const keyHash = hashToken(rawKey.trim());
    const { rows } = await pool.query(
      `SELECT
         k.id AS api_key_id,
         a.id,
         a.username,
         a.role,
         a.owner_account_id,
         a.unlimited_credit,
         a.credit_cents,
         a.status,
         a.must_change_password,
         a.preferred_language
       FROM partner_api_keys k
       INNER JOIN accounts a ON a.id = k.account_id
       WHERE k.key_hash = $1
         AND k.is_active = TRUE
         AND k.revoked_at IS NULL
       LIMIT 1`,
      [keyHash]
    );

    if (rows.length === 0) {
      return next(new AppError(401, 'INVALID_API_KEY', 'Invalid or revoked API key'));
    }
    const row = rows[0];
    if (row.status !== 'active') {
      return next(new AppError(403, 'ACCOUNT_INACTIVE', `Account is ${row.status}`));
    }

    pool.query(`UPDATE partner_api_keys SET last_used_at = NOW() WHERE id = $1`, [row.api_key_id]).catch(() => {});
    pool.query(`UPDATE accounts SET last_activity_at = NOW() WHERE id = $1`, [row.id]).catch(() => {});

    req.user = {
      id: row.id,
      username: row.username,
      role: row.role,
      owner_account_id: row.owner_account_id,
      unlimited_credit: row.unlimited_credit,
      credit_cents: Number(row.credit_cents),
      status: row.status,
      must_change_password: row.must_change_password,
      preferred_language: row.preferred_language,
    };
    req.partnerApiKeyId = row.api_key_id;
    return next();
  } catch (err) {
    return next(err);
  }
}

module.exports = { requirePartnerApiKey };
