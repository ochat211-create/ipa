'use strict';

const { pool } = require('../config/database');
const { generateSecureToken, hashToken } = require('../utils/crypto');
const { isUuid, sanitizeText } = require('../utils/validation');
const { AppError } = require('../middleware/errorHandler');
const { recordAudit } = require('../utils/audit');

async function listPartnerApiKeys(actor) {
  const { rows } = await pool.query(
    `SELECT id, name, key_prefix, is_active, last_used_at, created_at, revoked_at
     FROM partner_api_keys
     WHERE account_id = $1 AND revoked_at IS NULL
     ORDER BY created_at DESC`,
    [actor.id]
  );
  return rows;
}

async function createPartnerApiKey(actor, name, ipAddress) {
  const cleanName = sanitizeText(name || '', 80);
  if (cleanName.length < 2) {
    throw new AppError(400, 'INVALID_REQUEST', 'API key name must be at least 2 characters');
  }

  const countRes = await pool.query(
    `SELECT count(*)::int AS cnt FROM partner_api_keys WHERE account_id = $1 AND revoked_at IS NULL`,
    [actor.id]
  );
  if (countRes.rows[0].cnt >= 10) {
    throw new AppError(400, 'LIMIT_REACHED', 'Maximum 10 active API keys per account');
  }

  const rawSecret = `aur_${generateSecureToken(24)}`;
  const keyPrefix = `${rawSecret.slice(0, 12)}...`;
  const keyHash = hashToken(rawSecret);

  const { rows } = await pool.query(
    `INSERT INTO partner_api_keys (account_id, name, key_prefix, key_hash)
     VALUES ($1, $2, $3, $4)
     RETURNING id, name, key_prefix, is_active, created_at`,
    [actor.id, cleanName, keyPrefix, keyHash]
  );

  await recordAudit(pool, {
    actorAccountId: actor.id,
    actorUsername: actor.username,
    actorRole: actor.role,
    action: 'partner_api_key.created',
    targetResource: `partner_api_key:${rows[0].id}`,
    newValue: { name: cleanName, key_prefix: keyPrefix },
    ipAddress,
  });

  return {
    ...rows[0],
    api_key: rawSecret, // Displayed once on creation
  };
}

async function revokePartnerApiKey(actor, keyId, ipAddress) {
  if (!isUuid(keyId)) {
    throw new AppError(400, 'INVALID_REQUEST', 'Invalid API key ID');
  }
  const res = await pool.query(
    `UPDATE partner_api_keys
     SET is_active = FALSE, revoked_at = NOW()
     WHERE id = $1 AND account_id = $2 AND revoked_at IS NULL
     RETURNING id, name, key_prefix`,
    [keyId, actor.id]
  );
  if (res.rowCount === 0) {
    throw new AppError(404, 'NOT_FOUND', 'API key not found');
  }

  await recordAudit(pool, {
    actorAccountId: actor.id,
    actorUsername: actor.username,
    actorRole: actor.role,
    action: 'partner_api_key.revoked',
    targetResource: `partner_api_key:${keyId}`,
    previousValue: { name: res.rows[0].name, key_prefix: res.rows[0].key_prefix },
    ipAddress,
  });

  return { revoked: true, id: keyId };
}

module.exports = {
  listPartnerApiKeys,
  createPartnerApiKey,
  revokePartnerApiKey,
};
