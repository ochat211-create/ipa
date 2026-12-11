'use strict';

const { pool } = require('../config/database');
const { ROLES } = require('../config/constants');
const {
  verifyPassword,
  hashPassword,
  generateSecureToken,
  hashToken,
  generateTotpSecret,
  encryptSecret,
  decryptSecret,
  verifyTotpCode,
} = require('../utils/crypto');
const { isValidPassword, isValidLanguage } = require('../utils/validation');
const { AppError } = require('../middleware/errorHandler');
const { getMaintenanceState } = require('../middleware/maintenance');
const { recordAudit } = require('../utils/audit');
const { getSettings } = require('./systemService');

async function login({ username, password, totpCode, ipAddress, userAgent }) {
  const cleanUsername = String(username || '').trim();
  if (!cleanUsername || typeof password !== 'string' || !password) {
    throw new AppError(400, 'INVALID_REQUEST', 'Username and password are required');
  }

  const { rows } = await pool.query(
    `SELECT * FROM accounts WHERE LOWER(username) = LOWER($1) LIMIT 1`,
    [cleanUsername]
  );

  if (rows.length === 0) {
    await recordAudit(pool, {
      actorUsername: cleanUsername.slice(0, 64),
      action: 'auth.login',
      targetResource: 'session',
      newValue: { reason: 'unknown_user' },
      ipAddress,
      result: 'failed',
    });
    throw new AppError(401, 'INVALID_CREDENTIALS', 'Invalid username or password');
  }

  const account = rows[0];
  const valid = await verifyPassword(account.password_hash, password);
  if (!valid) {
    await recordAudit(pool, {
      actorAccountId: account.id,
      actorUsername: account.username,
      actorRole: account.role,
      action: 'auth.login',
      targetResource: `account:${account.id}`,
      newValue: { reason: 'invalid_password' },
      ipAddress,
      result: 'failed',
    });
    throw new AppError(401, 'INVALID_CREDENTIALS', 'Invalid username or password');
  }

  if (account.status !== 'active') {
    await recordAudit(pool, {
      actorAccountId: account.id,
      actorUsername: account.username,
      actorRole: account.role,
      action: 'auth.login',
      targetResource: `account:${account.id}`,
      newValue: { reason: `account_${account.status}` },
      ipAddress,
      result: 'blocked',
    });
    throw new AppError(403, 'ACCOUNT_INACTIVE', `Account is ${account.status}`);
  }

  if (account.role !== ROLES.DEVELOPER) {
    const maint = await getMaintenanceState();
    if (maint.website_enabled) {
      throw new AppError(503, 'WEBSITE_MAINTENANCE', maint.website_message, {
        maintenance: true,
        expires_at: maint.website_expires_at,
      });
    }
  }

  if (account.totp_enabled && account.totp_secret_encrypted) {
    if (!totpCode) {
      return { requires2fa: true };
    }
    const secret = decryptSecret(account.totp_secret_encrypted);
    if (!verifyTotpCode(secret, totpCode)) {
      await recordAudit(pool, {
        actorAccountId: account.id,
        actorUsername: account.username,
        actorRole: account.role,
        action: 'auth.login',
        targetResource: `account:${account.id}`,
        newValue: { reason: 'invalid_2fa' },
        ipAddress,
        result: 'failed',
      });
      throw new AppError(401, 'INVALID_2FA', 'Invalid two-factor authentication code');
    }
  }

  const settings = await getSettings();
  const ttlHours = Math.max(1, Number(settings.session_ttl_hours) || 24);
  const rawToken = generateSecureToken(32);
  const tokenHash = hashToken(rawToken);
  const csrfToken = generateSecureToken(32);
  const expiresAt = new Date(Date.now() + ttlHours * 3600 * 1000);

  const sessionRes = await pool.query(
    `INSERT INTO account_sessions (account_id, token_hash, csrf_token, ip_address, user_agent, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6)
     RETURNING id, expires_at`,
    [account.id, tokenHash, csrfToken, ipAddress, String(userAgent || '').slice(0, 300), expiresAt]
  );

  await pool.query(
    `UPDATE accounts SET last_login_at = NOW(), last_activity_at = NOW(), updated_at = NOW() WHERE id = $1`,
    [account.id]
  );

  await recordAudit(pool, {
    actorAccountId: account.id,
    actorUsername: account.username,
    actorRole: account.role,
    action: 'auth.login',
    targetResource: `session:${sessionRes.rows[0].id}`,
    newValue: { must_change_password: account.must_change_password },
    ipAddress,
    result: 'success',
  });

  return {
    requires2fa: false,
    rawToken,
    csrfToken,
    expiresAt,
    user: {
      id: account.id,
      username: account.username,
      role: account.role,
      owner_account_id: account.owner_account_id,
      unlimited_credit: account.unlimited_credit,
      credit_cents: Number(account.credit_cents),
      status: account.status,
      must_change_password: account.must_change_password,
      preferred_language: account.preferred_language,
      totp_enabled: account.totp_enabled,
      last_login_at: new Date().toISOString(),
      created_at: account.created_at,
    },
  };
}

async function logout(sessionId, actor, ipAddress) {
  await pool.query(`UPDATE account_sessions SET revoked_at = NOW() WHERE id = $1`, [sessionId]);
  await recordAudit(pool, {
    actorAccountId: actor.id,
    actorUsername: actor.username,
    actorRole: actor.role,
    action: 'auth.logout',
    targetResource: `session:${sessionId}`,
    ipAddress,
  });
}

async function changePassword(actor, currentSessionId, { currentPassword, newPassword }, ipAddress) {
  if (!currentPassword || !isValidPassword(newPassword)) {
    throw new AppError(400, 'INVALID_REQUEST', 'New password must be 6-128 characters');
  }
  if (currentPassword === newPassword) {
    throw new AppError(400, 'INVALID_REQUEST', 'New password must be different from current password');
  }

  const { rows } = await pool.query(`SELECT password_hash FROM accounts WHERE id = $1`, [actor.id]);
  if (rows.length === 0) throw new AppError(404, 'ACCOUNT_NOT_FOUND', 'Account not found');

  const ok = await verifyPassword(rows[0].password_hash, currentPassword);
  if (!ok) {
    throw new AppError(401, 'INVALID_CREDENTIALS', 'Current password is incorrect');
  }

  const newHash = await hashPassword(newPassword);
  await pool.query(
    `UPDATE accounts SET password_hash = $1, must_change_password = FALSE, updated_at = NOW() WHERE id = $2`,
    [newHash, actor.id]
  );

  // Revoke all other sessions on password change
  await pool.query(
    `UPDATE account_sessions SET revoked_at = NOW() WHERE account_id = $1 AND id <> $2 AND revoked_at IS NULL`,
    [actor.id, currentSessionId]
  );

  await recordAudit(pool, {
    actorAccountId: actor.id,
    actorUsername: actor.username,
    actorRole: actor.role,
    action: 'auth.password_changed',
    targetResource: `account:${actor.id}`,
    ipAddress,
  });

  return { changed: true };
}

async function listOwnSessions(accountId, currentSessionId) {
  const { rows } = await pool.query(
    `SELECT id, ip_address, user_agent, created_at, last_seen_at, expires_at
     FROM account_sessions
     WHERE account_id = $1 AND revoked_at IS NULL AND expires_at > NOW()
     ORDER BY last_seen_at DESC`,
    [accountId]
  );
  return rows.map((r) => ({
    ...r,
    is_current: r.id === currentSessionId,
  }));
}

async function revokeOwnSession(actor, sessionId, ipAddress) {
  const res = await pool.query(
    `UPDATE account_sessions SET revoked_at = NOW()
     WHERE id = $1 AND account_id = $2 AND revoked_at IS NULL`,
    [sessionId, actor.id]
  );
  if (res.rowCount === 0) {
    throw new AppError(404, 'SESSION_NOT_FOUND', 'Active session not found');
  }
  await recordAudit(pool, {
    actorAccountId: actor.id,
    actorUsername: actor.username,
    actorRole: actor.role,
    action: 'auth.session_revoked',
    targetResource: `session:${sessionId}`,
    ipAddress,
  });
  return { revoked: true };
}

async function updatePreferences(actor, { preferred_language }) {
  if (!isValidLanguage(preferred_language)) {
    throw new AppError(400, 'INVALID_REQUEST', 'Unsupported language code');
  }
  await pool.query(
    `UPDATE accounts SET preferred_language = $1, updated_at = NOW() WHERE id = $2`,
    [preferred_language, actor.id]
  );
  return { preferred_language };
}

async function setupTotp(actor) {
  const secret = generateTotpSecret();
  const encrypted = encryptSecret(secret);
  await pool.query(
    `UPDATE accounts SET totp_secret_encrypted = $1, totp_enabled = FALSE, updated_at = NOW() WHERE id = $2`,
    [encrypted, actor.id]
  );
  const otpauthUrl = `otpauth://totp/AURORA%20IOS%20Manager:${encodeURIComponent(actor.username)}?secret=${secret}&issuer=AURORA%20IOS%20Manager`;
  return { secret, otpauth_url: otpauthUrl };
}

async function enableTotp(actor, code, ipAddress) {
  const { rows } = await pool.query(`SELECT totp_secret_encrypted FROM accounts WHERE id = $1`, [actor.id]);
  if (!rows[0]?.totp_secret_encrypted) {
    throw new AppError(400, 'INVALID_REQUEST', 'Generate a 2FA secret first');
  }
  const secret = decryptSecret(rows[0].totp_secret_encrypted);
  if (!verifyTotpCode(secret, code)) {
    throw new AppError(400, 'INVALID_2FA', 'Invalid verification code');
  }
  await pool.query(`UPDATE accounts SET totp_enabled = TRUE, updated_at = NOW() WHERE id = $1`, [actor.id]);
  await recordAudit(pool, {
    actorAccountId: actor.id,
    actorUsername: actor.username,
    actorRole: actor.role,
    action: 'auth.2fa_enabled',
    targetResource: `account:${actor.id}`,
    ipAddress,
  });
  return { totp_enabled: true };
}

async function disableTotp(actor, password, ipAddress) {
  const { rows } = await pool.query(`SELECT password_hash FROM accounts WHERE id = $1`, [actor.id]);
  if (!(await verifyPassword(rows[0].password_hash, password))) {
    throw new AppError(401, 'INVALID_CREDENTIALS', 'Incorrect password');
  }
  await pool.query(
    `UPDATE accounts SET totp_enabled = FALSE, totp_secret_encrypted = NULL, updated_at = NOW() WHERE id = $1`,
    [actor.id]
  );
  await recordAudit(pool, {
    actorAccountId: actor.id,
    actorUsername: actor.username,
    actorRole: actor.role,
    action: 'auth.2fa_disabled',
    targetResource: `account:${actor.id}`,
    ipAddress,
  });
  return { totp_enabled: false };
}

module.exports = {
  login,
  logout,
  changePassword,
  listOwnSessions,
  revokeOwnSession,
  updatePreferences,
  setupTotp,
  enableTotp,
  disableTotp,
};
