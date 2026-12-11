'use strict';

const { pool } = require('../config/database');
const { hashToken } = require('../utils/crypto');
const { AppError } = require('./errorHandler');

const SESSION_COOKIE = 'aurora_sid';

const PASSWORD_CHANGE_ALLOWLIST = new Set([
  'GET /api/v1/auth/me',
  'POST /api/v1/auth/logout',
  'POST /api/v1/auth/change-password',
  'PATCH /api/v1/auth/preferences',
  'GET /api/v1/maintenance',
]);

async function resolveSession(req) {
  const rawToken = req.cookies?.[SESSION_COOKIE];
  if (!rawToken || typeof rawToken !== 'string') return null;

  const tokenHash = hashToken(rawToken);
  const { rows } = await pool.query(
    `SELECT
       s.id AS session_id,
       s.csrf_token,
       s.expires_at AS session_expires_at,
       s.revoked_at,
       a.id,
       a.username,
       a.role,
       a.owner_account_id,
       a.unlimited_credit,
       a.credit_cents,
       a.status,
       a.must_change_password,
       a.preferred_language,
       a.totp_enabled,
       a.last_login_at,
       a.created_at
     FROM account_sessions s
     INNER JOIN accounts a ON a.id = s.account_id
     WHERE s.token_hash = $1
       AND s.revoked_at IS NULL
       AND s.expires_at > NOW()
     LIMIT 1`,
    [tokenHash]
  );

  if (rows.length === 0) return null;
  const row = rows[0];
  if (row.status !== 'active') return null;

  // Non-blocking activity timestamp refresh
  pool
    .query(
      `UPDATE account_sessions SET last_seen_at = NOW() WHERE id = $1`,
      [row.session_id]
    )
    .catch(() => {});
  pool
    .query(
      `UPDATE accounts SET last_activity_at = NOW() WHERE id = $1`,
      [row.id]
    )
    .catch(() => {});

  return {
    session: {
      id: row.session_id,
      csrfToken: row.csrf_token,
      expiresAt: row.session_expires_at,
    },
    account: {
      id: row.id,
      username: row.username,
      role: row.role,
      owner_account_id: row.owner_account_id,
      unlimited_credit: row.unlimited_credit,
      credit_cents: Number(row.credit_cents),
      status: row.status,
      must_change_password: row.must_change_password,
      preferred_language: row.preferred_language,
      totp_enabled: row.totp_enabled,
      last_login_at: row.last_login_at,
      created_at: row.created_at,
    },
  };
}

async function requireAuth(req, res, next) {
  try {
    const resolved = await resolveSession(req);
    if (!resolved) {
      return next(new AppError(401, 'UNAUTHORIZED', 'Authentication required'));
    }
    req.session = resolved.session;
    req.user = resolved.account;

    // Enforce first-login password change for accounts flagged with must_change_password
    if (req.user.must_change_password) {
      const routeKey = `${req.method.toUpperCase()} ${req.baseUrl}${req.path}`.replace(/\/+$/, '');
      if (!PASSWORD_CHANGE_ALLOWLIST.has(routeKey)) {
        return next(
          new AppError(
            403,
            'PASSWORD_CHANGE_REQUIRED',
            'You must change your initial password before accessing management features'
          )
        );
      }
    }

    return next();
  } catch (err) {
    return next(err);
  }
}

async function optionalAuth(req, _res, next) {
  try {
    const resolved = await resolveSession(req);
    if (resolved) {
      req.session = resolved.session;
      req.user = resolved.account;
    }
    return next();
  } catch (err) {
    return next(err);
  }
}

module.exports = {
  SESSION_COOKIE,
  requireAuth,
  optionalAuth,
  resolveSession,
};
