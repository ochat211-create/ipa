'use strict';

const { pool, withTransaction } = require('../config/database');
const { ROLES } = require('../config/constants');
const { hashPassword } = require('../utils/crypto');
const { parseUsdToCents, formatCentsToUsd } = require('../utils/money');
const { isUuid, isValidUsername, isValidPassword, sanitizeText } = require('../utils/validation');
const { buildAccountScope, assertCanManageAccount } = require('../models/ownership');
const { AppError } = require('../middleware/errorHandler');
const { recordAudit } = require('../utils/audit');

async function listAccounts(actor, filters = {}) {
  if (actor.role === ROLES.RESELLER) {
    throw new AppError(403, 'FORBIDDEN', 'Resellers cannot manage accounts');
  }

  const params = [];
  const where = [buildAccountScope(actor, params)];

  if (filters.include_deleted !== 'true') {
    where.push(`a.status <> 'deleted'`);
  }
  if (filters.role && ['developer', 'admin', 'reseller'].includes(filters.role)) {
    params.push(filters.role);
    where.push(`a.role = $${params.length}`);
  }
  if (filters.status && ['active', 'suspended', 'banned', 'deleted'].includes(filters.status)) {
    params.push(filters.status);
    where.push(`a.status = $${params.length}`);
  }
  if (filters.owner_id && isUuid(filters.owner_id)) {
    params.push(filters.owner_id);
    where.push(`a.owner_account_id = $${params.length}`);
  }
  if (filters.search) {
    params.push(`%${String(filters.search).trim()}%`);
    where.push(`(a.username ILIKE $${params.length} OR a.notes ILIKE $${params.length})`);
  }

  const page = Math.max(1, Number(filters.page) || 1);
  const limit = Math.min(100, Math.max(1, Number(filters.limit) || 25));
  const offset = (page - 1) * limit;
  const whereSql = `WHERE ${where.join(' AND ')}`;

  const countRes = await pool.query(`SELECT count(*)::int AS total FROM accounts a ${whereSql}`, params);

  params.push(limit, offset);
  const { rows } = await pool.query(
    `SELECT
       a.id, a.username, a.role, a.owner_account_id, a.unlimited_credit, a.credit_cents,
       a.status, a.must_change_password, a.preferred_language, a.totp_enabled, a.notes,
       a.last_login_at, a.last_activity_at, a.created_at, a.updated_at, a.deleted_at,
       owner.username AS owner_username,
       owner.role AS owner_role,
       (SELECT count(*)::int FROM licenses l WHERE l.owner_account_id = a.id AND l.status <> 'deleted') AS total_keys,
       (SELECT count(*)::int FROM licenses l WHERE l.owner_account_id = a.id AND l.status = 'active') AS active_keys,
       (SELECT count(*)::int FROM accounts r WHERE r.owner_account_id = a.id AND r.role = 'reseller' AND r.status <> 'deleted') AS reseller_count
     FROM accounts a
     LEFT JOIN accounts owner ON owner.id = a.owner_account_id
     ${whereSql}
     ORDER BY a.created_at DESC
     LIMIT $${params.length - 1} OFFSET $${params.length}`,
    params
  );

  return {
    items: rows.map((r) => ({
      ...r,
      credit_cents: Number(r.credit_cents),
      credit_usd: r.unlimited_credit ? 'Unlimited' : formatCentsToUsd(r.credit_cents),
    })),
    pagination: {
      page,
      limit,
      total: countRes.rows[0].total,
      totalPages: Math.ceil(countRes.rows[0].total / limit) || 1,
    },
  };
}

async function getAccount(actor, accountId) {
  if (!isUuid(accountId)) throw new AppError(400, 'INVALID_REQUEST', 'Invalid account ID');
  await assertCanManageAccount(pool, actor, accountId);

  const { rows } = await pool.query(
    `SELECT
       a.id, a.username, a.role, a.owner_account_id, a.unlimited_credit, a.credit_cents,
       a.status, a.must_change_password, a.preferred_language, a.totp_enabled, a.notes,
       a.last_login_at, a.last_activity_at, a.created_at, a.updated_at, a.deleted_at,
       owner.username AS owner_username,
       owner.role AS owner_role,
       (SELECT count(*)::int FROM licenses l WHERE l.owner_account_id = a.id AND l.status <> 'deleted') AS total_keys,
       (SELECT count(*)::int FROM licenses l WHERE l.owner_account_id = a.id AND l.status = 'active') AS active_keys,
       (SELECT count(*)::int FROM account_sessions s WHERE s.account_id = a.id AND s.revoked_at IS NULL AND s.expires_at > NOW()) AS active_sessions
     FROM accounts a
     LEFT JOIN accounts owner ON owner.id = a.owner_account_id
     WHERE a.id = $1`,
    [accountId]
  );

  const acc = rows[0];
  return {
    ...acc,
    credit_cents: Number(acc.credit_cents),
    credit_usd: acc.unlimited_credit ? 'Unlimited' : formatCentsToUsd(acc.credit_cents),
  };
}

async function createAccount(actor, payload, ipAddress) {
  if (actor.role === ROLES.RESELLER) {
    throw new AppError(403, 'FORBIDDEN', 'Resellers cannot create accounts');
  }

  const username = String(payload.username || '').trim();
  const password = String(payload.password || '');
  const requestedRole = String(payload.role || '').trim().toLowerCase();
  const notes = sanitizeText(payload.notes || '', 500);

  if (!isValidUsername(username)) {
    throw new AppError(400, 'INVALID_REQUEST', 'Username must be 3-32 alphanumeric/._- characters');
  }
  if (!isValidPassword(password)) {
    throw new AppError(400, 'INVALID_REQUEST', 'Password must be 6-128 characters');
  }
  if (![ROLES.ADMIN, ROLES.RESELLER].includes(requestedRole)) {
    throw new AppError(400, 'INVALID_REQUEST', 'Role must be admin or reseller');
  }
  if (actor.role === ROLES.ADMIN && requestedRole !== ROLES.RESELLER) {
    throw new AppError(403, 'FORBIDDEN', 'Admins can only create Reseller accounts');
  }

  let ownerAccountId = actor.id;
  if (requestedRole === ROLES.RESELLER && actor.role === ROLES.DEVELOPER && payload.owner_account_id) {
    if (!isUuid(payload.owner_account_id)) {
      throw new AppError(400, 'INVALID_REQUEST', 'Invalid owner_account_id');
    }
    const ownerRes = await pool.query(
      `SELECT id, role, status FROM accounts WHERE id = $1`,
      [payload.owner_account_id]
    );
    if (
      ownerRes.rows.length === 0 ||
      ownerRes.rows[0].status !== 'active' ||
      ![ROLES.DEVELOPER, ROLES.ADMIN].includes(ownerRes.rows[0].role)
    ) {
      throw new AppError(400, 'INVALID_REQUEST', 'Owner must be an active Developer or Admin');
    }
    ownerAccountId = ownerRes.rows[0].id;
  }

  const unlimitedCredit = requestedRole === ROLES.ADMIN;
  let initialCreditCents = 0;
  if (!unlimitedCredit && payload.initial_credit !== undefined && payload.initial_credit !== '') {
    const parsed = parseUsdToCents(payload.initial_credit);
    if (parsed === null) {
      throw new AppError(400, 'INVALID_REQUEST', 'Invalid initial_credit USD amount');
    }
    initialCreditCents = parsed;
  }

  const passwordHash = await hashPassword(password);

  return withTransaction(async (client) => {
    const dup = await client.query(`SELECT id FROM accounts WHERE LOWER(username) = LOWER($1)`, [username]);
    if (dup.rows.length > 0) {
      throw new AppError(409, 'USERNAME_EXISTS', 'Username is already taken');
    }

    const { rows } = await client.query(
      `INSERT INTO accounts (
        username, password_hash, role, owner_account_id,
        unlimited_credit, credit_cents, status, must_change_password,
        notes, created_by
      ) VALUES ($1, $2, $3, $4, $5, $6, 'active', FALSE, $7, $8)
      RETURNING id, username, role, owner_account_id, unlimited_credit, credit_cents, status, notes, created_at`,
      [username, passwordHash, requestedRole, ownerAccountId, unlimitedCredit, initialCreditCents, notes, actor.id]
    );
    const created = rows[0];

    if (!unlimitedCredit && initialCreditCents > 0) {
      await client.query(
        `INSERT INTO credit_transactions (
          account_id, actor_account_id, type, amount_cents,
          balance_before_cents, balance_after_cents, note
        ) VALUES ($1, $2, 'add', $3, 0, $3, 'Initial credit on account creation')`,
        [created.id, actor.id, initialCreditCents]
      );
    }

    await recordAudit(client, {
      actorAccountId: actor.id,
      actorUsername: actor.username,
      actorRole: actor.role,
      action: 'account.created',
      targetResource: `account:${created.id}`,
      newValue: {
        username: created.username,
        role: created.role,
        owner_account_id: created.owner_account_id,
        initial_credit_cents: initialCreditCents,
      },
      ipAddress,
    });

    return {
      ...created,
      credit_cents: Number(created.credit_cents),
      credit_usd: created.unlimited_credit ? 'Unlimited' : formatCentsToUsd(created.credit_cents),
    };
  });
}

async function updateAccount(actor, accountId, payload, ipAddress) {
  if (!isUuid(accountId)) throw new AppError(400, 'INVALID_REQUEST', 'Invalid account ID');

  return withTransaction(async (client) => {
    const target = await assertCanManageAccount(client, actor, accountId);

    if (target.role === ROLES.DEVELOPER && actor.id !== target.id) {
      throw new AppError(403, 'FORBIDDEN', 'Cannot modify Developer account');
    }
    if (payload.role && payload.role !== target.role) {
      throw new AppError(403, 'FORBIDDEN', 'Account roles cannot be escalated or changed directly');
    }

    const updates = [];
    const params = [];
    const prev = {};
    const next = {};

    if (payload.username !== undefined && payload.username !== target.username) {
      if (actor.role !== ROLES.DEVELOPER) {
        throw new AppError(403, 'FORBIDDEN', 'Only Developer can change account usernames');
      }
      const newUser = String(payload.username).trim();
      if (!isValidUsername(newUser)) {
        throw new AppError(400, 'INVALID_REQUEST', 'Invalid username format');
      }
      const dup = await client.query(
        `SELECT id FROM accounts WHERE LOWER(username) = LOWER($1) AND id <> $2`,
        [newUser, target.id]
      );
      if (dup.rows.length > 0) {
        throw new AppError(409, 'USERNAME_EXISTS', 'Username is already taken');
      }
      prev.username = target.username;
      next.username = newUser;
      params.push(newUser);
      updates.push(`username = $${params.length}`);
    }

    if (payload.notes !== undefined) {
      const cleanNotes = sanitizeText(payload.notes, 500);
      prev.notes = target.notes;
      next.notes = cleanNotes;
      params.push(cleanNotes);
      updates.push(`notes = $${params.length}`);
    }

    if (payload.owner_account_id !== undefined && payload.owner_account_id !== target.owner_account_id) {
      if (actor.role !== ROLES.DEVELOPER || target.role !== ROLES.RESELLER) {
        throw new AppError(403, 'FORBIDDEN', 'Only Developer can transfer Reseller ownership');
      }
      if (!isUuid(payload.owner_account_id)) {
        throw new AppError(400, 'INVALID_REQUEST', 'Invalid new owner_account_id');
      }
      const newOwner = await client.query(
        `SELECT id, role, status FROM accounts WHERE id = $1`,
        [payload.owner_account_id]
      );
      if (
        newOwner.rows.length === 0 ||
        newOwner.rows[0].status !== 'active' ||
        ![ROLES.DEVELOPER, ROLES.ADMIN].includes(newOwner.rows[0].role)
      ) {
        throw new AppError(400, 'INVALID_REQUEST', 'Target owner must be an active Developer or Admin');
      }
      prev.owner_account_id = target.owner_account_id;
      next.owner_account_id = payload.owner_account_id;
      params.push(payload.owner_account_id);
      updates.push(`owner_account_id = $${params.length}`);
    }

    if (payload.status !== undefined && payload.status !== target.status) {
      if (target.role === ROLES.DEVELOPER) {
        throw new AppError(403, 'FORBIDDEN', 'Cannot change Developer account status');
      }
      const newStatus = String(payload.status).toLowerCase();
      if (actor.role === ROLES.ADMIN && !['active', 'suspended'].includes(newStatus)) {
        throw new AppError(403, 'FORBIDDEN', 'Admins can only suspend or unsuspend their Resellers');
      }
      if (!['active', 'suspended', 'banned'].includes(newStatus)) {
        throw new AppError(400, 'INVALID_REQUEST', 'Invalid status');
      }
      prev.status = target.status;
      next.status = newStatus;
      params.push(newStatus);
      updates.push(`status = $${params.length}`);

      if (newStatus !== 'active') {
        await client.query(
          `UPDATE account_sessions SET revoked_at = NOW() WHERE account_id = $1 AND revoked_at IS NULL`,
          [target.id]
        );
      }
    }

    if (updates.length === 0) {
      return getAccount(actor, accountId);
    }

    params.push(target.id);
    await client.query(
      `UPDATE accounts SET ${updates.join(', ')}, updated_at = NOW() WHERE id = $${params.length}`,
      params
    );

    await recordAudit(client, {
      actorAccountId: actor.id,
      actorUsername: actor.username,
      actorRole: actor.role,
      action: 'account.updated',
      targetResource: `account:${target.id}`,
      previousValue: prev,
      newValue: next,
      ipAddress,
    });

    return { id: target.id, updated: next };
  });
}

async function setAccountStatus(actor, accountId, targetStatus, ipAddress) {
  if (!isUuid(accountId)) throw new AppError(400, 'INVALID_REQUEST', 'Invalid account ID');
  return withTransaction(async (client) => {
    const target = await assertCanManageAccount(client, actor, accountId);
    if (target.role === ROLES.DEVELOPER) {
      throw new AppError(403, 'FORBIDDEN', 'Cannot change Developer account status');
    }
    if (target.status === 'deleted') {
      throw new AppError(400, 'INVALID_REQUEST', 'Deleted accounts cannot be modified');
    }
    if (actor.role === ROLES.ADMIN && !['active', 'suspended'].includes(targetStatus)) {
      throw new AppError(403, 'FORBIDDEN', 'Admins can only suspend or unsuspend their own Resellers');
    }

    const prevStatus = target.status;
    await client.query(
      `UPDATE accounts SET status = $1, updated_at = NOW() WHERE id = $2`,
      [targetStatus, target.id]
    );
    if (targetStatus !== 'active') {
      await client.query(
        `UPDATE account_sessions SET revoked_at = NOW() WHERE account_id = $1 AND revoked_at IS NULL`,
        [target.id]
      );
    }

    await recordAudit(client, {
      actorAccountId: actor.id,
      actorUsername: actor.username,
      actorRole: actor.role,
      action: `account.${targetStatus === 'active' ? 'reactivated' : targetStatus}`,
      targetResource: `account:${target.id}`,
      previousValue: { status: prevStatus },
      newValue: { status: targetStatus },
      ipAddress,
    });

    return { id: target.id, status: targetStatus };
  });
}

async function resetAccountPassword(actor, accountId, newPassword, ipAddress) {
  if (!isUuid(accountId)) throw new AppError(400, 'INVALID_REQUEST', 'Invalid account ID');
  if (!isValidPassword(newPassword)) {
    throw new AppError(400, 'INVALID_REQUEST', 'Password must be 6-128 characters');
  }

  return withTransaction(async (client) => {
    const target = await assertCanManageAccount(client, actor, accountId);
    if (target.role === ROLES.DEVELOPER && actor.id !== target.id) {
      throw new AppError(403, 'FORBIDDEN', 'Cannot reset Developer password');
    }

    const hash = await hashPassword(newPassword);
    await client.query(
      `UPDATE accounts SET password_hash = $1, must_change_password = TRUE, updated_at = NOW() WHERE id = $2`,
      [hash, target.id]
    );
    await client.query(
      `UPDATE account_sessions SET revoked_at = NOW() WHERE account_id = $1 AND revoked_at IS NULL`,
      [target.id]
    );

    await recordAudit(client, {
      actorAccountId: actor.id,
      actorUsername: actor.username,
      actorRole: actor.role,
      action: 'account.password_reset',
      targetResource: `account:${target.id}`,
      newValue: { sessions_revoked: true, must_change_password: true },
      ipAddress,
    });

    return { id: target.id, password_reset: true };
  });
}

async function revokeAccountSessions(actor, accountId, ipAddress) {
  if (!isUuid(accountId)) throw new AppError(400, 'INVALID_REQUEST', 'Invalid account ID');
  const target = await assertCanManageAccount(pool, actor, accountId);
  const res = await pool.query(
    `UPDATE account_sessions SET revoked_at = NOW() WHERE account_id = $1 AND revoked_at IS NULL`,
    [target.id]
  );

  await recordAudit(pool, {
    actorAccountId: actor.id,
    actorUsername: actor.username,
    actorRole: actor.role,
    action: 'account.sessions_revoked',
    targetResource: `account:${target.id}`,
    newValue: { revoked_count: res.rowCount },
    ipAddress,
  });

  return { id: target.id, revoked_count: res.rowCount };
}

/**
 * Explicit account deletion workflow (Section 21):
 * Never silently deletes licenses or credit transactions.
 * license_action: 'keep' | 'transfer' | 'ban' | 'pause'
 */
async function deleteAccount(actor, accountId, options = {}, ipAddress) {
  if (!isUuid(accountId)) throw new AppError(400, 'INVALID_REQUEST', 'Invalid account ID');
  const licenseAction = String(options.license_action || 'keep').toLowerCase();
  if (!['keep', 'transfer', 'ban', 'pause'].includes(licenseAction)) {
    throw new AppError(400, 'INVALID_REQUEST', 'license_action must be keep, transfer, ban, or pause');
  }

  return withTransaction(async (client) => {
    const target = await assertCanManageAccount(client, actor, accountId);
    if (target.role === ROLES.DEVELOPER) {
      throw new AppError(403, 'FORBIDDEN', 'Developer account cannot be deleted');
    }
    if (target.status === 'deleted') {
      throw new AppError(400, 'INVALID_REQUEST', 'Account is already deleted');
    }

    // If deleting an Admin who still owns Resellers, reassign those Resellers to the Developer
    let reassignedResellers = 0;
    if (target.role === ROLES.ADMIN) {
      const rr = await client.query(
        `UPDATE accounts SET owner_account_id = $1, updated_at = NOW()
         WHERE owner_account_id = $2 AND role = 'reseller'`,
        [actor.id, target.id]
      );
      reassignedResellers = rr.rowCount;
    }

    let affectedLicenses = 0;
    if (licenseAction === 'transfer') {
      const transferTargetId = options.transfer_to_account_id || actor.id;
      if (!isUuid(transferTargetId)) {
        throw new AppError(400, 'INVALID_REQUEST', 'Invalid transfer_to_account_id');
      }
      const tRes = await client.query(`SELECT id, status FROM accounts WHERE id = $1`, [transferTargetId]);
      if (tRes.rows.length === 0 || tRes.rows[0].status !== 'active') {
        throw new AppError(400, 'INVALID_REQUEST', 'Transfer target account must be active');
      }
      const lr = await client.query(
        `UPDATE licenses SET owner_account_id = $1, updated_at = NOW()
         WHERE owner_account_id = $2 AND status <> 'deleted'`,
        [transferTargetId, target.id]
      );
      affectedLicenses = lr.rowCount;
    } else if (licenseAction === 'ban') {
      const lr = await client.query(
        `UPDATE licenses SET status = 'banned', banned_at = NOW(), ban_reason = 'Owner account deleted', updated_at = NOW()
         WHERE owner_account_id = $1 AND status IN ('unused', 'active', 'paused')
         RETURNING id`,
        [target.id]
      );
      affectedLicenses = lr.rowCount;
      if (lr.rows.length > 0) {
        await client.query(
          `UPDATE license_sessions SET revoked_at = NOW() WHERE license_id = ANY($1::uuid[]) AND revoked_at IS NULL`,
          [lr.rows.map((r) => r.id)]
        );
      }
    } else if (licenseAction === 'pause') {
      const lr = await client.query(
        `UPDATE licenses
         SET status = 'paused',
             paused_at = NOW(),
             remaining_seconds = GREATEST(0, EXTRACT(EPOCH FROM (expires_at - NOW()))::BIGINT),
             updated_at = NOW()
         WHERE owner_account_id = $1 AND status = 'active'
         RETURNING id`,
        [target.id]
      );
      affectedLicenses = lr.rowCount;
      if (lr.rows.length > 0) {
        await client.query(
          `UPDATE license_sessions SET revoked_at = NOW() WHERE license_id = ANY($1::uuid[]) AND revoked_at IS NULL`,
          [lr.rows.map((r) => r.id)]
        );
      }
    }

    await client.query(
      `UPDATE accounts SET status = 'deleted', deleted_at = NOW(), updated_at = NOW() WHERE id = $1`,
      [target.id]
    );
    await client.query(
      `UPDATE account_sessions SET revoked_at = NOW() WHERE account_id = $1 AND revoked_at IS NULL`,
      [target.id]
    );

    await recordAudit(client, {
      actorAccountId: actor.id,
      actorUsername: actor.username,
      actorRole: actor.role,
      action: 'account.deleted',
      targetResource: `account:${target.id}`,
      previousValue: { username: target.username, role: target.role, status: target.status },
      newValue: {
        status: 'deleted',
        license_action: licenseAction,
        affected_licenses: affectedLicenses,
        reassigned_resellers: reassignedResellers,
      },
      ipAddress,
    });

    return {
      id: target.id,
      status: 'deleted',
      license_action: licenseAction,
      affected_licenses: affectedLicenses,
      reassigned_resellers: reassignedResellers,
    };
  });
}

module.exports = {
  listAccounts,
  getAccount,
  createAccount,
  updateAccount,
  setAccountStatus,
  resetAccountPassword,
  revokeAccountSessions,
  deleteAccount,
};
