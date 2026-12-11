'use strict';

const { pool, withTransaction } = require('../config/database');
const { ROLES } = require('../config/constants');
const { parseUsdToCents, formatCentsToUsd } = require('../utils/money');
const { isUuid, sanitizeText } = require('../utils/validation');
const { assertCanManageAccount } = require('../models/ownership');
const { AppError } = require('../middleware/errorHandler');
const { recordAudit } = require('../utils/audit');

async function getBalance(actor) {
  const { rows } = await pool.query(
    `SELECT id, username, role, unlimited_credit, credit_cents FROM accounts WHERE id = $1`,
    [actor.id]
  );
  const acc = rows[0];
  return {
    account_id: acc.id,
    username: acc.username,
    role: acc.role,
    unlimited_credit: acc.unlimited_credit,
    credit_cents: Number(acc.credit_cents),
    credit_usd: acc.unlimited_credit ? 'Unlimited' : formatCentsToUsd(acc.credit_cents),
    currency: 'USD',
  };
}

async function listTransactions(actor, filters = {}) {
  const params = [];
  const where = [];

  if (actor.role === ROLES.RESELLER) {
    params.push(actor.id);
    where.push(`ct.account_id = $${params.length}`);
  } else if (actor.role === ROLES.ADMIN) {
    params.push(actor.id);
    where.push(`(
      ct.account_id IN (SELECT id FROM accounts WHERE role = 'reseller' AND owner_account_id = $${params.length})
      OR ct.actor_account_id = $${params.length}
    )`);
  }

  if (filters.account_id && isUuid(filters.account_id)) {
    params.push(filters.account_id);
    where.push(`ct.account_id = $${params.length}`);
  }
  if (filters.type && ['add', 'remove', 'deduct', 'refund', 'set'].includes(filters.type)) {
    params.push(filters.type);
    where.push(`ct.type = $${params.length}`);
  }

  const page = Math.max(1, Number(filters.page) || 1);
  const limit = Math.min(100, Math.max(1, Number(filters.limit) || 25));
  const offset = (page - 1) * limit;
  const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';

  const countRes = await pool.query(
    `SELECT count(*)::int AS total FROM credit_transactions ct ${whereSql}`,
    params
  );

  params.push(limit, offset);
  const { rows } = await pool.query(
    `SELECT ct.id, ct.account_id, a.username AS account_username, a.role AS account_role,
            ct.actor_account_id, act.username AS actor_username,
            ct.type, ct.amount_cents, ct.balance_before_cents, ct.balance_after_cents,
            ct.plan_id, ct.quantity, ct.unit_price_cents, ct.reference_id, ct.note, ct.created_at
     FROM credit_transactions ct
     INNER JOIN accounts a ON a.id = ct.account_id
     LEFT JOIN accounts act ON act.id = ct.actor_account_id
     ${whereSql}
     ORDER BY ct.created_at DESC
     LIMIT $${params.length - 1} OFFSET $${params.length}`,
    params
  );

  return {
    items: rows.map((r) => ({
      ...r,
      amount_cents: Number(r.amount_cents),
      amount_usd: formatCentsToUsd(r.amount_cents),
      balance_before_cents: Number(r.balance_before_cents),
      balance_before_usd: formatCentsToUsd(r.balance_before_cents),
      balance_after_cents: Number(r.balance_after_cents),
      balance_after_usd: formatCentsToUsd(r.balance_after_cents),
      unit_price_usd: r.unit_price_cents !== null ? formatCentsToUsd(r.unit_price_cents) : null,
    })),
    pagination: {
      page,
      limit,
      total: countRes.rows[0].total,
      totalPages: Math.ceil(countRes.rows[0].total / limit) || 1,
    },
  };
}

async function mutateCredit(actor, mode, payload, ipAddress) {
  if (actor.role === ROLES.RESELLER) {
    throw new AppError(403, 'FORBIDDEN', 'Resellers cannot modify credit balances');
  }
  if ((mode === 'refund' || mode === 'set') && actor.role !== ROLES.DEVELOPER) {
    throw new AppError(403, 'FORBIDDEN', `Only Developer can perform credit ${mode}`);
  }

  const accountId = payload.account_id;
  if (!isUuid(accountId)) {
    throw new AppError(400, 'INVALID_REQUEST', 'Valid account_id is required');
  }
  const cents = parseUsdToCents(payload.amount);
  if (cents === null || (mode !== 'set' && cents <= 0)) {
    throw new AppError(400, 'INVALID_REQUEST', 'Valid positive USD amount is required');
  }

  const note = sanitizeText(payload.note || '', 400);
  const referenceId = sanitizeText(payload.reference_id || '', 128) || null;

  return withTransaction(async (client) => {
    const target = await assertCanManageAccount(client, actor, accountId);
    if (target.role !== ROLES.RESELLER) {
      throw new AppError(400, 'INVALID_REQUEST', 'Credit adjustments apply to Reseller accounts only');
    }
    if (target.status === 'deleted') {
      throw new AppError(400, 'INVALID_REQUEST', 'Cannot modify credit of a deleted account');
    }

    // Lock reseller row to guarantee atomic balance transitions
    const locked = await client.query(
      `SELECT id, username, credit_cents FROM accounts WHERE id = $1 FOR UPDATE`,
      [target.id]
    );
    const beforeCents = Number(locked.rows[0].credit_cents);
    let afterCents = beforeCents;
    let deltaCents = 0;

    if (mode === 'add' || mode === 'refund') {
      deltaCents = cents;
      afterCents = beforeCents + cents;
    } else if (mode === 'remove') {
      if (beforeCents < cents) {
        throw new AppError(
          400,
          'INSUFFICIENT_CREDIT',
          `Cannot remove $${formatCentsToUsd(cents)}: current balance is $${formatCentsToUsd(beforeCents)}`
        );
      }
      deltaCents = -cents;
      afterCents = beforeCents - cents;
    } else if (mode === 'set') {
      afterCents = cents;
      deltaCents = afterCents - beforeCents;
    }

    await client.query(
      `UPDATE accounts SET credit_cents = $1, updated_at = NOW() WHERE id = $2`,
      [afterCents, target.id]
    );

    const txRes = await client.query(
      `INSERT INTO credit_transactions (
        account_id, actor_account_id, type, amount_cents,
        balance_before_cents, balance_after_cents, reference_id, note
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
      RETURNING id, created_at`,
      [target.id, actor.id, mode, deltaCents, beforeCents, afterCents, referenceId, note]
    );

    await recordAudit(client, {
      actorAccountId: actor.id,
      actorUsername: actor.username,
      actorRole: actor.role,
      action: `credit.${mode}`,
      targetResource: `account:${target.id}`,
      previousValue: { credit_cents: beforeCents, credit_usd: formatCentsToUsd(beforeCents) },
      newValue: {
        credit_cents: afterCents,
        credit_usd: formatCentsToUsd(afterCents),
        delta_cents: deltaCents,
        note,
      },
      ipAddress,
    });

    return {
      transaction_id: txRes.rows[0].id,
      account_id: target.id,
      username: target.username,
      type: mode,
      amount_cents: deltaCents,
      amount_usd: formatCentsToUsd(deltaCents),
      balance_before_cents: beforeCents,
      balance_before_usd: formatCentsToUsd(beforeCents),
      balance_after_cents: afterCents,
      balance_after_usd: formatCentsToUsd(afterCents),
      created_at: txRes.rows[0].created_at,
    };
  });
}

module.exports = {
  getBalance,
  listTransactions,
  mutateCredit,
};
