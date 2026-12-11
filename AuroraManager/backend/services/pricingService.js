'use strict';

const { pool, withTransaction } = require('../config/database');
const { ROLES, PLAN_LIMITS } = require('../config/constants');
const { parseUsdToCents, formatCentsToUsd } = require('../utils/money');
const { isUuid, resolvePlanId } = require('../utils/validation');
const { AppError } = require('../middleware/errorHandler');
const { recordAudit } = require('../utils/audit');

async function getEffectiveUnitPriceCents(db, accountId, planId) {
  const override = await db.query(
    `SELECT price_cents FROM reseller_pricing WHERE reseller_account_id = $1 AND plan_id = $2`,
    [accountId, planId]
  );
  if (override.rows.length > 0) {
    return Number(override.rows[0].price_cents);
  }
  const plan = await db.query(`SELECT price_cents FROM license_plans WHERE id = $1`, [planId]);
  if (plan.rows.length === 0) {
    throw new AppError(400, 'INVALID_PLAN', 'Unsupported license plan');
  }
  return Number(plan.rows[0].price_cents);
}

async function getPricing(actor) {
  const { rows: plans } = await pool.query(
    `SELECT id, name, duration_hours, duration_seconds, price_cents, currency, updated_at
     FROM license_plans
     ORDER BY CASE id
       WHEN 'hour' THEN 1
       WHEN '1day' THEN 2
       WHEN '7day' THEN 3
       WHEN '31day' THEN 4
       WHEN 'custom' THEN 5
       ELSE 99
     END ASC`
  );

  let effectivePlans = plans.map((p) => {
    const limits = PLAN_LIMITS[p.id] || null;
    return {
      id: p.id,
      name: p.name,
      duration_hours: p.duration_hours,
      duration_seconds: Number(p.duration_seconds),
      pricing_unit: limits ? limits.unit : 'fixed',
      min_duration: limits ? limits.min : null,
      max_duration: limits ? limits.max : null,
      global_price_cents: Number(p.price_cents),
      global_price_usd: formatCentsToUsd(p.price_cents),
      effective_price_cents: Number(p.price_cents),
      effective_price_usd: formatCentsToUsd(p.price_cents),
      is_custom_price: false,
      currency: p.currency,
      updated_at: p.updated_at,
    };
  });

  if (actor && actor.role === ROLES.RESELLER) {
    const { rows: overrides } = await pool.query(
      `SELECT plan_id, price_cents FROM reseller_pricing WHERE reseller_account_id = $1`,
      [actor.id]
    );
    const map = new Map(overrides.map((o) => [o.plan_id, Number(o.price_cents)]));
    effectivePlans = effectivePlans.map((p) => {
      if (map.has(p.id)) {
        const c = map.get(p.id);
        return {
          ...p,
          effective_price_cents: c,
          effective_price_usd: formatCentsToUsd(c),
          is_custom_price: true,
        };
      }
      return p;
    });
  }

  const result = { plans: effectivePlans };

  if (actor && actor.role === ROLES.DEVELOPER) {
    const { rows: overrides } = await pool.query(
      `SELECT rp.id, rp.reseller_account_id, a.username AS reseller_username,
              rp.plan_id, rp.price_cents, rp.updated_at
       FROM reseller_pricing rp
       INNER JOIN accounts a ON a.id = rp.reseller_account_id
       WHERE a.status <> 'deleted'
       ORDER BY a.username ASC, rp.plan_id ASC`
    );
    const { rows: history } = await pool.query(
      `SELECT ph.id, ph.scope, ph.plan_id, ph.reseller_account_id,
              ra.username AS reseller_username,
              ph.previous_price_cents, ph.new_price_cents,
              cb.username AS changed_by_username, ph.created_at
       FROM price_history ph
       LEFT JOIN accounts ra ON ra.id = ph.reseller_account_id
       LEFT JOIN accounts cb ON cb.id = ph.changed_by
       ORDER BY ph.created_at DESC
       LIMIT 50`
    );
    result.reseller_overrides = overrides.map((o) => ({
      ...o,
      price_cents: Number(o.price_cents),
      price_usd: formatCentsToUsd(o.price_cents),
    }));
    result.history = history.map((h) => ({
      ...h,
      previous_price_usd: h.previous_price_cents !== null ? formatCentsToUsd(h.previous_price_cents) : null,
      new_price_usd: formatCentsToUsd(h.new_price_cents),
    }));
  }

  return result;
}

async function updateGlobalPrice(actor, rawPlanId, priceUsd, ipAddress) {
  const planId = resolvePlanId(rawPlanId);
  if (!planId) {
    throw new AppError(400, 'INVALID_PLAN', 'Supported plans: hour, 1day (day), 7day (week), 31day (month), custom');
  }
  const newCents = parseUsdToCents(priceUsd);
  if (newCents === null) {
    throw new AppError(400, 'INVALID_REQUEST', 'Invalid USD price (use e.g. 0.50, 2.00, 5.00)');
  }

  return withTransaction(async (client) => {
    const { rows } = await client.query(`SELECT * FROM license_plans WHERE id = $1 FOR UPDATE`, [planId]);
    if (rows.length === 0) throw new AppError(404, 'INVALID_PLAN', 'Plan not found');

    const prevCents = Number(rows[0].price_cents);
    await client.query(
      `UPDATE license_plans SET price_cents = $1, updated_by = $2, updated_at = NOW() WHERE id = $3`,
      [newCents, actor.id, planId]
    );
    await client.query(
      `INSERT INTO price_history (scope, plan_id, previous_price_cents, new_price_cents, changed_by)
       VALUES ('global', $1, $2, $3, $4)`,
      [planId, prevCents, newCents, actor.id]
    );

    await recordAudit(client, {
      actorAccountId: actor.id,
      actorUsername: actor.username,
      actorRole: actor.role,
      action: 'pricing.global_updated',
      targetResource: `plan:${planId}`,
      previousValue: { price_cents: prevCents, price_usd: formatCentsToUsd(prevCents) },
      newValue: { price_cents: newCents, price_usd: formatCentsToUsd(newCents) },
      ipAddress,
    });

    return {
      plan: planId,
      price_cents: newCents,
      price_usd: formatCentsToUsd(newCents),
    };
  });
}

async function setResellerPrice(actor, resellerId, rawPlanId, priceUsd, ipAddress) {
  const planId = resolvePlanId(rawPlanId);
  if (!isUuid(resellerId) || !planId) {
    throw new AppError(400, 'INVALID_REQUEST', 'Valid reseller ID and plan (hour|1day|7day|31day|custom) are required');
  }
  const newCents = parseUsdToCents(priceUsd);
  if (newCents === null) {
    throw new AppError(400, 'INVALID_REQUEST', 'Invalid USD price');
  }

  return withTransaction(async (client) => {
    const acc = await client.query(`SELECT id, username, role, status FROM accounts WHERE id = $1`, [resellerId]);
    if (acc.rows.length === 0 || acc.rows[0].role !== ROLES.RESELLER || acc.rows[0].status === 'deleted') {
      throw new AppError(404, 'ACCOUNT_NOT_FOUND', 'Reseller account not found');
    }

    const existing = await client.query(
      `SELECT price_cents FROM reseller_pricing WHERE reseller_account_id = $1 AND plan_id = $2`,
      [resellerId, planId]
    );
    const prevCents = existing.rows.length > 0 ? Number(existing.rows[0].price_cents) : null;

    await client.query(
      `INSERT INTO reseller_pricing (reseller_account_id, plan_id, price_cents, updated_by, updated_at)
       VALUES ($1, $2, $3, $4, NOW())
       ON CONFLICT (reseller_account_id, plan_id)
       DO UPDATE SET price_cents = EXCLUDED.price_cents, updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
      [resellerId, planId, newCents, actor.id]
    );

    await client.query(
      `INSERT INTO price_history (scope, plan_id, reseller_account_id, previous_price_cents, new_price_cents, changed_by)
       VALUES ('reseller', $1, $2, $3, $4, $5)`,
      [planId, resellerId, prevCents, newCents, actor.id]
    );

    await recordAudit(client, {
      actorAccountId: actor.id,
      actorUsername: actor.username,
      actorRole: actor.role,
      action: 'pricing.reseller_updated',
      targetResource: `reseller:${resellerId}:plan:${planId}`,
      previousValue: prevCents !== null ? { price_cents: prevCents } : null,
      newValue: { price_cents: newCents, price_usd: formatCentsToUsd(newCents) },
      ipAddress,
    });

    return {
      reseller_account_id: resellerId,
      plan: planId,
      price_cents: newCents,
      price_usd: formatCentsToUsd(newCents),
    };
  });
}

async function deleteResellerPrice(actor, resellerId, rawPlanId, ipAddress) {
  const planId = resolvePlanId(rawPlanId);
  if (!isUuid(resellerId) || !planId) {
    throw new AppError(400, 'INVALID_REQUEST', 'Valid reseller ID and plan are required');
  }
  const res = await pool.query(
    `DELETE FROM reseller_pricing WHERE reseller_account_id = $1 AND plan_id = $2 RETURNING price_cents`,
    [resellerId, planId]
  );
  if (res.rowCount === 0) {
    throw new AppError(404, 'NOT_FOUND', 'Custom reseller price not found');
  }
  await recordAudit(pool, {
    actorAccountId: actor.id,
    actorUsername: actor.username,
    actorRole: actor.role,
    action: 'pricing.reseller_cleared',
    targetResource: `reseller:${resellerId}:plan:${planId}`,
    previousValue: { price_cents: Number(res.rows[0].price_cents) },
    ipAddress,
  });
  return { cleared: true };
}

module.exports = {
  getEffectiveUnitPriceCents,
  getPricing,
  updateGlobalPrice,
  setResellerPrice,
  deleteResellerPrice,
};
