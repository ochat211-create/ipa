'use strict';

const { pool } = require('../config/database');
const { ROLES } = require('../config/constants');
const { formatCentsToUsd } = require('../utils/money');
const { buildLicenseScope } = require('../models/ownership');
const { getMaintenanceState } = require('../middleware/maintenance');
const { syncExpiredLicenses } = require('./licenseService');

async function getDashboardStats(actor) {
  await syncExpiredLicenses(pool);

  const keyParams = [];
  const keyScope = buildLicenseScope(actor, keyParams);

  const [keyStatsRes, accountCountsRes, creditStatsRes, maintState, selfAccRes] = await Promise.all([
    pool.query(
      `SELECT
         count(*) FILTER (WHERE l.status <> 'deleted')::int AS total_keys,
         count(*) FILTER (WHERE l.status = 'active')::int AS active_keys,
         count(*) FILTER (WHERE l.status = 'unused')::int AS unused_keys,
         count(*) FILTER (WHERE l.status = 'expired')::int AS expired_keys,
         count(*) FILTER (WHERE l.status = 'banned')::int AS banned_keys,
         count(*) FILTER (WHERE l.status = 'paused')::int AS paused_keys,
         count(*) FILTER (WHERE l.status <> 'deleted' AND l.created_at >= date_trunc('day', NOW() AT TIME ZONE 'UTC'))::int AS keys_generated_today,
         count(*) FILTER (WHERE l.activated_at IS NOT NULL AND l.status <> 'deleted')::int AS total_activated_keys,
         count(*) FILTER (WHERE l.hwid_hash IS NOT NULL AND l.status <> 'deleted')::int AS hwid_bound_keys,
         COALESCE(SUM(l.purchase_price) FILTER (WHERE l.status <> 'deleted'), 0)::bigint AS total_revenue_cents,
         COALESCE(SUM(l.purchase_price) FILTER (WHERE l.status <> 'deleted' AND l.created_at >= date_trunc('day', NOW() AT TIME ZONE 'UTC')), 0)::bigint AS revenue_today_cents
       FROM licenses l
       WHERE ${keyScope}`,
      keyParams
    ),
    actor.role === ROLES.DEVELOPER
      ? pool.query(
          `SELECT
             count(*) FILTER (WHERE role = 'admin' AND status <> 'deleted')::int AS total_admins,
             count(*) FILTER (WHERE role = 'reseller' AND status <> 'deleted')::int AS total_resellers
           FROM accounts`
        )
      : actor.role === ROLES.ADMIN
        ? pool.query(
            `SELECT
               0::int AS total_admins,
               count(*) FILTER (WHERE role = 'reseller' AND owner_account_id = $1 AND status <> 'deleted')::int AS total_resellers
             FROM accounts`,
            [actor.id]
          )
        : Promise.resolve({ rows: [{ total_admins: 0, total_resellers: 0 }] }),
    actor.role === ROLES.DEVELOPER
      ? pool.query(
          `SELECT
             COALESCE(SUM(-amount_cents) FILTER (WHERE type = 'deduct' AND created_at >= date_trunc('day', NOW() AT TIME ZONE 'UTC')), 0)::bigint AS credit_spent_today_cents,
             COALESCE(SUM(-amount_cents) FILTER (WHERE type = 'deduct'), 0)::bigint AS total_credit_consumption_cents
           FROM credit_transactions`
        )
      : actor.role === ROLES.ADMIN
        ? pool.query(
            `SELECT
               COALESCE(SUM(-amount_cents) FILTER (WHERE type = 'deduct' AND created_at >= date_trunc('day', NOW() AT TIME ZONE 'UTC')), 0)::bigint AS credit_spent_today_cents,
               COALESCE(SUM(-amount_cents) FILTER (WHERE type = 'deduct'), 0)::bigint AS total_credit_consumption_cents
             FROM credit_transactions
             WHERE account_id IN (SELECT id FROM accounts WHERE role = 'reseller' AND owner_account_id = $1)`,
            [actor.id]
          )
        : pool.query(
            `SELECT
               COALESCE(SUM(-amount_cents) FILTER (WHERE type = 'deduct' AND created_at >= date_trunc('day', NOW() AT TIME ZONE 'UTC')), 0)::bigint AS credit_spent_today_cents,
               COALESCE(SUM(-amount_cents) FILTER (WHERE type = 'deduct'), 0)::bigint AS total_credit_consumption_cents
             FROM credit_transactions
             WHERE account_id = $1`,
            [actor.id]
          ),
    getMaintenanceState(),
    pool.query(`SELECT unlimited_credit, credit_cents FROM accounts WHERE id = $1`, [actor.id]),
  ]);

  const ks = keyStatsRes.rows[0];
  const ac = accountCountsRes.rows[0];
  const cs = creditStatsRes.rows[0];
  const me = selfAccRes.rows[0];

  return {
    available_credit_unlimited: Boolean(me.unlimited_credit),
    available_credit_cents: Number(me.credit_cents),
    available_credit_usd: me.unlimited_credit ? 'Unlimited' : formatCentsToUsd(me.credit_cents),
    total_keys: ks.total_keys,
    active_keys: ks.active_keys,
    unused_keys: ks.unused_keys,
    expired_keys: ks.expired_keys,
    banned_keys: ks.banned_keys,
    paused_keys: ks.paused_keys,
    total_activated_keys: ks.total_activated_keys,
    hwid_bound_keys: ks.hwid_bound_keys,
    keys_generated_today: ks.keys_generated_today,
    total_admins: ac.total_admins,
    total_resellers: ac.total_resellers,
    credit_spent_today_cents: Number(cs.credit_spent_today_cents),
    credit_spent_today_usd: formatCentsToUsd(cs.credit_spent_today_cents),
    total_credit_consumption_cents: Number(cs.total_credit_consumption_cents),
    total_credit_consumption_usd: formatCentsToUsd(cs.total_credit_consumption_cents),
    total_revenue_cents: Number(ks.total_revenue_cents),
    total_revenue_usd: formatCentsToUsd(ks.total_revenue_cents),
    revenue_today_cents: Number(ks.revenue_today_cents),
    revenue_today_usd: formatCentsToUsd(ks.revenue_today_cents),
    website_status: maintState.website_enabled ? 'maintenance' : 'online',
    api_status: maintState.api_enabled ? 'maintenance' : 'online',
  };
}

async function getDashboardActivity(actor) {
  const keyParams = [];
  const keyScope = buildLicenseScope(actor, keyParams);

  const txParams = [];
  let txWhere = 'TRUE';
  if (actor.role === ROLES.RESELLER) {
    txParams.push(actor.id);
    txWhere = `ct.account_id = $1`;
  } else if (actor.role === ROLES.ADMIN) {
    txParams.push(actor.id);
    txWhere = `(ct.account_id IN (SELECT id FROM accounts WHERE role = 'reseller' AND owner_account_id = $1) OR ct.actor_account_id = $1)`;
  }

  const auditParams = [];
  let auditWhere = 'TRUE';
  if (actor.role !== ROLES.DEVELOPER) {
    auditParams.push(actor.id);
    auditWhere = `actor_account_id = $1`;
  }

  const [recentKeysRes, recentTxRes, recentActivityRes, announcementsRes] = await Promise.all([
    pool.query(
      `SELECT l.id, l.plan, l.duration_seconds, l.status, l.purchase_price, l.created_at,
              creator.username AS creator_username
       FROM licenses l
       LEFT JOIN accounts creator ON creator.id = l.created_by
       WHERE ${keyScope} AND l.status <> 'deleted'
       ORDER BY l.created_at DESC
       LIMIT 10`,
      keyParams
    ),
    pool.query(
      `SELECT ct.id, ct.type, ct.amount_cents, ct.balance_after_cents, ct.plan_id, ct.quantity,
              ct.note, ct.created_at, a.username AS account_username
       FROM credit_transactions ct
       INNER JOIN accounts a ON a.id = ct.account_id
       WHERE ${txWhere}
       ORDER BY ct.created_at DESC
       LIMIT 10`,
      txParams
    ),
    pool.query(
      `SELECT id, actor_username, actor_role, action, target_resource, result, created_at
       FROM audit_logs
       WHERE ${auditWhere}
       ORDER BY created_at DESC
       LIMIT 12`,
      auditParams
    ),
    pool.query(
      `SELECT id, title, content, severity, created_at
       FROM announcements
       WHERE is_active = TRUE
       ORDER BY created_at DESC
       LIMIT 5`
    ),
  ]);

  return {
    recent_keys: recentKeysRes.rows.map((r) => ({
      ...r,
      purchase_price_usd: formatCentsToUsd(r.purchase_price),
    })),
    recent_transactions: recentTxRes.rows.map((r) => ({
      ...r,
      amount_usd: formatCentsToUsd(r.amount_cents),
      balance_after_usd: formatCentsToUsd(r.balance_after_cents),
    })),
    recent_activity: recentActivityRes.rows,
    announcements: announcementsRes.rows,
  };
}

async function getDashboardCharts(actor, range = 'daily') {
  const keyParams = [];
  const keyScope = buildLicenseScope(actor, keyParams);

  let interval = '14 days';
  let trunc = 'day';
  let step = '1 day';
  let fmt = 'YYYY-MM-DD';
  if (range === 'weekly') {
    interval = '12 weeks';
    trunc = 'week';
    step = '1 week';
    fmt = 'IYYY-"W"IW';
  } else if (range === 'monthly') {
    interval = '12 months';
    trunc = 'month';
    step = '1 month';
    fmt = 'YYYY-MM';
  }

  const [seriesRes, planBreakdownRes, activationRes] = await Promise.all([
    pool.query(
      `WITH buckets AS (
         SELECT generate_series(
           date_trunc('${trunc}', NOW() AT TIME ZONE 'UTC') - INTERVAL '${interval}',
           date_trunc('${trunc}', NOW() AT TIME ZONE 'UTC'),
           INTERVAL '${step}'
         ) AS bucket
       )
       SELECT
         to_char(b.bucket, '${fmt}') AS label,
         COALESCE(count(l.id), 0)::int AS keys_count,
         COALESCE(SUM(l.purchase_price), 0)::bigint AS revenue_cents
       FROM buckets b
       LEFT JOIN licenses l
         ON date_trunc('${trunc}', l.created_at AT TIME ZONE 'UTC') = b.bucket
         AND l.status <> 'deleted'
         AND (${keyScope})
       GROUP BY b.bucket
       ORDER BY b.bucket ASC`,
      keyParams
    ),
    pool.query(
      `SELECT l.plan, count(*)::int AS count, COALESCE(SUM(l.purchase_price), 0)::bigint AS revenue_cents
       FROM licenses l
       WHERE ${keyScope} AND l.status <> 'deleted'
       GROUP BY l.plan
       ORDER BY l.plan ASC`,
      keyParams
    ),
    pool.query(
      `SELECT
         count(*) FILTER (WHERE l.status = 'unused')::int AS unused,
         count(*) FILTER (WHERE l.status = 'active')::int AS active,
         count(*) FILTER (WHERE l.status = 'expired')::int AS expired,
         count(*) FILTER (WHERE l.status = 'paused')::int AS paused,
         count(*) FILTER (WHERE l.status = 'banned')::int AS banned
       FROM licenses l
       WHERE ${keyScope} AND l.status <> 'deleted'`,
      keyParams
    ),
  ]);

  return {
    range,
    sales_series: seriesRes.rows.map((r) => ({
      label: r.label,
      keys_count: r.keys_count,
      revenue_cents: Number(r.revenue_cents),
      revenue_usd: Number(formatCentsToUsd(r.revenue_cents)),
    })),
    plan_breakdown: planBreakdownRes.rows.map((r) => ({
      plan: r.plan,
      count: r.count,
      revenue_cents: Number(r.revenue_cents),
      revenue_usd: formatCentsToUsd(r.revenue_cents),
    })),
    status_breakdown: activationRes.rows[0],
  };
}

module.exports = {
  getDashboardStats,
  getDashboardActivity,
  getDashboardCharts,
};
