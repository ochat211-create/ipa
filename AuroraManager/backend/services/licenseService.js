'use strict';

const { pool, withTransaction } = require('../config/database');
const { ROLES, PLAN_LIMITS } = require('../config/constants');
const {
  generateLicenseKey,
  hashLicenseKey,
  encryptSecret,
  decryptSecret,
  isValidLicenseKeyFormat,
} = require('../utils/crypto');
const { formatCentsToUsd, multiplyCents } = require('../utils/money');
const { isUuid, resolvePlanId, parsePositiveInt, sanitizeText } = require('../utils/validation');
const { buildLicenseScope, assertCanAccessLicense, assertCanManageAccount } = require('../models/ownership');
const { AppError } = require('../middleware/errorHandler');
const { recordAudit } = require('../utils/audit');
const { getEffectiveUnitPriceCents } = require('./pricingService');
const { getSettings } = require('./systemService');

async function syncExpiredLicenses(db) {
  await (db || pool).query(
    `UPDATE licenses
     SET status = 'expired', remaining_seconds = 0, updated_at = NOW()
     WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at <= NOW()`
  );
}

function computeRemainingSeconds(row) {
  if (row.status === 'unused') return Number(row.duration_seconds);
  if (row.status === 'paused') return Math.max(0, Number(row.remaining_seconds || 0));
  if (row.status === 'active' && row.expires_at) {
    return Math.max(0, Math.floor((new Date(row.expires_at).getTime() - Date.now()) / 1000));
  }
  if (row.status === 'banned') {
    if (row.paused_at) return Math.max(0, Number(row.remaining_seconds || 0));
    if (row.expires_at) return Math.max(0, Math.floor((new Date(row.expires_at).getTime() - Date.now()) / 1000));
    return Number(row.duration_seconds);
  }
  return 0;
}

function formatLicenseRow(row, includeKey = true) {
  let plainKey = null;
  if (includeKey && row.encrypted_key) {
    try {
      plainKey = decryptSecret(row.encrypted_key);
    } catch {
      plainKey = null;
    }
  }
  return {
    id: row.id,
    license_key: plainKey,
    plan: row.plan,
    duration_seconds: Number(row.duration_seconds),
    purchase_price_cents: Number(row.purchase_price),
    purchase_price_usd: formatCentsToUsd(row.purchase_price),
    status: row.status,
    created_by: row.created_by,
    creator_username: row.creator_username || null,
    owner_account_id: row.owner_account_id,
    owner_username: row.owner_username || null,
    created_at: row.created_at,
    activated_at: row.activated_at,
    expires_at: row.expires_at,
    paused_at: row.paused_at,
    remaining_seconds: computeRemainingSeconds(row),
    hwid_bound: Boolean(row.hwid_hash),
    hwid_fingerprint: row.hwid_hash ? `${row.hwid_hash.slice(0, 12)}...` : null,
    hwid_reset_count: Number(row.hwid_reset_count || 0),
    last_hwid_reset: row.last_hwid_reset,
    last_validated_at: row.last_validated_at,
    banned_at: row.banned_at,
    ban_reason: row.ban_reason,
    deleted_at: row.deleted_at,
    updated_at: row.updated_at,
    notes: row.notes || '',
  };
}

function resolvePlanDuration(planId, plan, payload) {
  const limits = PLAN_LIMITS[planId];
  if (planId === 'hour') {
    const rawHours = payload.duration_hours ?? payload.hours ?? payload.duration;
    const hours = parsePositiveInt(rawHours, limits.min, limits.max);
    if (!hours) {
      throw new AppError(400, 'INVALID_DURATION', `Hourly plan requires duration between ${limits.min} and ${limits.max} hours`);
    }
    return { multiplier: hours, durationSeconds: hours * 3600, label: `Hourly (${hours}h)` };
  }
  if (planId === 'custom') {
    const rawDays = payload.duration_days ?? payload.days ?? payload.duration;
    const days = parsePositiveInt(rawDays, limits.min, limits.max);
    if (!days) {
      throw new AppError(400, 'INVALID_DURATION', `Custom plan requires duration between ${limits.min} and ${limits.max} days`);
    }
    return { multiplier: days, durationSeconds: days * 86400, label: `Custom (${days}d)` };
  }
  return { multiplier: 1, durationSeconds: Number(plan.duration_seconds), label: plan.name };
}

async function generateKeys(actor, payload, ipAddress) {
  const planId = resolvePlanId(payload.plan);
  if (!planId) {
    throw new AppError(400, 'INVALID_PLAN', 'Supported plans: hour, 1day (day), 7day (week), 31day (month), custom');
  }

  const settings = await getSettings();
  const maxQty = Math.max(1, Number(settings.max_bulk_generate_quantity) || 100);
  const quantity = parsePositiveInt(payload.quantity ?? 1, 1, maxQty);
  if (!quantity) {
    throw new AppError(400, 'INVALID_REQUEST', `Quantity must be an integer between 1 and ${maxQty}`);
  }

  const notes = sanitizeText(payload.notes || '', 500);
  const idempotencyKey = payload.idempotencyKey ? String(payload.idempotencyKey).trim().slice(0, 128) : null;

  return withTransaction(async (client) => {
    // Check idempotency key to prevent duplicate generation / double-deduction
    if (idempotencyKey) {
      const existingIdem = await client.query(
        `SELECT response_status, response_body FROM idempotency_keys
         WHERE key = $1 AND account_id = $2 AND endpoint = '/api/v1/keys/generate'`,
        [idempotencyKey, actor.id]
      );
      if (existingIdem.rows.length > 0) {
        return { idempotentReplay: true, data: existingIdem.rows[0].response_body };
      }
    }

    // Lock actor account row atomically
    const accRes = await client.query(
      `SELECT id, username, role, unlimited_credit, credit_cents, status FROM accounts WHERE id = $1 FOR UPDATE`,
      [actor.id]
    );
    const acc = accRes.rows[0];
    if (!acc || acc.status !== 'active') {
      throw new AppError(403, 'ACCOUNT_INACTIVE', 'Account is not active');
    }

    const planRes = await client.query(
      `SELECT id, name, duration_hours, duration_seconds, price_cents FROM license_plans WHERE id = $1`,
      [planId]
    );
    if (planRes.rows.length === 0) {
      throw new AppError(400, 'INVALID_PLAN', 'Plan not found');
    }
    const plan = planRes.rows[0];
    const durationSpec = resolvePlanDuration(planId, plan, payload);
    const durationSeconds = durationSpec.durationSeconds;

    // Compute price strictly on backend (per-unit rate * duration multiplier * quantity)
    const unitRateCents = acc.unlimited_credit
      ? 0
      : await getEffectiveUnitPriceCents(client, acc.id, planId);
    const unitPriceCents = acc.unlimited_credit ? 0 : multiplyCents(unitRateCents, durationSpec.multiplier);
    const totalCostCents = acc.unlimited_credit ? 0 : multiplyCents(unitPriceCents, quantity);
    const beforeCents = Number(acc.credit_cents);
    let afterCents = beforeCents;

    if (!acc.unlimited_credit) {
      if (beforeCents < totalCostCents) {
        throw new AppError(
          400,
          'INSUFFICIENT_CREDIT',
          `Insufficient credit. Required: $${formatCentsToUsd(totalCostCents)}, Available: $${formatCentsToUsd(beforeCents)}`
        );
      }
      afterCents = beforeCents - totalCostCents;
      await client.query(
        `UPDATE accounts SET credit_cents = $1, updated_at = NOW() WHERE id = $2`,
        [afterCents, acc.id]
      );
    }

    const generated = [];
    for (let i = 0; i < quantity; i += 1) {
      let inserted = null;
      for (let attempt = 0; attempt < 10; attempt += 1) {
        const plainKey = generateLicenseKey();
        if (!isValidLicenseKeyFormat(plainKey)) {
          throw new Error('Generated key failed format check');
        }
        const keyHash = hashLicenseKey(plainKey);
        const encryptedKey = encryptSecret(plainKey);

        try {
          await client.query('SAVEPOINT key_insert');
          const ins = await client.query(
            `INSERT INTO licenses (
              key_hash, encrypted_key, plan, duration_seconds, purchase_price,
              status, created_by, owner_account_id, remaining_seconds, notes
            ) VALUES ($1, $2, $3, $4, $5, 'unused', $6, $6, $4, $7)
            RETURNING id, created_at`,
            [keyHash, encryptedKey, planId, durationSeconds, unitPriceCents, acc.id, notes]
          );
          await client.query('RELEASE SAVEPOINT key_insert');
          inserted = {
            id: ins.rows[0].id,
            license_key: plainKey,
            plan: planId,
            duration_seconds: durationSeconds,
            status: 'unused',
            created_at: ins.rows[0].created_at,
          };
          break;
        } catch (err) {
          await client.query('ROLLBACK TO SAVEPOINT key_insert');
          if (err && err.code === '23505') {
            continue; // Collision retry
          }
          throw err;
        }
      }
      if (!inserted) {
        throw new AppError(500, 'KEY_COLLISION_EXHAUSTED', 'Failed to allocate unique license key');
      }
      generated.push(inserted);
    }

    if (!acc.unlimited_credit) {
      await client.query(
        `INSERT INTO credit_transactions (
          account_id, actor_account_id, type, amount_cents,
          balance_before_cents, balance_after_cents,
          plan_id, quantity, unit_price_cents, reference_id, note
        ) VALUES ($1, $1, 'deduct', $2, $3, $4, $5, $6, $7, $8, $9)`,
        [
          acc.id,
          -totalCostCents,
          beforeCents,
          afterCents,
          planId,
          quantity,
          unitPriceCents,
          generated[0].id,
          `Generated ${quantity} x ${durationSpec.label} license key(s)`,
        ]
      );
    }

    await recordAudit(client, {
      actorAccountId: acc.id,
      actorUsername: acc.username,
      actorRole: acc.role,
      action: 'license.generated',
      targetResource: `plan:${planId}`,
      newValue: {
        plan: planId,
        duration_seconds: durationSeconds,
        quantity,
        unit_rate_cents: unitRateCents,
        unit_price_cents: unitPriceCents,
        total_cost_cents: totalCostCents,
        license_ids: generated.map((g) => g.id).slice(0, 20),
      },
      ipAddress,
    });

    const responseData = {
      plan: planId,
      plan_name: durationSpec.label,
      duration_seconds: durationSeconds,
      duration_hours: Math.round(durationSeconds / 3600),
      quantity,
      unit_rate_cents: unitRateCents,
      unit_rate_usd: formatCentsToUsd(unitRateCents),
      unit_price_cents: unitPriceCents,
      unit_price_usd: formatCentsToUsd(unitPriceCents),
      total_cost_cents: totalCostCents,
      total_cost_usd: formatCentsToUsd(totalCostCents),
      remaining_credit_cents: afterCents,
      remaining_credit_usd: acc.unlimited_credit ? 'Unlimited' : formatCentsToUsd(afterCents),
      unlimited_credit: acc.unlimited_credit,
      keys: generated,
    };

    if (idempotencyKey) {
      await client.query(
        `INSERT INTO idempotency_keys (key, account_id, endpoint, response_status, response_body)
         VALUES ($1, $2, '/api/v1/keys/generate', 201, $3::jsonb)
         ON CONFLICT (key, account_id, endpoint) DO NOTHING`,
        [idempotencyKey, acc.id, JSON.stringify(responseData)]
      );
    }

    return { idempotentReplay: false, data: responseData };
  });
}

async function listKeys(actor, filters = {}) {
  await syncExpiredLicenses(pool);

  const params = [];
  const where = [buildLicenseScope(actor, params)];

  if (filters.status && ['unused', 'active', 'expired', 'paused', 'banned', 'deleted'].includes(filters.status)) {
    params.push(filters.status);
    where.push(`l.status = $${params.length}`);
  } else if (filters.include_deleted !== 'true') {
    where.push(`l.status <> 'deleted'`);
  }

  if (filters.plan) {
    const filterPlan = resolvePlanId(filters.plan);
    if (filterPlan) {
      params.push(filterPlan);
      where.push(`l.plan = $${params.length}`);
    }
  }
  if (filters.creator_id && isUuid(filters.creator_id)) {
    params.push(filters.creator_id);
    where.push(`l.created_by = $${params.length}`);
  }
  if (filters.reseller_id && isUuid(filters.reseller_id)) {
    params.push(filters.reseller_id);
    where.push(`l.owner_account_id = $${params.length}`);
  }
  if (filters.hwid_status === 'bound') {
    where.push(`l.hwid_hash IS NOT NULL`);
  } else if (filters.hwid_status === 'unbound') {
    where.push(`l.hwid_hash IS NULL`);
  }
  if (filters.date_from) {
    const d = new Date(filters.date_from);
    if (!Number.isNaN(d.getTime())) {
      params.push(d.toISOString());
      where.push(`l.created_at >= $${params.length}`);
    }
  }
  if (filters.date_to) {
    const d = new Date(filters.date_to);
    if (!Number.isNaN(d.getTime())) {
      params.push(d.toISOString());
      where.push(`l.created_at <= $${params.length}`);
    }
  }
  if (filters.search) {
    const q = String(filters.search).trim();
    const upper = q.toUpperCase();
    if (isValidLicenseKeyFormat(upper)) {
      params.push(hashLicenseKey(upper));
      where.push(`l.key_hash = $${params.length}`);
    } else if (isUuid(q)) {
      params.push(q);
      where.push(`l.id = $${params.length}`);
    } else {
      params.push(`%${q}%`);
      where.push(`(l.notes ILIKE $${params.length} OR creator.username ILIKE $${params.length} OR owner.username ILIKE $${params.length})`);
    }
  }

  const sortMap = {
    created_at: 'l.created_at',
    expires_at: 'l.expires_at',
    activated_at: 'l.activated_at',
    status: 'l.status',
    plan: 'l.plan',
  };
  const sortCol = sortMap[filters.sort_by] || 'l.created_at';
  const sortDir = String(filters.sort_dir || 'desc').toLowerCase() === 'asc' ? 'ASC' : 'DESC';

  const page = Math.max(1, Number(filters.page) || 1);
  const limit = Math.min(200, Math.max(1, Number(filters.limit) || 25));
  const offset = (page - 1) * limit;
  const whereSql = `WHERE ${where.join(' AND ')}`;

  const countRes = await pool.query(
    `SELECT count(*)::int AS total
     FROM licenses l
     LEFT JOIN accounts creator ON creator.id = l.created_by
     LEFT JOIN accounts owner ON owner.id = l.owner_account_id
     ${whereSql}`,
    params
  );

  params.push(limit, offset);
  const { rows } = await pool.query(
    `SELECT l.*,
            creator.username AS creator_username,
            owner.username AS owner_username
     FROM licenses l
     LEFT JOIN accounts creator ON creator.id = l.created_by
     LEFT JOIN accounts owner ON owner.id = l.owner_account_id
     ${whereSql}
     ORDER BY ${sortCol} ${sortDir} NULLS LAST, l.id DESC
     LIMIT $${params.length - 1} OFFSET $${params.length}`,
    params
  );

  return {
    items: rows.map((r) => formatLicenseRow(r, true)),
    pagination: {
      page,
      limit,
      total: countRes.rows[0].total,
      totalPages: Math.ceil(countRes.rows[0].total / limit) || 1,
    },
  };
}

async function getKeyDetails(actor, licenseId) {
  if (!isUuid(licenseId)) throw new AppError(400, 'INVALID_REQUEST', 'Invalid license ID');
  await syncExpiredLicenses(pool);
  const row = await assertCanAccessLicense(pool, actor, licenseId);

  const [actHistory, resetHistory] = await Promise.all([
    pool.query(
      `SELECT id, event_type, platform, app_version, ip_address, result_code, created_at
       FROM license_activation_history
       WHERE license_id = $1
       ORDER BY created_at DESC
       LIMIT 50`,
      [licenseId]
    ),
    pool.query(
      `SELECT h.id, h.actor_account_id, a.username AS actor_username, h.reason, h.scope, h.created_at
       FROM hwid_reset_history h
       LEFT JOIN accounts a ON a.id = h.actor_account_id
       WHERE h.license_id = $1
       ORDER BY h.created_at DESC
       LIMIT 50`,
      [licenseId]
    ),
  ]);

  return {
    ...formatLicenseRow(row, true),
    activation_history: actHistory.rows,
    hwid_reset_history: resetHistory.rows,
  };
}

async function banKey(actor, licenseId, reason, ipAddress) {
  if (!isUuid(licenseId)) throw new AppError(400, 'INVALID_REQUEST', 'Invalid license ID');
  return withTransaction(async (client) => {
    const lic = await assertCanAccessLicense(client, actor, licenseId);
    if (lic.status === 'deleted') throw new AppError(400, 'INVALID_REQUEST', 'Cannot ban a deleted key');
    if (lic.status === 'banned') return { id: lic.id, status: 'banned' };

    const cleanReason = sanitizeText(reason || 'Banned by administrator', 300);
    await client.query(
      `UPDATE licenses SET status = 'banned', banned_at = NOW(), ban_reason = $1, updated_at = NOW() WHERE id = $2`,
      [cleanReason, lic.id]
    );
    await client.query(
      `UPDATE license_sessions SET revoked_at = NOW() WHERE license_id = $1 AND revoked_at IS NULL`,
      [lic.id]
    );
    await recordAudit(client, {
      actorAccountId: actor.id,
      actorUsername: actor.username,
      actorRole: actor.role,
      action: 'license.banned',
      targetResource: `license:${lic.id}`,
      previousValue: { status: lic.status },
      newValue: { status: 'banned', ban_reason: cleanReason },
      ipAddress,
    });
    return { id: lic.id, status: 'banned', ban_reason: cleanReason };
  });
}

async function unbanKey(actor, licenseId, ipAddress) {
  if (actor.role === ROLES.RESELLER) {
    throw new AppError(403, 'FORBIDDEN', 'Resellers cannot unban keys without administrative approval');
  }
  if (!isUuid(licenseId)) throw new AppError(400, 'INVALID_REQUEST', 'Invalid license ID');

  return withTransaction(async (client) => {
    const lic = await assertCanAccessLicense(client, actor, licenseId);
    if (lic.status !== 'banned') {
      throw new AppError(400, 'INVALID_REQUEST', 'License is not banned');
    }

    let restoredStatus = 'unused';
    if (lic.activated_at) {
      if (lic.paused_at) {
        restoredStatus = 'paused';
      } else if (lic.expires_at && new Date(lic.expires_at).getTime() <= Date.now()) {
        restoredStatus = 'expired';
      } else {
        restoredStatus = 'active';
      }
    }

    await client.query(
      `UPDATE licenses SET status = $1, banned_at = NULL, ban_reason = NULL, updated_at = NOW() WHERE id = $2`,
      [restoredStatus, lic.id]
    );

    await recordAudit(client, {
      actorAccountId: actor.id,
      actorUsername: actor.username,
      actorRole: actor.role,
      action: 'license.unbanned',
      targetResource: `license:${lic.id}`,
      previousValue: { status: 'banned' },
      newValue: { status: restoredStatus },
      ipAddress,
    });
    return { id: lic.id, status: restoredStatus };
  });
}

async function pauseKey(actor, licenseId, ipAddress) {
  if (actor.role === ROLES.RESELLER) {
    throw new AppError(403, 'FORBIDDEN', 'Resellers cannot pause license keys');
  }
  if (!isUuid(licenseId)) throw new AppError(400, 'INVALID_REQUEST', 'Invalid license ID');

  return withTransaction(async (client) => {
    await syncExpiredLicenses(client);
    const lic = await assertCanAccessLicense(client, actor, licenseId);
    if (lic.status !== 'active') {
      throw new AppError(400, 'INVALID_REQUEST', 'Only active licenses can be paused');
    }
    const remSec = Math.max(0, Math.floor((new Date(lic.expires_at).getTime() - Date.now()) / 1000));
    await client.query(
      `UPDATE licenses SET status = 'paused', paused_at = NOW(), remaining_seconds = $1, updated_at = NOW() WHERE id = $2`,
      [remSec, lic.id]
    );
    await client.query(
      `UPDATE license_sessions SET revoked_at = NOW() WHERE license_id = $1 AND revoked_at IS NULL`,
      [lic.id]
    );
    await recordAudit(client, {
      actorAccountId: actor.id,
      actorUsername: actor.username,
      actorRole: actor.role,
      action: 'license.paused',
      targetResource: `license:${lic.id}`,
      previousValue: { status: 'active', expires_at: lic.expires_at },
      newValue: { status: 'paused', remaining_seconds: remSec },
      ipAddress,
    });
    return { id: lic.id, status: 'paused', remaining_seconds: remSec };
  });
}

async function resumeKey(actor, licenseId, ipAddress) {
  if (actor.role === ROLES.RESELLER) {
    throw new AppError(403, 'FORBIDDEN', 'Resellers cannot resume license keys');
  }
  if (!isUuid(licenseId)) throw new AppError(400, 'INVALID_REQUEST', 'Invalid license ID');

  return withTransaction(async (client) => {
    const lic = await assertCanAccessLicense(client, actor, licenseId);
    if (lic.status !== 'paused') {
      throw new AppError(400, 'INVALID_REQUEST', 'Only paused licenses can be resumed');
    }
    const remSec = Math.max(0, Number(lic.remaining_seconds || 0));
    const newExpires = new Date(Date.now() + remSec * 1000);
    const newStatus = remSec > 0 ? 'active' : 'expired';

    await client.query(
      `UPDATE licenses SET status = $1, paused_at = NULL, expires_at = $2, updated_at = NOW() WHERE id = $3`,
      [newStatus, newExpires, lic.id]
    );
    await recordAudit(client, {
      actorAccountId: actor.id,
      actorUsername: actor.username,
      actorRole: actor.role,
      action: 'license.resumed',
      targetResource: `license:${lic.id}`,
      previousValue: { status: 'paused', remaining_seconds: remSec },
      newValue: { status: newStatus, expires_at: newExpires.toISOString() },
      ipAddress,
    });
    return { id: lic.id, status: newStatus, expires_at: newExpires.toISOString(), remaining_seconds: remSec };
  });
}

async function extendKey(actor, licenseId, { hours, seconds }, ipAddress) {
  if (actor.role === ROLES.RESELLER) {
    throw new AppError(403, 'FORBIDDEN', 'Resellers cannot extend license duration');
  }
  if (!isUuid(licenseId)) throw new AppError(400, 'INVALID_REQUEST', 'Invalid license ID');

  const deltaSeconds =
    seconds !== undefined ? parsePositiveInt(seconds, 60, 365 * 86400) : parsePositiveInt(hours, 1, 8760) * 3600;
  if (!deltaSeconds || Number.isNaN(deltaSeconds)) {
    throw new AppError(400, 'INVALID_REQUEST', 'Specify valid positive hours (1..8760) or seconds');
  }

  return withTransaction(async (client) => {
    await syncExpiredLicenses(client);
    const lic = await assertCanAccessLicense(client, actor, licenseId);
    if (lic.status === 'deleted') {
      throw new AppError(400, 'INVALID_REQUEST', 'Cannot extend a deleted license');
    }

    const newDuration = Number(lic.duration_seconds) + deltaSeconds;
    let newExpires = lic.expires_at ? new Date(lic.expires_at) : null;
    let newRem = lic.remaining_seconds !== null ? Number(lic.remaining_seconds) : null;
    let newStatus = lic.status;

    if (lic.status === 'unused') {
      newRem = newDuration;
    } else if (lic.status === 'paused') {
      newRem = Math.max(0, Number(lic.remaining_seconds || 0)) + deltaSeconds;
    } else if (lic.status === 'active') {
      const base = Math.max(Date.now(), new Date(lic.expires_at).getTime());
      newExpires = new Date(base + deltaSeconds * 1000);
      newRem = Math.floor((newExpires.getTime() - Date.now()) / 1000);
    } else if (lic.status === 'expired') {
      newExpires = new Date(Date.now() + deltaSeconds * 1000);
      newRem = deltaSeconds;
      newStatus = 'active';
    } else if (lic.status === 'banned' && lic.expires_at) {
      newExpires = new Date(new Date(lic.expires_at).getTime() + deltaSeconds * 1000);
    }

    await client.query(
      `UPDATE licenses
       SET duration_seconds = $1, expires_at = $2, remaining_seconds = $3, status = $4, updated_at = NOW()
       WHERE id = $5`,
      [newDuration, newExpires, newRem, newStatus, lic.id]
    );

    await recordAudit(client, {
      actorAccountId: actor.id,
      actorUsername: actor.username,
      actorRole: actor.role,
      action: 'license.extended',
      targetResource: `license:${lic.id}`,
      previousValue: { status: lic.status, duration_seconds: Number(lic.duration_seconds), expires_at: lic.expires_at },
      newValue: { status: newStatus, duration_seconds: newDuration, expires_at: newExpires, added_seconds: deltaSeconds },
      ipAddress,
    });

    return {
      id: lic.id,
      status: newStatus,
      duration_seconds: newDuration,
      expires_at: newExpires ? newExpires.toISOString() : null,
      remaining_seconds: newRem,
    };
  });
}

async function reduceKey(actor, licenseId, { hours, seconds }, ipAddress) {
  if (actor.role !== ROLES.DEVELOPER) {
    throw new AppError(403, 'FORBIDDEN', 'Only Developer can reduce license time');
  }
  if (!isUuid(licenseId)) throw new AppError(400, 'INVALID_REQUEST', 'Invalid license ID');

  const deltaSeconds =
    seconds !== undefined ? parsePositiveInt(seconds, 60, 365 * 86400) : parsePositiveInt(hours, 1, 8760) * 3600;
  if (!deltaSeconds || Number.isNaN(deltaSeconds)) {
    throw new AppError(400, 'INVALID_REQUEST', 'Specify valid positive hours or seconds to remove');
  }

  return withTransaction(async (client) => {
    await syncExpiredLicenses(client);
    const lic = await assertCanAccessLicense(client, actor, licenseId);
    if (lic.status === 'deleted') {
      throw new AppError(400, 'INVALID_REQUEST', 'Cannot modify a deleted license');
    }

    const newDuration = Math.max(60, Number(lic.duration_seconds) - deltaSeconds);
    let newExpires = lic.expires_at ? new Date(lic.expires_at) : null;
    let newRem = lic.remaining_seconds !== null ? Number(lic.remaining_seconds) : null;
    let newStatus = lic.status;

    if (lic.status === 'unused') {
      newRem = newDuration;
    } else if (lic.status === 'paused') {
      newRem = Math.max(0, Number(lic.remaining_seconds || 0) - deltaSeconds);
      if (newRem === 0) newStatus = 'expired';
    } else if (lic.status === 'active' && lic.expires_at) {
      newExpires = new Date(new Date(lic.expires_at).getTime() - deltaSeconds * 1000);
      if (newExpires.getTime() <= Date.now()) {
        newStatus = 'expired';
        newRem = 0;
        await client.query(
          `UPDATE license_sessions SET revoked_at = NOW() WHERE license_id = $1 AND revoked_at IS NULL`,
          [lic.id]
        );
      } else {
        newRem = Math.floor((newExpires.getTime() - Date.now()) / 1000);
      }
    }

    await client.query(
      `UPDATE licenses
       SET duration_seconds = $1, expires_at = $2, remaining_seconds = $3, status = $4, updated_at = NOW()
       WHERE id = $5`,
      [newDuration, newExpires, newRem, newStatus, lic.id]
    );

    await recordAudit(client, {
      actorAccountId: actor.id,
      actorUsername: actor.username,
      actorRole: actor.role,
      action: 'license.reduced',
      targetResource: `license:${lic.id}`,
      previousValue: { status: lic.status, duration_seconds: Number(lic.duration_seconds), expires_at: lic.expires_at },
      newValue: { status: newStatus, duration_seconds: newDuration, expires_at: newExpires, removed_seconds: deltaSeconds },
      ipAddress,
    });

    return {
      id: lic.id,
      status: newStatus,
      duration_seconds: newDuration,
      expires_at: newExpires ? newExpires.toISOString() : null,
      remaining_seconds: newRem,
    };
  });
}

async function deleteKey(actor, licenseId, ipAddress) {
  if (!isUuid(licenseId)) throw new AppError(400, 'INVALID_REQUEST', 'Invalid license ID');
  return withTransaction(async (client) => {
    const lic = await assertCanAccessLicense(client, actor, licenseId);
    if (lic.status === 'deleted') return { id: lic.id, status: 'deleted' };

    await client.query(
      `UPDATE licenses SET status = 'deleted', deleted_at = NOW(), updated_at = NOW() WHERE id = $1`,
      [lic.id]
    );
    await client.query(
      `UPDATE license_sessions SET revoked_at = NOW() WHERE license_id = $1 AND revoked_at IS NULL`,
      [lic.id]
    );
    await recordAudit(client, {
      actorAccountId: actor.id,
      actorUsername: actor.username,
      actorRole: actor.role,
      action: 'license.deleted',
      targetResource: `license:${lic.id}`,
      previousValue: { status: lic.status },
      newValue: { status: 'deleted' },
      ipAddress,
    });
    return { id: lic.id, status: 'deleted' };
  });
}

async function resetHwid(actor, licenseId, reason, ipAddress) {
  if (!isUuid(licenseId)) throw new AppError(400, 'INVALID_REQUEST', 'Invalid license ID');
  const settings = await getSettings();

  return withTransaction(async (client) => {
    const lic = await assertCanAccessLicense(client, actor, licenseId);
    if (lic.status === 'deleted') {
      throw new AppError(400, 'INVALID_REQUEST', 'Cannot reset HWID on a deleted key');
    }

    if (actor.role === ROLES.RESELLER) {
      const maxResets = Number(settings.hwid_reset_limit_reseller ?? 3);
      if (maxResets >= 0 && Number(lic.hwid_reset_count) >= maxResets) {
        throw new AppError(403, 'HWID_RESET_LIMIT', `HWID reset limit (${maxResets}) reached for this key`);
      }
      const cooldownMins = Number(settings.hwid_reset_cooldown_minutes ?? 60);
      if (cooldownMins > 0 && lic.last_hwid_reset) {
        const elapsedMs = Date.now() - new Date(lic.last_hwid_reset).getTime();
        if (elapsedMs < cooldownMins * 60 * 1000) {
          const waitMins = Math.ceil((cooldownMins * 60 * 1000 - elapsedMs) / 60000);
          throw new AppError(429, 'HWID_RESET_COOLDOWN', `HWID reset cooldown active. Try again in ${waitMins} min(s)`);
        }
      }
    }

    const prevHash = lic.hwid_hash;
    const cleanReason = sanitizeText(reason || 'Manual HWID reset', 300);

    await client.query(
      `UPDATE licenses
       SET hwid_hash = NULL, hwid_reset_count = hwid_reset_count + 1, last_hwid_reset = NOW(), updated_at = NOW()
       WHERE id = $1`,
      [lic.id]
    );
    await client.query(
      `UPDATE license_sessions SET revoked_at = NOW() WHERE license_id = $1 AND revoked_at IS NULL`,
      [lic.id]
    );
    await client.query(
      `INSERT INTO hwid_reset_history (license_id, actor_account_id, previous_hwid_hash, reason, scope)
       VALUES ($1, $2, $3, $4, 'single')`,
      [lic.id, actor.id, prevHash, cleanReason]
    );
    await recordAudit(client, {
      actorAccountId: actor.id,
      actorUsername: actor.username,
      actorRole: actor.role,
      action: 'license.hwid_reset',
      targetResource: `license:${lic.id}`,
      previousValue: { hwid_bound: Boolean(prevHash), hwid_reset_count: lic.hwid_reset_count },
      newValue: { hwid_bound: false, hwid_reset_count: lic.hwid_reset_count + 1, reason: cleanReason },
      ipAddress,
    });

    return {
      id: lic.id,
      hwid_bound: false,
      hwid_reset_count: lic.hwid_reset_count + 1,
    };
  });
}

async function bulkAction(actor, action, payload, ipAddress) {
  const { ids, reseller_id, global: isGlobal, hours, reason, confirm } = payload || {};

  if (!confirm) {
    throw new AppError(400, 'CONFIRMATION_REQUIRED', 'Explicit confirmation is required for bulk operations');
  }

  // Permission validation
  if (actor.role === ROLES.RESELLER) {
    throw new AppError(403, 'FORBIDDEN', 'Resellers cannot perform bulk license actions');
  }
  if (isGlobal && actor.role !== ROLES.DEVELOPER) {
    throw new AppError(403, 'FORBIDDEN', 'Only Developer can execute global bulk operations');
  }
  if (reseller_id && actor.role === ROLES.ADMIN) {
    await assertCanManageAccount(pool, actor, reseller_id);
  }
  if (reseller_id && actor.role === ROLES.ADMIN && action !== 'reset-hwid') {
    throw new AppError(403, 'FORBIDDEN', 'Admins can only bulk-reset HWIDs by Reseller');
  }

  return withTransaction(async (client) => {
    await syncExpiredLicenses(client);

    const params = [];
    const where = [buildLicenseScope(actor, params), `l.status <> 'deleted'`];

    if (isGlobal) {
      // Developer global scope already unfiltered
    } else if (reseller_id) {
      if (!isUuid(reseller_id)) throw new AppError(400, 'INVALID_REQUEST', 'Invalid reseller_id');
      params.push(reseller_id);
      where.push(`l.owner_account_id = $${params.length}`);
    } else if (Array.isArray(ids) && ids.length > 0) {
      const validIds = ids.filter(isUuid);
      if (validIds.length === 0) throw new AppError(400, 'INVALID_REQUEST', 'No valid license IDs provided');
      params.push(validIds);
      where.push(`l.id = ANY($${params.length}::uuid[])`);
    } else {
      throw new AppError(400, 'INVALID_REQUEST', 'Provide ids, reseller_id, or global=true');
    }

    const { rows: targets } = await client.query(
      `SELECT l.* FROM licenses l WHERE ${where.join(' AND ')} FOR UPDATE`,
      params
    );

    if (targets.length === 0) {
      return { action, affected_count: 0 };
    }

    const targetIds = targets.map((t) => t.id);
    const cleanReason = sanitizeText(reason || `Bulk ${action}`, 300);
    let affected = 0;

    if (action === 'ban') {
      const r = await client.query(
        `UPDATE licenses SET status = 'banned', banned_at = NOW(), ban_reason = $1, updated_at = NOW()
         WHERE id = ANY($2::uuid[]) AND status <> 'banned'`,
        [cleanReason, targetIds]
      );
      affected = r.rowCount;
      await client.query(
        `UPDATE license_sessions SET revoked_at = NOW() WHERE license_id = ANY($1::uuid[]) AND revoked_at IS NULL`,
        [targetIds]
      );
    } else if (action === 'unban') {
      for (const lic of targets) {
        if (lic.status !== 'banned') continue;
        let restored = 'unused';
        if (lic.activated_at) {
          if (lic.paused_at) restored = 'paused';
          else if (lic.expires_at && new Date(lic.expires_at).getTime() <= Date.now()) restored = 'expired';
          else restored = 'active';
        }
        await client.query(
          `UPDATE licenses SET status = $1, banned_at = NULL, ban_reason = NULL, updated_at = NOW() WHERE id = $2`,
          [restored, lic.id]
        );
        affected += 1;
      }
    } else if (action === 'delete') {
      const r = await client.query(
        `UPDATE licenses SET status = 'deleted', deleted_at = NOW(), updated_at = NOW()
         WHERE id = ANY($1::uuid[]) AND status <> 'deleted'`,
        [targetIds]
      );
      affected = r.rowCount;
      await client.query(
        `UPDATE license_sessions SET revoked_at = NOW() WHERE license_id = ANY($1::uuid[]) AND revoked_at IS NULL`,
        [targetIds]
      );
    } else if (action === 'pause') {
      const r = await client.query(
        `UPDATE licenses
         SET status = 'paused', paused_at = NOW(),
             remaining_seconds = GREATEST(0, EXTRACT(EPOCH FROM (expires_at - NOW()))::BIGINT),
             updated_at = NOW()
         WHERE id = ANY($1::uuid[]) AND status = 'active'`,
        [targetIds]
      );
      affected = r.rowCount;
      await client.query(
        `UPDATE license_sessions SET revoked_at = NOW() WHERE license_id = ANY($1::uuid[]) AND revoked_at IS NULL`,
        [targetIds]
      );
    } else if (action === 'resume') {
      const r = await client.query(
        `UPDATE licenses
         SET status = CASE WHEN COALESCE(remaining_seconds, 0) > 0 THEN 'active' ELSE 'expired' END,
             paused_at = NULL,
             expires_at = NOW() + (COALESCE(remaining_seconds, 0) * INTERVAL '1 second'),
             updated_at = NOW()
         WHERE id = ANY($1::uuid[]) AND status = 'paused'`,
        [targetIds]
      );
      affected = r.rowCount;
    } else if (action === 'extend') {
      const addHours = parsePositiveInt(hours, 1, 8760);
      if (!addHours) throw new AppError(400, 'INVALID_REQUEST', 'Valid positive hours required for bulk extend');
      const addSec = addHours * 3600;
      for (const lic of targets) {
        if (isGlobal && lic.status !== 'active') continue; // Global compensation extends active keys
        const newDur = Number(lic.duration_seconds) + addSec;
        let newExp = lic.expires_at ? new Date(lic.expires_at) : null;
        let newRem = lic.remaining_seconds !== null ? Number(lic.remaining_seconds) : null;
        let newStatus = lic.status;
        if (lic.status === 'unused') newRem = newDur;
        else if (lic.status === 'paused') newRem = Math.max(0, Number(lic.remaining_seconds || 0)) + addSec;
        else if (lic.status === 'active') {
          newExp = new Date(Math.max(Date.now(), new Date(lic.expires_at).getTime()) + addSec * 1000);
          newRem = Math.floor((newExp.getTime() - Date.now()) / 1000);
        } else if (lic.status === 'expired') {
          newExp = new Date(Date.now() + addSec * 1000);
          newRem = addSec;
          newStatus = 'active';
        }
        await client.query(
          `UPDATE licenses SET duration_seconds = $1, expires_at = $2, remaining_seconds = $3, status = $4, updated_at = NOW() WHERE id = $5`,
          [newDur, newExp, newRem, newStatus, lic.id]
        );
        affected += 1;
      }
    } else if (action === 'reset-hwid') {
      const scopeLabel = isGlobal ? 'global' : reseller_id ? 'reseller' : 'bulk';
      for (const lic of targets) {
        if (!lic.hwid_hash && (isGlobal || reseller_id)) continue;
        await client.query(
          `UPDATE licenses SET hwid_hash = NULL, hwid_reset_count = hwid_reset_count + 1, last_hwid_reset = NOW(), updated_at = NOW() WHERE id = $1`,
          [lic.id]
        );
        await client.query(
          `INSERT INTO hwid_reset_history (license_id, actor_account_id, previous_hwid_hash, reason, scope)
           VALUES ($1, $2, $3, $4, $5)`,
          [lic.id, actor.id, lic.hwid_hash, cleanReason, scopeLabel]
        );
        affected += 1;
      }
      await client.query(
        `UPDATE license_sessions SET revoked_at = NOW() WHERE license_id = ANY($1::uuid[]) AND revoked_at IS NULL`,
        [targetIds]
      );
    } else {
      throw new AppError(400, 'INVALID_REQUEST', `Unsupported bulk action: ${action}`);
    }

    await recordAudit(client, {
      actorAccountId: actor.id,
      actorUsername: actor.username,
      actorRole: actor.role,
      action: `license.bulk_${action.replace('-', '_')}`,
      targetResource: isGlobal ? 'licenses:global' : reseller_id ? `reseller:${reseller_id}` : `licenses:selected`,
      newValue: { affected_count: affected, scope: isGlobal ? 'global' : reseller_id ? 'reseller' : 'selected', hours: hours || null, reason: cleanReason },
      ipAddress,
    });

    return { action, affected_count: affected };
  });
}

async function exportKeys(actor, filters = {}, format = 'txt') {
  const data = await listKeys(actor, { ...filters, page: 1, limit: 200 });
  if (format === 'csv') {
    const header = 'license_key,plan,status,creator,created_at,activated_at,expires_at,remaining_seconds,hwid_bound';
    const lines = data.items.map((k) =>
      [
        k.license_key,
        k.plan,
        k.status,
        k.creator_username || '',
        k.created_at ? new Date(k.created_at).toISOString() : '',
        k.activated_at ? new Date(k.activated_at).toISOString() : '',
        k.expires_at ? new Date(k.expires_at).toISOString() : '',
        k.remaining_seconds,
        k.hwid_bound ? 'yes' : 'no',
      ]
        .map((v) => `"${String(v).replace(/"/g, '""')}"`)
        .join(',')
    );
    return { contentType: 'text/csv; charset=utf-8', filename: 'aurora-keys.csv', body: [header, ...lines].join('\n') };
  }
  return {
    contentType: 'text/plain; charset=utf-8',
    filename: 'aurora-keys.txt',
    body: data.items.map((k) => k.license_key).join('\n'),
  };
}

module.exports = {
  syncExpiredLicenses,
  computeRemainingSeconds,
  generateKeys,
  listKeys,
  getKeyDetails,
  banKey,
  unbanKey,
  pauseKey,
  resumeKey,
  extendKey,
  reduceKey,
  deleteKey,
  resetHwid,
  bulkAction,
  exportKeys,
};
