'use strict';

const { pool } = require('../config/database');
const { sanitizeText } = require('../utils/validation');
const { AppError } = require('../middleware/errorHandler');
const { getMaintenanceState } = require('../middleware/maintenance');
const { recordAudit } = require('../utils/audit');
const { bulkAction } = require('./licenseService');

async function updateWebsiteMaintenance(actor, payload, ipAddress) {
  const prev = await getMaintenanceState();
  const enabled = Boolean(payload.enabled);
  const message = sanitizeText(
    payload.message !== undefined ? payload.message : prev.website_message,
    600
  );
  let expiresAt = null;
  if (payload.expires_at) {
    const d = new Date(payload.expires_at);
    if (Number.isNaN(d.getTime())) {
      throw new AppError(400, 'INVALID_REQUEST', 'Invalid ISO-8601 expires_at timestamp');
    }
    expiresAt = d.toISOString();
  }

  await pool.query(
    `UPDATE maintenance_settings
     SET website_enabled = $1, website_message = $2, website_expires_at = $3, updated_by = $4, updated_at = NOW()
     WHERE id = 1`,
    [enabled, message, expiresAt, actor.id]
  );

  await recordAudit(pool, {
    actorAccountId: actor.id,
    actorUsername: actor.username,
    actorRole: actor.role,
    action: 'maintenance.website_updated',
    targetResource: 'maintenance:website',
    previousValue: { enabled: prev.website_configured, expires_at: prev.website_expires_at },
    newValue: { enabled, message, expires_at: expiresAt },
    ipAddress,
  });

  return getMaintenanceState();
}

async function updateApiMaintenance(actor, payload, ipAddress) {
  const prev = await getMaintenanceState();
  const enabled = Boolean(payload.enabled);
  const message = sanitizeText(
    payload.message !== undefined ? payload.message : prev.api_message,
    600
  );
  let expiresAt = null;
  if (payload.expires_at) {
    const d = new Date(payload.expires_at);
    if (Number.isNaN(d.getTime())) {
      throw new AppError(400, 'INVALID_REQUEST', 'Invalid ISO-8601 expires_at timestamp');
    }
    expiresAt = d.toISOString();
  }

  await pool.query(
    `UPDATE maintenance_settings
     SET api_enabled = $1, api_message = $2, api_expires_at = $3, updated_by = $4, updated_at = NOW()
     WHERE id = 1`,
    [enabled, message, expiresAt, actor.id]
  );

  await recordAudit(pool, {
    actorAccountId: actor.id,
    actorUsername: actor.username,
    actorRole: actor.role,
    action: 'maintenance.api_updated',
    targetResource: 'maintenance:api',
    previousValue: { enabled: prev.api_configured, expires_at: prev.api_expires_at },
    newValue: { enabled, message, expires_at: expiresAt },
    ipAddress,
  });

  return getMaintenanceState();
}

async function compensateActiveLicenses(actor, { hours, reason, confirm }, ipAddress) {
  return bulkAction(
    actor,
    'extend',
    {
      global: true,
      hours,
      reason: reason || 'Maintenance downtime compensation',
      confirm: Boolean(confirm),
    },
    ipAddress
  );
}

module.exports = {
  getMaintenanceState,
  updateWebsiteMaintenance,
  updateApiMaintenance,
  compensateActiveLicenses,
};
