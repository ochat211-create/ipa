'use strict';

const { pool } = require('../config/database');

async function recordAudit(clientOrPool, entry) {
  const db = clientOrPool || pool;
  const {
    actorAccountId = null,
    actorUsername = null,
    actorRole = null,
    action,
    targetResource = null,
    previousValue = null,
    newValue = null,
    ipAddress = null,
    result = 'success',
  } = entry;

  await db.query(
    `INSERT INTO audit_logs (
      actor_account_id, actor_username, actor_role, action,
      target_resource, previous_value, new_value, ip_address, result
    ) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9)`,
    [
      actorAccountId,
      actorUsername,
      actorRole,
      action,
      targetResource,
      previousValue !== null ? JSON.stringify(previousValue) : null,
      newValue !== null ? JSON.stringify(newValue) : null,
      ipAddress,
      result,
    ]
  );
}

module.exports = { recordAudit };
