'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { pool } = require('../config/database');
const env = require('../config/env');
const { DEFAULT_SYSTEM_SETTINGS } = require('../config/constants');
const { AppError } = require('../middleware/errorHandler');
const { recordAudit } = require('../utils/audit');
const { resetRateLimitCache } = require('../middleware/rateLimit');

const execFileAsync = promisify(execFile);

async function getSettings() {
  const { rows } = await pool.query(`SELECT key, value, updated_at FROM system_settings`);
  const settings = { ...DEFAULT_SYSTEM_SETTINGS };
  for (const r of rows) {
    settings[r.key] = r.value;
  }
  return settings;
}

async function updateSettings(actor, updates, ipAddress) {
  const allowedKeys = Object.keys(DEFAULT_SYSTEM_SETTINGS);
  const previous = await getSettings();
  const changed = {};

  for (const key of allowedKeys) {
    if (updates[key] === undefined) continue;
    let val = updates[key];
    if (
      [
        'max_bulk_generate_quantity',
        'hwid_reset_limit_reseller',
        'hwid_reset_cooldown_minutes',
        'api_rate_limit_per_minute',
        'login_rate_limit_per_15min',
        'session_ttl_hours',
        'license_session_ttl_minutes',
      ].includes(key)
    ) {
      val = Number(val);
      if (!Number.isInteger(val) || val < 0 || val > 100000) {
        throw new AppError(400, 'INVALID_REQUEST', `Invalid integer value for ${key}`);
      }
      if (key === 'max_bulk_generate_quantity' && (val < 1 || val > 1000)) {
        throw new AppError(400, 'INVALID_REQUEST', 'max_bulk_generate_quantity must be 1..1000');
      }
    } else if (key === 'min_app_version') {
      val = String(val).trim().slice(0, 32);
      if (!/^\d+\.\d+\.\d+$/.test(val)) {
        throw new AppError(400, 'INVALID_REQUEST', 'min_app_version must follow semver (e.g. 1.0.0)');
      }
    } else if (key === 'allowed_platforms') {
      if (!Array.isArray(val) || val.length === 0) {
        throw new AppError(400, 'INVALID_REQUEST', 'allowed_platforms must be a non-empty array');
      }
      val = val.map((p) => String(p).toLowerCase().trim()).filter(Boolean).slice(0, 10);
    } else if (key === 'maintenance_pauses_duration_note') {
      val = String(val).trim().slice(0, 500);
    }

    await pool.query(
      `INSERT INTO system_settings (key, value, updated_by, updated_at)
       VALUES ($1, $2::jsonb, $3, NOW())
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
      [key, JSON.stringify(val), actor.id]
    );
    changed[key] = val;
  }

  resetRateLimitCache();
  await recordAudit(pool, {
    actorAccountId: actor.id,
    actorUsername: actor.username,
    actorRole: actor.role,
    action: 'system.settings_updated',
    targetResource: 'system_settings',
    previousValue: previous,
    newValue: changed,
    ipAddress,
  });

  return getSettings();
}

async function getHealth() {
  const dbStart = Date.now();
  const dbPing = await pool.query(
    `SELECT NOW() AS server_time,
            pg_database_size(current_database()) AS db_size_bytes,
            (SELECT count(*)::int FROM pg_stat_activity WHERE datname = current_database()) AS active_connections`
  );
  const dbLatencyMs = Date.now() - dbStart;

  const counts = await pool.query(`
    SELECT
      (SELECT count(*)::int FROM accounts WHERE deleted_at IS NULL) AS accounts_count,
      (SELECT count(*)::int FROM licenses WHERE status <> 'deleted') AS licenses_count,
      (SELECT count(*)::int FROM account_sessions WHERE revoked_at IS NULL AND expires_at > NOW()) AS active_web_sessions,
      (SELECT count(*)::int FROM license_sessions WHERE revoked_at IS NULL AND expires_at > NOW()) AS active_api_sessions
  `);

  const mem = process.memoryUsage();
  return {
    status: 'healthy',
    server: {
      node_version: process.version,
      uptime_seconds: Math.floor(process.uptime()),
      rss_mb: Math.round((mem.rss / 1024 / 1024) * 10) / 10,
      heap_used_mb: Math.round((mem.heapUsed / 1024 / 1024) * 10) / 10,
      os_loadavg: os.loadavg().map((n) => Math.round(n * 100) / 100),
      os_free_mem_mb: Math.round(os.freemem() / 1024 / 1024),
      os_total_mem_mb: Math.round(os.totalmem() / 1024 / 1024),
    },
    database: {
      connected: true,
      latency_ms: dbLatencyMs,
      server_time_utc: dbPing.rows[0].server_time,
      size_bytes: Number(dbPing.rows[0].db_size_bytes),
      active_connections: dbPing.rows[0].active_connections,
      ...counts.rows[0],
    },
  };
}

async function getAuditLogs(filters = {}) {
  const page = Math.max(1, Number(filters.page) || 1);
  const limit = Math.min(100, Math.max(1, Number(filters.limit) || 25));
  const offset = (page - 1) * limit;
  const params = [];
  const where = [];

  if (filters.action) {
    params.push(`%${String(filters.action).trim()}%`);
    where.push(`action ILIKE $${params.length}`);
  }
  if (filters.actor) {
    params.push(`%${String(filters.actor).trim()}%`);
    where.push(`actor_username ILIKE $${params.length}`);
  }
  if (filters.result) {
    params.push(String(filters.result).trim());
    where.push(`result = $${params.length}`);
  }

  const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const countRes = await pool.query(`SELECT count(*)::int AS total FROM audit_logs ${whereSql}`, params);

  params.push(limit, offset);
  const { rows } = await pool.query(
    `SELECT id, actor_account_id, actor_username, actor_role, action, target_resource,
            previous_value, new_value, ip_address, result, created_at
     FROM audit_logs
     ${whereSql}
     ORDER BY created_at DESC, id DESC
     LIMIT $${params.length - 1} OFFSET $${params.length}`,
    params
  );

  return {
    items: rows,
    pagination: {
      page,
      limit,
      total: countRes.rows[0].total,
      totalPages: Math.ceil(countRes.rows[0].total / limit) || 1,
    },
  };
}

async function getSystemLogs(lines = 150) {
  const logDir = path.resolve(__dirname, '../../logs');
  const maxLines = Math.min(500, Math.max(10, Number(lines) || 150));
  const result = [];

  if (fs.existsSync(logDir)) {
    const files = fs
      .readdirSync(logDir)
      .filter((f) => f.endsWith('.log'))
      .sort();
    for (const file of files) {
      try {
        const content = fs.readFileSync(path.join(logDir, file), 'utf8');
        const tail = content.split(/\r?\n/).filter(Boolean).slice(-maxLines);
        result.push({ file, lines: tail });
      } catch {
        // Skip unreadable files
      }
    }
  }

  const backupDir = path.resolve(__dirname, '../../backups');
  const backups = fs.existsSync(backupDir)
    ? fs
        .readdirSync(backupDir)
        .filter((f) => f.endsWith('.sql') || f.endsWith('.sql.gz'))
        .sort()
        .reverse()
        .slice(0, 20)
        .map((f) => {
          const stat = fs.statSync(path.join(backupDir, f));
          return { name: f, size_bytes: stat.size, created_at: stat.mtime.toISOString() };
        })
    : [];

  return { log_files: result, backups };
}

async function createBackup(actor, ipAddress) {
  const backupDir = path.resolve(__dirname, '../../backups');
  fs.mkdirSync(backupDir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const filename = `aurora_manager_${stamp}.sql`;
  const fullPath = path.join(backupDir, filename);

  await execFileAsync('pg_dump', ['--no-owner', '--no-acl', '-f', fullPath, env.databaseUrl], {
    timeout: 60000,
  });
  fs.chmodSync(fullPath, 0o600);
  const stat = fs.statSync(fullPath);

  await recordAudit(pool, {
    actorAccountId: actor.id,
    actorUsername: actor.username,
    actorRole: actor.role,
    action: 'system.backup_created',
    targetResource: `backup:${filename}`,
    newValue: { filename, size_bytes: stat.size },
    ipAddress,
  });

  return {
    filename,
    size_bytes: stat.size,
    created_at: stat.mtime.toISOString(),
  };
}

async function revokeAllWebsiteSessions(actor, currentSessionId, includeSelf, ipAddress) {
  const res = includeSelf
    ? await pool.query(`UPDATE account_sessions SET revoked_at = NOW() WHERE revoked_at IS NULL`)
    : await pool.query(
        `UPDATE account_sessions SET revoked_at = NOW() WHERE revoked_at IS NULL AND id <> $1`,
        [currentSessionId]
      );

  await recordAudit(pool, {
    actorAccountId: actor.id,
    actorUsername: actor.username,
    actorRole: actor.role,
    action: 'system.sessions_revoked_all',
    targetResource: 'account_sessions',
    newValue: { revoked_count: res.rowCount, include_self: Boolean(includeSelf) },
    ipAddress,
  });

  return { revoked_count: res.rowCount };
}

module.exports = {
  getSettings,
  updateSettings,
  getHealth,
  getAuditLogs,
  getSystemLogs,
  createBackup,
  revokeAllWebsiteSessions,
};
