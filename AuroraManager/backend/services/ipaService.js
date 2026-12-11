'use strict';

const { pool, withTransaction } = require('../config/database');
const { AppError } = require('../middleware/errorHandler');
const { isUuid } = require('../utils/validation');
const { recordAudit } = require('../utils/audit');
const { getMaintenanceState } = require('../middleware/maintenance');
const { listAnnouncements } = require('./announcementService');

const updateRequired = () => new AppError(426, 'UPDATE_REQUIRED', 'This IPA release is unavailable. Please update the IPA.');

function parseURL(value) {
  if (value === null || value === '') return null;
  if (typeof value !== 'string' || value.length > 2048) throw new AppError(400, 'INVALID_REQUEST', 'Invalid update URL');
  let url;
  try { url = new URL(value); } catch { throw new AppError(400, 'INVALID_REQUEST', 'Invalid update URL'); }
  if (url.protocol !== 'https:' || url.username || url.password) {
    throw new AppError(400, 'INVALID_REQUEST', 'Update URL must use HTTPS without credentials');
  }
  return url.href;
}

async function maintenance(db = pool) {
  const state = await getMaintenanceState(db);
  const api = state.api_enabled;
  return {
    enabled: Boolean(api || state.website_enabled),
    message: api ? state.api_message : state.website_enabled ? state.website_message : '',
    expires_at: api ? state.api_expires_at : state.website_enabled ? state.website_expires_at : null,
  };
}

async function requireMaintenanceClear(db = pool) {
  const state = await maintenance(db);
  if (state.enabled) throw new AppError(503, 'MAINTENANCE', state.message || 'AURORA is under maintenance', { expires_at: state.expires_at });
}

// Always lock release before license. The developer toggle waits for in-flight
// authorization transactions; subsequent requests observe the disabled release.
async function requireRelease(db, id, version) {
  if (!isUuid(id)) throw updateRequired();
  const { rows } = await db.query('SELECT * FROM ipa_releases WHERE id = $1 FOR SHARE', [id]);
  const release = rows[0];
  if (!release || !release.enabled || (version !== undefined && version !== release.version)) throw updateRequired();
  await requireMaintenanceClear(db);
  return release;
}

function receipt(release) {
  return release ? { ipa_release_id: release.id, ipa_version: release.version } : {};
}

async function publicStatus(id) {
  const [result, state, announcements] = await Promise.all([
    isUuid(id) ? pool.query('SELECT id, version, build_number, enabled, update_url FROM ipa_releases WHERE id = $1', [id]) : { rows: [] },
    maintenance(),
    listAnnouncements(false),
  ]);
  const release = result.rows[0] || null;
  let licenseSecurity;
  try { licenseSecurity = { protocol_2_ready: true, key_id: require('./licenseProofService').signer().keyID }; }
  catch { licenseSecurity = { protocol_2_ready: false }; }
  const allowed = Boolean(release?.enabled && !state.enabled);
  return {
    release,
    license_security: licenseSecurity,
    access: {
      allowed,
      code: !release?.enabled ? 'UPDATE_REQUIRED' : state.enabled ? 'MAINTENANCE' : 'OPERATIONAL',
      message: !release?.enabled ? 'Please update the IPA.' : state.enabled ? state.message : '',
    },
    maintenance: state,
    announcements: announcements.map(({ id: announcementId, title, content, severity, updated_at }) => ({ id: announcementId, title, content, severity, updated_at })),
    server_time_utc: new Date().toISOString(),
  };
}

async function listReleases() {
  const { rows } = await pool.query('SELECT * FROM ipa_releases ORDER BY build_number DESC, created_at DESC');
  return rows;
}

function audit(actor, id, previous, current, ipAddress) {
  const fields = (row) => row ? { version: row.version, build_number: row.build_number, enabled: row.enabled, has_update_url: Boolean(row.update_url) } : null;
  return {
    actorAccountId: actor.id, actorUsername: actor.username, actorRole: actor.role,
    action: previous ? 'ipa.release.updated' : 'ipa.release.created', targetResource: `ipa_release:${id}`,
    previousValue: fields(previous), newValue: fields(current), ipAddress,
  };
}

async function createRelease(actor, body, ipAddress) {
  if (typeof body.version !== 'string' || !/^\d{1,4}\.\d{1,4}(?:\.\d{1,4})?$/.test(body.version) ||
      !Number.isSafeInteger(body.build_number) || body.build_number < 1 || body.build_number > 2147483647 ||
      (body.enabled !== undefined && typeof body.enabled !== 'boolean')) {
    throw new AppError(400, 'INVALID_REQUEST', 'Version, positive integer build number and boolean enabled are required');
  }
  const url = parseURL(body.update_url ?? null);
  try {
    return await withTransaction(async (db) => {
      const { rows } = await db.query(
        'INSERT INTO ipa_releases (version, build_number, enabled, update_url, created_by) VALUES ($1, $2, $3, $4, $5) RETURNING *',
        [body.version, body.build_number, body.enabled ?? false, url, actor.id]
      );
      await recordAudit(db, audit(actor, rows[0].id, null, rows[0], ipAddress));
      return rows[0];
    });
  } catch (error) {
    if (error.code === '23505') throw new AppError(409, 'VERSION_EXISTS', 'This version already has a release identity');
    throw error;
  }
}

async function updateRelease(actor, id, body, ipAddress) {
  if (!isUuid(id) || !Object.keys(body).length || Object.keys(body).some((key) => !['enabled', 'update_url'].includes(key)) ||
      (body.enabled !== undefined && typeof body.enabled !== 'boolean')) {
    throw new AppError(400, 'INVALID_REQUEST', 'Only boolean enabled and update_url can be changed');
  }
  return withTransaction(async (db) => {
    const prev = (await db.query('SELECT * FROM ipa_releases WHERE id = $1 FOR UPDATE', [id])).rows[0];
    if (!prev) throw new AppError(404, 'NOT_FOUND', 'IPA release not found');
    const url = body.update_url === undefined ? prev.update_url : parseURL(body.update_url);
    const { rows } = await db.query('UPDATE ipa_releases SET enabled = $1, update_url = $2, updated_at = NOW() WHERE id = $3 RETURNING *', [body.enabled ?? prev.enabled, url, id]);
    await recordAudit(db, audit(actor, id, prev, rows[0], ipAddress));
    return rows[0];
  });
}

module.exports = { publicStatus, requireRelease, requireMaintenanceClear, receipt, listReleases, createRelease, updateRelease, updateRequired };
