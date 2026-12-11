'use strict';

const { pool } = require('../config/database');
const { isUuid, sanitizeText } = require('../utils/validation');
const { AppError } = require('../middleware/errorHandler');
const { recordAudit } = require('../utils/audit');

async function listAnnouncements(includeInactive = false) {
  const where = includeInactive ? '' : 'WHERE a.is_active = TRUE';
  const { rows } = await pool.query(
    `SELECT a.id, a.title, a.content, a.severity, a.is_active, a.created_at, a.updated_at,
            u.username AS created_by_username
     FROM announcements a
     LEFT JOIN accounts u ON u.id = a.created_by
     ${where}
     ORDER BY a.created_at DESC
     LIMIT 50`
  );
  return rows;
}

async function createAnnouncement(actor, payload, ipAddress) {
  const title = sanitizeText(payload.title || '', 200);
  const content = sanitizeText(payload.content || '', 3000);
  const severity = ['info', 'warning', 'success', 'critical'].includes(payload.severity)
    ? payload.severity
    : 'info';
  if (!title || !content) {
    throw new AppError(400, 'INVALID_REQUEST', 'Title and content are required');
  }

  const { rows } = await pool.query(
    `INSERT INTO announcements (title, content, severity, is_active, created_by)
     VALUES ($1, $2, $3, TRUE, $4)
     RETURNING *`,
    [title, content, severity, actor.id]
  );

  await recordAudit(pool, {
    actorAccountId: actor.id,
    actorUsername: actor.username,
    actorRole: actor.role,
    action: 'announcement.created',
    targetResource: `announcement:${rows[0].id}`,
    newValue: { title, severity },
    ipAddress,
  });

  return rows[0];
}

async function updateAnnouncement(actor, id, payload, ipAddress) {
  if (!isUuid(id)) throw new AppError(400, 'INVALID_REQUEST', 'Invalid announcement ID');
  const existing = await pool.query(`SELECT * FROM announcements WHERE id = $1`, [id]);
  if (existing.rows.length === 0) throw new AppError(404, 'NOT_FOUND', 'Announcement not found');

  const prev = existing.rows[0];
  const title = payload.title !== undefined ? sanitizeText(payload.title, 200) : prev.title;
  const content = payload.content !== undefined ? sanitizeText(payload.content, 3000) : prev.content;
  const severity =
    payload.severity && ['info', 'warning', 'success', 'critical'].includes(payload.severity)
      ? payload.severity
      : prev.severity;
  const isActive = payload.is_active !== undefined ? Boolean(payload.is_active) : prev.is_active;

  const { rows } = await pool.query(
    `UPDATE announcements
     SET title = $1, content = $2, severity = $3, is_active = $4, updated_at = NOW()
     WHERE id = $5
     RETURNING *`,
    [title, content, severity, isActive, id]
  );

  await recordAudit(pool, {
    actorAccountId: actor.id,
    actorUsername: actor.username,
    actorRole: actor.role,
    action: 'announcement.updated',
    targetResource: `announcement:${id}`,
    previousValue: { title: prev.title, is_active: prev.is_active },
    newValue: { title, severity, is_active: isActive },
    ipAddress,
  });

  return rows[0];
}

async function deleteAnnouncement(actor, id, ipAddress) {
  if (!isUuid(id)) throw new AppError(400, 'INVALID_REQUEST', 'Invalid announcement ID');
  const res = await pool.query(`DELETE FROM announcements WHERE id = $1 RETURNING title`, [id]);
  if (res.rowCount === 0) throw new AppError(404, 'NOT_FOUND', 'Announcement not found');

  await recordAudit(pool, {
    actorAccountId: actor.id,
    actorUsername: actor.username,
    actorRole: actor.role,
    action: 'announcement.deleted',
    targetResource: `announcement:${id}`,
    previousValue: { title: res.rows[0].title },
    ipAddress,
  });

  return { deleted: true };
}

module.exports = {
  listAnnouncements,
  createAnnouncement,
  updateAnnouncement,
  deleteAnnouncement,
};
