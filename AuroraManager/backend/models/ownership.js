'use strict';

const { ROLES } = require('../config/constants');
const { AppError } = require('../middleware/errorHandler');

/**
 * Returns SQL condition + params scoping licenses visible/manageable by actor.
 * Uses table alias `l`.
 */
function buildLicenseScope(actor, params) {
  if (actor.role === ROLES.DEVELOPER) {
    return 'TRUE';
  }
  if (actor.role === ROLES.ADMIN) {
    params.push(actor.id);
    const idx = params.length;
    return `(
      l.owner_account_id = $${idx}
      OR l.created_by = $${idx}
      OR l.owner_account_id IN (
        SELECT id FROM accounts WHERE role = 'reseller' AND owner_account_id = $${idx}
      )
    )`;
  }
  // Reseller
  params.push(actor.id);
  const idx = params.length;
  return `(l.owner_account_id = $${idx} OR l.created_by = $${idx})`;
}

/**
 * Returns SQL condition + params scoping accounts visible to actor (alias `a`).
 */
function buildAccountScope(actor, params) {
  if (actor.role === ROLES.DEVELOPER) {
    return 'TRUE';
  }
  if (actor.role === ROLES.ADMIN) {
    params.push(actor.id);
    const idx = params.length;
    return `(a.role = 'reseller' AND a.owner_account_id = $${idx})`;
  }
  params.push(actor.id);
  return `a.id = $${params.length}`;
}

async function assertCanManageAccount(db, actor, targetAccountId) {
  const { rows } = await db.query(
    `SELECT * FROM accounts WHERE id = $1`,
    [targetAccountId]
  );
  if (rows.length === 0) {
    throw new AppError(404, 'ACCOUNT_NOT_FOUND', 'Account not found');
  }
  const target = rows[0];
  if (actor.role === ROLES.DEVELOPER) {
    return target;
  }
  if (actor.role === ROLES.ADMIN) {
    if (target.role !== ROLES.RESELLER || target.owner_account_id !== actor.id) {
      throw new AppError(403, 'FORBIDDEN', 'You do not have permission to access this account');
    }
    return target;
  }
  throw new AppError(403, 'FORBIDDEN', 'Insufficient permissions');
}

async function assertCanAccessLicense(db, actor, licenseId) {
  const params = [licenseId];
  const scope = buildLicenseScope(actor, params);
  const { rows } = await db.query(
    `SELECT l.*,
            creator.username AS creator_username,
            owner.username AS owner_username,
            owner.role AS owner_role,
            owner.owner_account_id AS owner_parent_id
     FROM licenses l
     LEFT JOIN accounts creator ON creator.id = l.created_by
     LEFT JOIN accounts owner ON owner.id = l.owner_account_id
     WHERE l.id = $1 AND ${scope}`,
    params
  );
  if (rows.length === 0) {
    throw new AppError(404, 'LICENSE_NOT_FOUND', 'License not found or access denied');
  }
  return rows[0];
}

module.exports = {
  buildLicenseScope,
  buildAccountScope,
  assertCanManageAccount,
  assertCanAccessLicense,
};
