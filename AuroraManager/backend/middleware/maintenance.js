'use strict';

const { pool } = require('../config/database');
const { ROLES } = require('../config/constants');

async function getMaintenanceState(db = pool) {
  const { rows } = await db.query(`SELECT * FROM maintenance_settings WHERE id = 1`);
  if (rows.length === 0) {
    return {
      website_enabled: false,
      website_message: '',
      website_expires_at: null,
      api_enabled: false,
      api_message: '',
      api_expires_at: null,
    };
  }
  const m = rows[0];
  const now = Date.now();
  const websiteActive =
    Boolean(m.website_enabled) &&
    (!m.website_expires_at || new Date(m.website_expires_at).getTime() > now);
  const apiActive =
    Boolean(m.api_enabled) &&
    (!m.api_expires_at || new Date(m.api_expires_at).getTime() > now);

  return {
    website_enabled: websiteActive,
    website_configured: Boolean(m.website_enabled),
    website_message: m.website_message,
    website_expires_at: m.website_expires_at,
    api_enabled: apiActive,
    api_configured: Boolean(m.api_enabled),
    api_message: m.api_message,
    api_expires_at: m.api_expires_at,
    updated_at: m.updated_at,
  };
}

async function checkWebsiteMaintenance(req, res, next) {
  try {
    if (req.user && req.user.role === ROLES.DEVELOPER) {
      return next();
    }
    const state = await getMaintenanceState();
    if (state.website_enabled) {
      return res.status(503).json({
        success: false,
        code: 'WEBSITE_MAINTENANCE',
        message: state.website_message || 'Website is currently under maintenance',
        data: {
          maintenance: true,
          expires_at: state.website_expires_at,
        },
      });
    }
    return next();
  } catch (err) {
    return next(err);
  }
}

async function checkLicenseApiMaintenance(_req, res, next) {
  try {
    const state = await getMaintenanceState();
    if (state.api_enabled) {
      return res.status(503).json({
        success: false,
        code: 'MAINTENANCE',
        message: state.api_message || 'License API is currently undergoing maintenance',
        data: {
          expires_at: state.api_expires_at,
        },
      });
    }
    return next();
  } catch (err) {
    return next(err);
  }
}

module.exports = {
  getMaintenanceState,
  checkWebsiteMaintenance,
  checkLicenseApiMaintenance,
};
