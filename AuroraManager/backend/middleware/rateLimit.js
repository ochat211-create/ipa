'use strict';

const rateLimit = require('express-rate-limit');
const { pool } = require('../config/database');
const { DEFAULT_SYSTEM_SETTINGS } = require('../config/constants');

let cachedLimits = {
  apiPerMin: DEFAULT_SYSTEM_SETTINGS.api_rate_limit_per_minute,
  loginPer15Min: DEFAULT_SYSTEM_SETTINGS.login_rate_limit_per_15min,
  fetchedAt: 0,
};

async function refreshLimits() {
  if (Date.now() - cachedLimits.fetchedAt < 10000) return cachedLimits;
  try {
    const { rows } = await pool.query(
      `SELECT key, value FROM system_settings WHERE key IN ('api_rate_limit_per_minute', 'login_rate_limit_per_15min')`
    );
    for (const r of rows) {
      if (r.key === 'api_rate_limit_per_minute' && Number(r.value) > 0) {
        cachedLimits.apiPerMin = Number(r.value);
      }
      if (r.key === 'login_rate_limit_per_15min' && Number(r.value) > 0) {
        cachedLimits.loginPer15Min = Number(r.value);
      }
    }
    cachedLimits.fetchedAt = Date.now();
  } catch {
    // Keep cached values
  }
  return cachedLimits;
}

const loginRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: async () => {
    const l = await refreshLimits();
    return Math.max(5, l.loginPer15Min);
  },
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  skipSuccessfulRequests: true,
  handler: (_req, res) => {
    res.status(429).json({
      success: false,
      code: 'RATE_LIMITED',
      message: 'Too many failed login attempts. Please try again later.',
    });
  },
});

const licenseApiRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: async () => {
    const l = await refreshLimits();
    return Math.max(10, l.apiPerMin);
  },
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  handler: (_req, res) => {
    res.status(429).json({
      success: false,
      code: 'RATE_LIMITED',
      message: 'Rate limit exceeded for license API. Please slow down.',
    });
  },
});

const managementRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 300,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  handler: (_req, res) => {
    res.status(429).json({
      success: false,
      code: 'RATE_LIMITED',
      message: 'Too many management requests. Please slow down.',
    });
  },
});

function resetRateLimitCache() {
  cachedLimits.fetchedAt = 0;
}

module.exports = {
  loginRateLimiter,
  licenseApiRateLimiter,
  managementRateLimiter,
  resetRateLimitCache,
};
