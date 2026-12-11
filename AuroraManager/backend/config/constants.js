'use strict';

const ROLES = Object.freeze({
  DEVELOPER: 'developer',
  ADMIN: 'admin',
  RESELLER: 'reseller',
});

const ALLOWED_PLANS = Object.freeze(['hour', '1day', '7day', '31day', 'custom']);

const PLAN_ALIASES = Object.freeze({
  hour: 'hour',
  '1hour': 'hour',
  day: '1day',
  '1day': '1day',
  week: '7day',
  '7day': '7day',
  month: '31day',
  '31day': '31day',
  custom: 'custom',
});

const PLAN_DURATIONS_SECONDS = Object.freeze({
  hour: 3600,
  '1day': 24 * 3600,
  '7day': 168 * 3600,
  '31day': 744 * 3600,
  custom: 24 * 3600,
});

const PLAN_LIMITS = Object.freeze({
  hour: { min: 1, max: 24, unit: 'per_hour', unitSeconds: 3600 },
  custom: { min: 1, max: 30, unit: 'per_day', unitSeconds: 86400 },
});

const LICENSE_STATUSES = Object.freeze([
  'unused',
  'active',
  'expired',
  'paused',
  'banned',
  'deleted',
]);

// Exact 8 languages supported by AURORA IOS
const SUPPORTED_LANGUAGES = Object.freeze([
  { code: 'en', name: 'English', dir: 'ltr' },
  { code: 'id', name: 'Indonesia', dir: 'ltr' },
  { code: 'vi', name: 'Tiếng Việt', dir: 'ltr' },
  { code: 'th', name: 'ไทย', dir: 'ltr' },
  { code: 'tr', name: 'Türkçe', dir: 'ltr' },
  { code: 'ar', name: 'العربية', dir: 'rtl' },
  { code: 'zh', name: '中文', dir: 'ltr' },
  { code: 'pt', name: 'Português', dir: 'ltr' },
]);

const LANGUAGE_CODES = Object.freeze(SUPPORTED_LANGUAGES.map((l) => l.code));

const DEFAULT_SYSTEM_SETTINGS = Object.freeze({
  max_bulk_generate_quantity: 100,
  hwid_reset_limit_reseller: 3,
  hwid_reset_cooldown_minutes: 60,
  api_rate_limit_per_minute: 60,
  login_rate_limit_per_15min: 20,
  session_ttl_hours: 24,
  license_session_ttl_minutes: 30,
  min_app_version: '1.0.0',
  allowed_platforms: ['ios'],
  maintenance_pauses_duration_note:
    'Active license countdown continues by default during maintenance unless Developer triggers compensation extension.',
});

const LICENSE_API_ERRORS = Object.freeze({
  INVALID_KEY: { status: 401, code: 'INVALID_KEY', message: 'Invalid license key' },
  INVALID_KEY_FORMAT: { status: 400, code: 'INVALID_KEY_FORMAT', message: 'License key must be exactly 17 uppercase alphanumeric characters' },
  KEY_EXPIRED: { status: 403, code: 'KEY_EXPIRED', message: 'License key has expired' },
  KEY_BANNED: { status: 403, code: 'KEY_BANNED', message: 'License key is banned' },
  KEY_PAUSED: { status: 403, code: 'KEY_PAUSED', message: 'License key is paused' },
  KEY_DELETED: { status: 403, code: 'KEY_DELETED', message: 'License key is no longer available' },
  HWID_MISMATCH: { status: 403, code: 'HWID_MISMATCH', message: 'Device identifier does not match bound license' },
  MAINTENANCE: { status: 503, code: 'MAINTENANCE', message: 'License API is currently undergoing maintenance' },
  VERSION_UNSUPPORTED: { status: 426, code: 'VERSION_UNSUPPORTED', message: 'Application version is no longer supported' },
  INVALID_SESSION: { status: 401, code: 'INVALID_SESSION', message: 'Invalid license session token' },
  SESSION_EXPIRED: { status: 401, code: 'SESSION_EXPIRED', message: 'License session token has expired' },
  RATE_LIMITED: { status: 429, code: 'RATE_LIMITED', message: 'Too many requests, please retry later' },
  INVALID_REQUEST: { status: 400, code: 'INVALID_REQUEST', message: 'Invalid request parameters' },
  SERVER_ERROR: { status: 500, code: 'SERVER_ERROR', message: 'Internal server error' },
});

module.exports = {
  ROLES,
  ALLOWED_PLANS,
  PLAN_ALIASES,
  PLAN_DURATIONS_SECONDS,
  PLAN_LIMITS,
  LICENSE_STATUSES,
  SUPPORTED_LANGUAGES,
  LANGUAGE_CODES,
  DEFAULT_SYSTEM_SETTINGS,
  LICENSE_API_ERRORS,
};
