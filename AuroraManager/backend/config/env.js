'use strict';

const path = require('node:path');
require('dotenv').config({ path: path.resolve(__dirname, '../../.env') });

function requireEnv(name) {
  const val = process.env[name];
  if (!val || !val.trim()) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return val.trim();
}

const env = {
  appName: process.env.APP_NAME || 'AURORA IOS Manager',
  appEnv: process.env.APP_ENV || 'production',
  appUrl: process.env.APP_URL || 'http://127.0.0.1:8080',
  port: Number(process.env.PORT || 8080),
  host: process.env.HOST || '0.0.0.0',
  trustProxy: Number(process.env.TRUST_PROXY || 1),
  cookieSecure: (process.env.COOKIE_SECURE || 'auto').toLowerCase(),
  allowedOrigins: (process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean),
  defaultCurrency: process.env.DEFAULT_CURRENCY || 'USD',
  databaseUrl: requireEnv('DATABASE_URL'),
  sessionSecret: requireEnv('SESSION_SECRET'),
  licenseEncryptionKey: requireEnv('LICENSE_ENCRYPTION_KEY'),
  hwidHashSecret: requireEnv('HWID_HASH_SECRET'),
  keyHashSecret: process.env.KEY_HASH_SECRET || requireEnv('LICENSE_ENCRYPTION_KEY'),
  apiSessionSecret: process.env.API_SESSION_SECRET || requireEnv('SESSION_SECRET'),
  licenseKeyLength: Number(process.env.LICENSE_KEY_LENGTH || 17),
  licenseKeyCharset: process.env.LICENSE_KEY_CHARSET || 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789',
  plans: {
    hour: Number(process.env.LICENSE_PLAN_HOUR_HOURS || 1),
    '1day': Number(process.env.LICENSE_PLAN_1DAY_HOURS || 24),
    '7day': Number(process.env.LICENSE_PLAN_7DAY_HOURS || 168),
    '31day': Number(process.env.LICENSE_PLAN_31DAY_HOURS || 744),
    custom: Number(process.env.LICENSE_PLAN_CUSTOM_BASE_HOURS || 24),
  },
  developer: {
    username: requireEnv('DEVELOPER_USERNAME'),
    password: requireEnv('DEVELOPER_PASSWORD'),
    role: 'developer',
    unlimitedCredit: String(process.env.DEVELOPER_UNLIMITED_CREDIT || 'true') === 'true',
  },
};

if (env.licenseKeyLength !== 17) {
  throw new Error('LICENSE_KEY_LENGTH must be exactly 17');
}
if (env.licenseKeyCharset !== 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789') {
  throw new Error('LICENSE_KEY_CHARSET must be ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789');
}

module.exports = env;
