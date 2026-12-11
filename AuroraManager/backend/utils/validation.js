'use strict';

const { ALLOWED_PLANS, PLAN_ALIASES, LANGUAGE_CODES } = require('../config/constants');

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const USERNAME_REGEX = /^[a-zA-Z0-9_.-]{3,32}$/;

function isUuid(val) {
  return typeof val === 'string' && UUID_REGEX.test(val);
}

function isValidUsername(val) {
  return typeof val === 'string' && USERNAME_REGEX.test(val);
}

function isValidPassword(val) {
  return typeof val === 'string' && val.length >= 6 && val.length <= 128;
}

function resolvePlanId(val) {
  if (typeof val !== 'string') return null;
  const key = val.trim().toLowerCase();
  return PLAN_ALIASES[key] || null;
}

function isValidPlan(val) {
  return typeof val === 'string' && ALLOWED_PLANS.includes(val);
}

function isValidLanguage(val) {
  return typeof val === 'string' && LANGUAGE_CODES.includes(val);
}

function sanitizeText(val, maxLen = 500) {
  if (typeof val !== 'string') return '';
  return val.trim().slice(0, maxLen);
}

function parsePositiveInt(val, min = 1, max = 10000) {
  const n = Number(val);
  if (!Number.isInteger(n) || n < min || n > max) return null;
  return n;
}

function getClientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim()) {
    return xff.split(',')[0].trim().slice(0, 64);
  }
  return String(req.ip || req.socket?.remoteAddress || '').slice(0, 64);
}

function compareSemver(a, b) {
  const pa = String(a || '0.0.0').split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b || '0.0.0').split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i += 1) {
    const diff = (pa[i] || 0) - (pb[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

module.exports = {
  isUuid,
  isValidUsername,
  isValidPassword,
  resolvePlanId,
  isValidPlan,
  isValidLanguage,
  sanitizeText,
  parsePositiveInt,
  getClientIp,
  compareSemver,
};
