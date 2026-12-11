'use strict';

const { timingSafeHexEqual } = require('../utils/crypto');
const { AppError } = require('./errorHandler');

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function requireCsrf(req, _res, next) {
  if (SAFE_METHODS.has(req.method.toUpperCase())) {
    return next();
  }
  if (!req.session || !req.session.csrfToken) {
    return next(new AppError(401, 'UNAUTHORIZED', 'Session required'));
  }
  const provided = req.headers['x-csrf-token'];
  if (!provided || typeof provided !== 'string' || !timingSafeHexEqual(provided, req.session.csrfToken)) {
    return next(new AppError(403, 'CSRF_INVALID', 'Invalid or missing CSRF token'));
  }
  return next();
}

module.exports = { requireCsrf };
