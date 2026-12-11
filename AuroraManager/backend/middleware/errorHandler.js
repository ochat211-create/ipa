'use strict';

class AppError extends Error {
  constructor(status, code, message, details = null) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

function errorHandler(err, req, res, _next) {
  if (err instanceof AppError) {
    const payload = {
      success: false,
      code: err.code,
      message: err.message,
    };
    if (err.details) payload.details = err.details;
    return res.status(err.status).json(payload);
  }

  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({
      success: false,
      code: 'INVALID_REQUEST',
      message: 'Malformed JSON request body',
    });
  }

  console.error('[server-error]', req.method, req.originalUrl, err && err.message ? err.message : err);
  return res.status(500).json({
    success: false,
    code: 'SERVER_ERROR',
    message: 'Internal server error',
  });
}

module.exports = { AppError, errorHandler };
