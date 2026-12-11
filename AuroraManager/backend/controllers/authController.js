'use strict';

const env = require('../config/env');
const { SUPPORTED_LANGUAGES } = require('../config/constants');
const { SESSION_COOKIE } = require('../middleware/auth');
const authService = require('../services/authService');
const { getClientIp } = require('../utils/validation');

function shouldUseSecureCookie(req) {
  if (env.cookieSecure === 'true') return true;
  if (env.cookieSecure === 'false') return false;
  return Boolean(req.secure || req.headers['x-forwarded-proto'] === 'https');
}

async function login(req, res, next) {
  try {
    const result = await authService.login({
      username: req.body?.username,
      password: req.body?.password,
      totpCode: req.body?.totp_code,
      ipAddress: getClientIp(req),
      userAgent: req.headers['user-agent'],
    });

    if (result.requires2fa) {
      return res.json({
        success: true,
        code: 'REQUIRES_2FA',
        message: 'Two-factor authentication code required',
        data: { requires_2fa: true },
      });
    }

    res.cookie(SESSION_COOKIE, result.rawToken, {
      httpOnly: true,
      secure: shouldUseSecureCookie(req),
      sameSite: 'lax',
      expires: result.expiresAt,
      path: '/',
    });

    return res.json({
      success: true,
      code: 'LOGIN_SUCCESS',
      message: 'Authenticated successfully',
      data: {
        user: result.user,
        csrf_token: result.csrfToken,
        languages: SUPPORTED_LANGUAGES,
      },
    });
  } catch (err) {
    return next(err);
  }
}

async function logout(req, res, next) {
  try {
    await authService.logout(req.session.id, req.user, getClientIp(req));
    res.clearCookie(SESSION_COOKIE, { path: '/' });
    return res.json({ success: true, code: 'LOGOUT_SUCCESS', message: 'Logged out successfully' });
  } catch (err) {
    return next(err);
  }
}

async function me(req, res) {
  return res.json({
    success: true,
    data: {
      user: req.user,
      csrf_token: req.session.csrfToken,
      languages: SUPPORTED_LANGUAGES,
    },
  });
}

async function changePassword(req, res, next) {
  try {
    const data = await authService.changePassword(
      req.user,
      req.session.id,
      {
        currentPassword: req.body?.current_password,
        newPassword: req.body?.new_password,
      },
      getClientIp(req)
    );
    return res.json({ success: true, code: 'PASSWORD_CHANGED', message: 'Password updated successfully', data });
  } catch (err) {
    return next(err);
  }
}

async function listSessions(req, res, next) {
  try {
    const items = await authService.listOwnSessions(req.user.id, req.session.id);
    return res.json({ success: true, data: { items } });
  } catch (err) {
    return next(err);
  }
}

async function revokeSession(req, res, next) {
  try {
    const data = await authService.revokeOwnSession(req.user, req.params.id, getClientIp(req));
    return res.json({ success: true, data });
  } catch (err) {
    return next(err);
  }
}

async function updatePreferences(req, res, next) {
  try {
    const data = await authService.updatePreferences(req.user, req.body || {});
    return res.json({ success: true, data });
  } catch (err) {
    return next(err);
  }
}

async function setupTotp(req, res, next) {
  try {
    const data = await authService.setupTotp(req.user);
    return res.json({ success: true, data });
  } catch (err) {
    return next(err);
  }
}

async function enableTotp(req, res, next) {
  try {
    const data = await authService.enableTotp(req.user, req.body?.code, getClientIp(req));
    return res.json({ success: true, data });
  } catch (err) {
    return next(err);
  }
}

async function disableTotp(req, res, next) {
  try {
    const data = await authService.disableTotp(req.user, req.body?.password, getClientIp(req));
    return res.json({ success: true, data });
  } catch (err) {
    return next(err);
  }
}

module.exports = {
  login,
  logout,
  me,
  changePassword,
  listSessions,
  revokeSession,
  updatePreferences,
  setupTotp,
  enableTotp,
  disableTotp,
};
