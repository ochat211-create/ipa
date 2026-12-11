'use strict';

const { pool, withTransaction } = require('../config/database');
const { LICENSE_API_ERRORS } = require('../config/constants');
const {
  isValidLicenseKeyFormat,
  hashLicenseKey,
  hashHwid,
  generateSecureToken,
  hashApiSessionToken,
  timingSafeHexEqual,
} = require('../utils/crypto');
const { compareSemver } = require('../utils/validation');
const { AppError } = require('../middleware/errorHandler');
const { getSettings } = require('./systemService');
const ipaService = require('./ipaService');

function apiErr(def, overrideMessage = null) {
  return new AppError(def.status, def.code, overrideMessage || def.message);
}

async function logActivationEvent(db, { licenseId, eventType, hwidHash, platform, appVersion, ipAddress, resultCode }) {
  if (!licenseId) return;
  await db.query(
    `INSERT INTO license_activation_history (
      license_id, event_type, hwid_hash, platform, app_version, ip_address, result_code
    ) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
    [licenseId, eventType, hwidHash || null, platform || null, appVersion || null, ipAddress || null, resultCode]
  );
}

async function validateClientMeta(version, platform, managedIPA = false) {
  const settings = await getSettings();
  const minVer = String(settings.min_app_version || '1.0.0');
  if (!managedIPA && version && compareSemver(version, minVer) < 0) {
    throw apiErr(LICENSE_API_ERRORS.VERSION_UNSUPPORTED, `Minimum supported version is ${minVer}`);
  }
  const cleanPlatform = platform ? String(platform).toLowerCase().trim() : 'ios';
  const allowed = Array.isArray(settings.allowed_platforms) ? settings.allowed_platforms : ['ios'];
  if (!allowed.includes(cleanPlatform)) {
    throw apiErr(LICENSE_API_ERRORS.INVALID_REQUEST, `Unsupported platform: ${cleanPlatform}`);
  }
  return { settings, cleanPlatform, cleanVersion: version ? String(version).trim().slice(0, 32) : '1.0.0' };
}

function parseKeyAndHwid(body) {
  const key = typeof body?.key === 'string' ? body.key.trim() : '';
  const hwid = typeof body?.hwid === 'string' ? body.hwid.trim() : '';
  if (!key) throw apiErr(LICENSE_API_ERRORS.INVALID_REQUEST, 'License key is required');
  if (!isValidLicenseKeyFormat(key)) throw apiErr(LICENSE_API_ERRORS.INVALID_KEY_FORMAT);
  if (!hwid || hwid.length < 4 || hwid.length > 256) {
    throw apiErr(LICENSE_API_ERRORS.INVALID_REQUEST, 'Valid device identifier (hwid) is required');
  }
  return { key, hwid, keyHash: hashLicenseKey(key), hwidHash: hashHwid(hwid) };
}

async function activateLicense(body, ipAddress, options = {}) {
  const { keyHash, hwidHash } = parseKeyAndHwid(body);
  const managedIPA = options.ipa || body?.release_id !== undefined;
  const { settings, cleanPlatform, cleanVersion } = await validateClientMeta(body?.version, body?.platform, managedIPA);

  return withTransaction(async (client) => {
    const release = managedIPA ? await ipaService.requireRelease(client, body?.release_id, body?.version ?? null) : null;
    // Row lock guarantees simultaneous activations cannot bind multiple devices
    const { rows } = await client.query(
      `SELECT * FROM licenses WHERE key_hash = $1 FOR UPDATE`,
      [keyHash]
    );
    if (rows.length === 0) {
      throw apiErr(LICENSE_API_ERRORS.INVALID_KEY);
    }
    const lic = rows[0];

    if (lic.status === 'deleted') {
      await logActivationEvent(client, { licenseId: lic.id, eventType: 'rejected', hwidHash, platform: cleanPlatform, appVersion: cleanVersion, ipAddress, resultCode: 'KEY_DELETED' });
      throw apiErr(LICENSE_API_ERRORS.KEY_DELETED);
    }
    if (lic.status === 'banned') {
      await logActivationEvent(client, { licenseId: lic.id, eventType: 'rejected', hwidHash, platform: cleanPlatform, appVersion: cleanVersion, ipAddress, resultCode: 'KEY_BANNED' });
      throw apiErr(LICENSE_API_ERRORS.KEY_BANNED);
    }
    if (lic.status === 'paused') {
      await logActivationEvent(client, { licenseId: lic.id, eventType: 'rejected', hwidHash, platform: cleanPlatform, appVersion: cleanVersion, ipAddress, resultCode: 'KEY_PAUSED' });
      throw apiErr(LICENSE_API_ERRORS.KEY_PAUSED);
    }

    const now = new Date();
    let expiresAt = lic.expires_at ? new Date(lic.expires_at) : null;

    if (lic.status === 'expired' || (lic.status === 'active' && expiresAt && expiresAt.getTime() <= now.getTime())) {
      if (lic.status !== 'expired') {
        await client.query(`UPDATE licenses SET status = 'expired', remaining_seconds = 0, updated_at = NOW() WHERE id = $1`, [lic.id]);
      }
      await logActivationEvent(client, { licenseId: lic.id, eventType: 'rejected', hwidHash, platform: cleanPlatform, appVersion: cleanVersion, ipAddress, resultCode: 'KEY_EXPIRED' });
      throw apiErr(LICENSE_API_ERRORS.KEY_EXPIRED);
    }

    if (lic.status === 'unused') {
      expiresAt = new Date(now.getTime() + Number(lic.duration_seconds) * 1000);
      await client.query(
        `UPDATE licenses
         SET status = 'active',
             activated_at = $1,
             expires_at = $2,
             remaining_seconds = $3,
             hwid_hash = $4,
             last_validated_at = $1,
             updated_at = NOW()
         WHERE id = $5`,
        [now, expiresAt, Number(lic.duration_seconds), hwidHash, lic.id]
      );
    } else if (lic.status === 'active') {
      if (!lic.hwid_hash) {
        // Re-bind after HWID reset
        await client.query(
          `UPDATE licenses SET hwid_hash = $1, last_validated_at = NOW(), updated_at = NOW() WHERE id = $2`,
          [hwidHash, lic.id]
        );
      } else if (!timingSafeHexEqual(lic.hwid_hash, hwidHash)) {
        await logActivationEvent(client, { licenseId: lic.id, eventType: 'rejected', hwidHash, platform: cleanPlatform, appVersion: cleanVersion, ipAddress, resultCode: 'HWID_MISMATCH' });
        throw apiErr(LICENSE_API_ERRORS.HWID_MISMATCH);
      } else {
        await client.query(`UPDATE licenses SET last_validated_at = NOW(), updated_at = NOW() WHERE id = $1`, [lic.id]);
      }
    }

    const ttlMinutes = Math.max(5, Number(settings.license_session_ttl_minutes) || 30);
    const rawSessionToken = generateSecureToken(32);
    const tokenHash = hashApiSessionToken(rawSessionToken);
    const sessionExpiresAt = new Date(Math.min(expiresAt.getTime(), now.getTime() + ttlMinutes * 60 * 1000));

    await client.query(
      `INSERT INTO license_sessions (license_id, token_hash, hwid_hash, platform, app_version, ip_address, expires_at, ipa_release_id, request_protocol)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [lic.id, tokenHash, hwidHash, cleanPlatform, cleanVersion, ipAddress, sessionExpiresAt, release?.id || null, options.protocol || 1]
    );

    const remainingSeconds = Math.max(0, Math.floor((expiresAt.getTime() - now.getTime()) / 1000));
    await logActivationEvent(client, {
      licenseId: lic.id,
      eventType: 'activate',
      hwidHash,
      platform: cleanPlatform,
      appVersion: cleanVersion,
      ipAddress,
      resultCode: 'LICENSE_VALID',
    });

    return {
      code: 'LICENSE_VALID',
      message: 'License activated and validated successfully',
      data: {
        ...ipaService.receipt(release),
        request_protocol: options.protocol || 1,
        status: 'active',
        plan: lic.plan,
        expires_at: expiresAt.toISOString(),
        remaining_seconds: remainingSeconds,
        session_token: rawSessionToken,
        session_expires_at: sessionExpiresAt.toISOString(),
      },
    };
  });
}

async function validateLicense(body, ipAddress, options = {}) {
  const { keyHash, hwidHash } = parseKeyAndHwid(body);
  const managedIPA = options.ipa || body?.release_id !== undefined;
  const { settings, cleanPlatform, cleanVersion } = await validateClientMeta(body?.version, body?.platform, managedIPA);

  return withTransaction(async (client) => {
    const release = managedIPA ? await ipaService.requireRelease(client, body?.release_id, body?.version ?? null) : null;
    const { rows } = await client.query(`SELECT * FROM licenses WHERE key_hash = $1 FOR UPDATE`, [keyHash]);
    if (rows.length === 0) {
      throw apiErr(LICENSE_API_ERRORS.INVALID_KEY);
    }
    const lic = rows[0];

    if (lic.status === 'deleted') throw apiErr(LICENSE_API_ERRORS.KEY_DELETED);
    if (lic.status === 'banned') {
      await logActivationEvent(client, { licenseId: lic.id, eventType: 'rejected', hwidHash, platform: cleanPlatform, appVersion: cleanVersion, ipAddress, resultCode: 'KEY_BANNED' });
      throw apiErr(LICENSE_API_ERRORS.KEY_BANNED);
    }
    if (lic.status === 'paused') {
      await logActivationEvent(client, { licenseId: lic.id, eventType: 'rejected', hwidHash, platform: cleanPlatform, appVersion: cleanVersion, ipAddress, resultCode: 'KEY_PAUSED' });
      throw apiErr(LICENSE_API_ERRORS.KEY_PAUSED);
    }
    if (lic.status === 'unused') {
      // Allow validate to inform client it must activate first, or auto-reject cleanly
      throw apiErr(LICENSE_API_ERRORS.INVALID_SESSION, 'License is unused; activate via /api/v1/license/activate first');
    }

    const now = new Date();
    const expiresAt = lic.expires_at ? new Date(lic.expires_at) : null;
    if (lic.status === 'expired' || !expiresAt || expiresAt.getTime() <= now.getTime()) {
      if (lic.status !== 'expired') {
        await client.query(`UPDATE licenses SET status = 'expired', remaining_seconds = 0, updated_at = NOW() WHERE id = $1`, [lic.id]);
      }
      await logActivationEvent(client, { licenseId: lic.id, eventType: 'rejected', hwidHash, platform: cleanPlatform, appVersion: cleanVersion, ipAddress, resultCode: 'KEY_EXPIRED' });
      throw apiErr(LICENSE_API_ERRORS.KEY_EXPIRED);
    }

    if (!lic.hwid_hash) {
      // Re-bind after HWID reset
      await client.query(`UPDATE licenses SET hwid_hash = $1, last_validated_at = NOW(), updated_at = NOW() WHERE id = $2`, [hwidHash, lic.id]);
    } else if (!timingSafeHexEqual(lic.hwid_hash, hwidHash)) {
      await logActivationEvent(client, { licenseId: lic.id, eventType: 'rejected', hwidHash, platform: cleanPlatform, appVersion: cleanVersion, ipAddress, resultCode: 'HWID_MISMATCH' });
      throw apiErr(LICENSE_API_ERRORS.HWID_MISMATCH);
    } else {
      await client.query(`UPDATE licenses SET last_validated_at = NOW(), updated_at = NOW() WHERE id = $1`, [lic.id]);
    }

    const ttlMinutes = Math.max(5, Number(settings.license_session_ttl_minutes) || 30);
    const rawSessionToken = generateSecureToken(32);
    const tokenHash = hashApiSessionToken(rawSessionToken);
    const sessionExpiresAt = new Date(Math.min(expiresAt.getTime(), now.getTime() + ttlMinutes * 60 * 1000));

    await client.query(
      `INSERT INTO license_sessions (license_id, token_hash, hwid_hash, platform, app_version, ip_address, expires_at, ipa_release_id, request_protocol)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [lic.id, tokenHash, hwidHash, cleanPlatform, cleanVersion, ipAddress, sessionExpiresAt, release?.id || null, options.protocol || 1]
    );

    const remainingSeconds = Math.max(0, Math.floor((expiresAt.getTime() - now.getTime()) / 1000));
    await logActivationEvent(client, {
      licenseId: lic.id,
      eventType: 'validate',
      hwidHash,
      platform: cleanPlatform,
      appVersion: cleanVersion,
      ipAddress,
      resultCode: 'LICENSE_VALID',
    });

    return {
      code: 'LICENSE_VALID',
      message: 'License validated successfully',
      data: {
        ...ipaService.receipt(release),
        request_protocol: options.protocol || 1,
        status: 'active',
        plan: lic.plan,
        expires_at: expiresAt.toISOString(),
        remaining_seconds: remainingSeconds,
        session_token: rawSessionToken,
        session_expires_at: sessionExpiresAt.toISOString(),
      },
    };
  });
}

async function heartbeatLicense(body, authHeader, ipAddress, options = {}) {
  const token =
    typeof body?.session_token === 'string' && body.session_token.trim()
      ? body.session_token.trim()
      : typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
        ? authHeader.slice(7).trim()
        : '';
  const hwid = typeof body?.hwid === 'string' ? body.hwid.trim() : '';

  if (!token || !hwid) {
    throw apiErr(LICENSE_API_ERRORS.INVALID_REQUEST, 'session_token and hwid are required');
  }

  const tokenHash = hashApiSessionToken(token);
  const hwidHash = hashHwid(hwid);
  const settings = await getSettings();

  return withTransaction(async (client) => {
    // Binding comes from the stored token, never the supplied version string.
    const binding = (await client.query('SELECT ipa_release_id, request_protocol FROM license_sessions WHERE token_hash = $1', [tokenHash])).rows[0];
    if (!binding) throw apiErr(LICENSE_API_ERRORS.INVALID_SESSION);
    if (binding.request_protocol !== (options.protocol || 1)) throw apiErr(LICENSE_API_ERRORS.INVALID_SESSION, 'Session protocol mismatch');
    if (options.ipa && !binding.ipa_release_id) throw ipaService.updateRequired();
    const release = binding.ipa_release_id ? await ipaService.requireRelease(client, binding.ipa_release_id) : null;
    if (options.ipa && (body?.release_id !== release.id || body?.version !== release.version)) throw ipaService.updateRequired();
    const { rows } = await client.query(
      `SELECT ls.id AS session_id, ls.hwid_hash AS session_hwid, ls.expires_at AS session_expires_at,
              ls.revoked_at, ls.ipa_release_id, l.*
       FROM license_sessions ls
       INNER JOIN licenses l ON l.id = ls.license_id
       WHERE ls.token_hash = $1
       FOR UPDATE OF l`,
      [tokenHash]
    );
    if (rows.length === 0) throw apiErr(LICENSE_API_ERRORS.INVALID_SESSION);

    const row = rows[0];
    if (row.ipa_release_id !== binding.ipa_release_id) throw apiErr(LICENSE_API_ERRORS.INVALID_SESSION);
    if (row.revoked_at) throw apiErr(LICENSE_API_ERRORS.INVALID_SESSION, 'Session has been revoked');
    if (new Date(row.session_expires_at).getTime() <= Date.now()) {
      throw apiErr(LICENSE_API_ERRORS.SESSION_EXPIRED);
    }
    if (!timingSafeHexEqual(row.session_hwid, hwidHash) || (row.hwid_hash && !timingSafeHexEqual(row.hwid_hash, hwidHash))) {
      throw apiErr(LICENSE_API_ERRORS.HWID_MISMATCH);
    }
    if (row.status === 'deleted') throw apiErr(LICENSE_API_ERRORS.KEY_DELETED);
    if (row.status === 'banned') throw apiErr(LICENSE_API_ERRORS.KEY_BANNED);
    if (row.status === 'paused') throw apiErr(LICENSE_API_ERRORS.KEY_PAUSED);

    const now = new Date();
    const expiresAt = row.expires_at ? new Date(row.expires_at) : null;
    if (row.status === 'expired' || !expiresAt || expiresAt.getTime() <= now.getTime()) {
      await client.query(`UPDATE licenses SET status = 'expired', remaining_seconds = 0, updated_at = NOW() WHERE id = $1`, [row.id]);
      throw apiErr(LICENSE_API_ERRORS.KEY_EXPIRED);
    }

    const ttlMinutes = Math.max(5, Number(settings.license_session_ttl_minutes) || 30);
    const newSessionExp = new Date(Math.min(expiresAt.getTime(), now.getTime() + ttlMinutes * 60 * 1000));

    await client.query(
      `UPDATE license_sessions SET last_heartbeat_at = NOW(), expires_at = $1 WHERE id = $2`,
      [newSessionExp, row.session_id]
    );
    await client.query(`UPDATE licenses SET last_validated_at = NOW() WHERE id = $1`, [row.id]);

    const remainingSeconds = Math.max(0, Math.floor((expiresAt.getTime() - now.getTime()) / 1000));
    await logActivationEvent(client, {
      licenseId: row.id,
      eventType: 'heartbeat',
      hwidHash,
      platform: body?.platform || 'ios',
      appVersion: release?.version || body?.version || '1.0.0',
      ipAddress,
      resultCode: 'LICENSE_VALID',
    });

    return {
      code: 'LICENSE_VALID',
      message: 'Heartbeat accepted',
      data: {
        ...ipaService.receipt(release),
        request_protocol: options.protocol || 1,
        status: 'active',
        plan: row.plan,
        expires_at: expiresAt.toISOString(),
        remaining_seconds: remainingSeconds,
        session_expires_at: newSessionExp.toISOString(),
      },
    };
  });
}

async function logoutLicense(body, authHeader, ipAddress) {
  const token =
    typeof body?.session_token === 'string' && body.session_token.trim()
      ? body.session_token.trim()
      : typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
        ? authHeader.slice(7).trim()
        : '';

  if (!token) {
    throw apiErr(LICENSE_API_ERRORS.INVALID_REQUEST, 'session_token is required');
  }
  const tokenHash = hashApiSessionToken(token);
  const res = await pool.query(
    `UPDATE license_sessions SET revoked_at = NOW()
     WHERE token_hash = $1 AND revoked_at IS NULL
     RETURNING license_id, hwid_hash`,
    [tokenHash]
  );
  if (res.rows.length > 0) {
    await logActivationEvent(pool, {
      licenseId: res.rows[0].license_id,
      eventType: 'logout',
      hwidHash: res.rows[0].hwid_hash,
      ipAddress,
      resultCode: 'LOGGED_OUT',
    });
  }
  return { code: 'LOGGED_OUT', message: 'License session terminated' };
}

module.exports = {
  activateLicense,
  validateLicense,
  heartbeatLicense,
  logoutLicense,
};
