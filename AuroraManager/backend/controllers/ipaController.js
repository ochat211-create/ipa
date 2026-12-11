'use strict';

const ipa = require('../services/ipaService');
const license = require('../services/licenseApiService');
const { getClientIp } = require('../utils/validation');

exports.status = async (req, res, next) => {
  try {
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, data: await ipa.publicStatus(req.query.release_id) });
  } catch (error) { next(error); }
};
exports.list = async (_req, res, next) => {
  try { res.json({ success: true, data: { releases: await ipa.listReleases() } }); } catch (error) { next(error); }
};
exports.create = async (req, res, next) => {
  try { res.status(201).json({ success: true, data: await ipa.createRelease(req.user, req.body || {}, getClientIp(req)) }); } catch (error) { next(error); }
};
exports.update = async (req, res, next) => {
  try { res.json({ success: true, data: await ipa.updateRelease(req.user, req.params.id, req.body || {}, getClientIp(req)) }); } catch (error) { next(error); }
};
for (const [endpoint, service] of [['activate', 'activateLicense'], ['validate', 'validateLicense'], ['heartbeat', 'heartbeatLicense']]) {
  exports[endpoint] = async (req, res, next) => {
    try {
      const args = endpoint === 'heartbeat'
        ? [req.body || {}, req.headers.authorization, getClientIp(req), { ipa: true }]
        : [req.body || {}, getClientIp(req), { ipa: true }];
      res.set('Cache-Control', 'no-store');
      res.json({ success: true, ...await license[service](...args) });
    } catch (error) { next(error); }
  };
}

const proof = require('../services/licenseProofService');
exports.challenge = async (req, res, next) => {
  try {
    const data = await proof.issue(req.body?.action, req.body || {}, req.headers.authorization);
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, code: 'CHALLENGE', data });
  } catch (error) { next(error); }
};
for (const [endpoint, service] of [['activate', 'activateLicense'], ['validate', 'validateLicense'], ['heartbeat', 'heartbeatLicense']]) {
  exports[`${endpoint}V2`] = async (req, res, next) => {
    try {
      const body = req.body || {};
      await proof.consume(endpoint, body, req.headers.authorization);
      const previousToken = endpoint === 'heartbeat' ? proof.token(body, req.headers.authorization) : undefined;
      const args = endpoint === 'heartbeat'
        ? [body, req.headers.authorization, getClientIp(req), { ipa: true, protocol: 2 }]
        : [body, getClientIp(req), { ipa: true, protocol: 2 }];
      const result = await license[service](...args);
      result.data.license_receipt = proof.signReceipt(result.data, body, previousToken);
      res.set('Cache-Control', 'no-store');
      res.json({ success: true, ...result });
    } catch (error) { next(error); }
  };
}
