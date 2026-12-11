'use strict';

const dashboardService = require('../services/dashboardService');
const accountService = require('../services/accountService');
const creditService = require('../services/creditService');
const licenseService = require('../services/licenseService');
const pricingService = require('../services/pricingService');
const maintenanceService = require('../services/maintenanceService');
const announcementService = require('../services/announcementService');
const systemService = require('../services/systemService');
const licenseApiService = require('../services/licenseApiService');
const partnerKeyService = require('../services/partnerKeyService');
const { getClientIp } = require('../utils/validation');
const { ROLES } = require('../config/constants');
const { pool } = require('../config/database');

// Dashboard
exports.dashboardStats = async (req, res, next) => {
  try {
    const data = await dashboardService.getDashboardStats(req.user);
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.dashboardActivity = async (req, res, next) => {
  try {
    const data = await dashboardService.getDashboardActivity(req.user);
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.dashboardCharts = async (req, res, next) => {
  try {
    const range = ['daily', 'weekly', 'monthly'].includes(req.query.range) ? req.query.range : 'daily';
    const data = await dashboardService.getDashboardCharts(req.user, range);
    res.json({ success: true, data });
  } catch (e) { next(e); }
};

// Accounts
exports.listAccounts = async (req, res, next) => {
  try {
    const data = await accountService.listAccounts(req.user, req.query);
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.createAccount = async (req, res, next) => {
  try {
    const data = await accountService.createAccount(req.user, req.body || {}, getClientIp(req));
    res.status(201).json({ success: true, data });
  } catch (e) { next(e); }
};
exports.getAccount = async (req, res, next) => {
  try {
    const data = await accountService.getAccount(req.user, req.params.id);
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.updateAccount = async (req, res, next) => {
  try {
    const data = await accountService.updateAccount(req.user, req.params.id, req.body || {}, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.deleteAccount = async (req, res, next) => {
  try {
    const data = await accountService.deleteAccount(req.user, req.params.id, req.body || {}, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.suspendAccount = async (req, res, next) => {
  try {
    const data = await accountService.setAccountStatus(req.user, req.params.id, 'suspended', getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.unsuspendAccount = async (req, res, next) => {
  try {
    const data = await accountService.setAccountStatus(req.user, req.params.id, 'active', getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.banAccount = async (req, res, next) => {
  try {
    const data = await accountService.setAccountStatus(req.user, req.params.id, 'banned', getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.unbanAccount = async (req, res, next) => {
  try {
    const data = await accountService.setAccountStatus(req.user, req.params.id, 'active', getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.resetAccountPassword = async (req, res, next) => {
  try {
    const data = await accountService.resetAccountPassword(req.user, req.params.id, req.body?.new_password, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.revokeAccountSessions = async (req, res, next) => {
  try {
    const data = await accountService.revokeAccountSessions(req.user, req.params.id, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};

// Credit
exports.creditBalance = async (req, res, next) => {
  try {
    const data = await creditService.getBalance(req.user);
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.creditTransactions = async (req, res, next) => {
  try {
    const data = await creditService.listTransactions(req.user, req.query);
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.creditAdd = async (req, res, next) => {
  try {
    const data = await creditService.mutateCredit(req.user, 'add', req.body || {}, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.creditRemove = async (req, res, next) => {
  try {
    const data = await creditService.mutateCredit(req.user, 'remove', req.body || {}, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.creditSet = async (req, res, next) => {
  try {
    const data = await creditService.mutateCredit(req.user, 'set', req.body || {}, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.creditRefund = async (req, res, next) => {
  try {
    const data = await creditService.mutateCredit(req.user, 'refund', req.body || {}, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};

// License Management
exports.listKeys = async (req, res, next) => {
  try {
    const data = await licenseService.listKeys(req.user, req.query);
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.generateKeys = async (req, res, next) => {
  try {
    const idempotencyKey = req.headers['idempotency-key'] || req.body?.idempotency_key || null;
    const result = await licenseService.generateKeys(
      req.user,
      { ...(req.body || {}), idempotencyKey },
      getClientIp(req)
    );
    res.status(result.idempotentReplay ? 200 : 201).json({
      success: true,
      idempotent_replay: result.idempotentReplay,
      data: result.data,
    });
  } catch (e) { next(e); }
};
exports.exportKeys = async (req, res, next) => {
  try {
    const format = req.query.format === 'csv' ? 'csv' : 'txt';
    const exp = await licenseService.exportKeys(req.user, req.query, format);
    res.setHeader('Content-Type', exp.contentType);
    res.setHeader('Content-Disposition', `attachment; filename="${exp.filename}"`);
    res.send(exp.body);
  } catch (e) { next(e); }
};
exports.getKeyDetails = async (req, res, next) => {
  try {
    const data = await licenseService.getKeyDetails(req.user, req.params.id);
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.deleteKey = async (req, res, next) => {
  try {
    const data = await licenseService.deleteKey(req.user, req.params.id, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.banKey = async (req, res, next) => {
  try {
    const data = await licenseService.banKey(req.user, req.params.id, req.body?.reason, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.unbanKey = async (req, res, next) => {
  try {
    const data = await licenseService.unbanKey(req.user, req.params.id, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.pauseKey = async (req, res, next) => {
  try {
    const data = await licenseService.pauseKey(req.user, req.params.id, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.resumeKey = async (req, res, next) => {
  try {
    const data = await licenseService.resumeKey(req.user, req.params.id, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.extendKey = async (req, res, next) => {
  try {
    const data = await licenseService.extendKey(req.user, req.params.id, req.body || {}, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.reduceKey = async (req, res, next) => {
  try {
    const data = await licenseService.reduceKey(req.user, req.params.id, req.body || {}, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.resetKeyHwid = async (req, res, next) => {
  try {
    const data = await licenseService.resetHwid(req.user, req.params.id, req.body?.reason, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.bulkKeyAction = (action) => async (req, res, next) => {
  try {
    const data = await licenseService.bulkAction(req.user, action, req.body || {}, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};

// Pricing
exports.getPricing = async (req, res, next) => {
  try {
    const data = await pricingService.getPricing(req.user);
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.updatePlanPrice = async (req, res, next) => {
  try {
    const data = await pricingService.updateGlobalPrice(req.user, req.params.plan, req.body?.price, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.setResellerPrice = async (req, res, next) => {
  try {
    const data = await pricingService.setResellerPrice(
      req.user,
      req.body?.reseller_account_id,
      req.body?.plan,
      req.body?.price,
      getClientIp(req)
    );
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.deleteResellerPrice = async (req, res, next) => {
  try {
    const data = await pricingService.deleteResellerPrice(
      req.user,
      req.params.resellerId,
      req.params.plan,
      getClientIp(req)
    );
    res.json({ success: true, data });
  } catch (e) { next(e); }
};

// Maintenance
exports.getMaintenance = async (_req, res, next) => {
  try {
    const data = await maintenanceService.getMaintenanceState();
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.setWebsiteMaintenance = async (req, res, next) => {
  try {
    const data = await maintenanceService.updateWebsiteMaintenance(req.user, req.body || {}, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.setApiMaintenance = async (req, res, next) => {
  try {
    const data = await maintenanceService.updateApiMaintenance(req.user, req.body || {}, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.compensateMaintenance = async (req, res, next) => {
  try {
    const data = await maintenanceService.compensateActiveLicenses(req.user, req.body || {}, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};

// Announcements
exports.listAnnouncements = async (req, res, next) => {
  try {
    const includeInactive = req.user && req.user.role === ROLES.DEVELOPER && req.query.all === 'true';
    const items = await announcementService.listAnnouncements(includeInactive);
    res.json({ success: true, data: { items } });
  } catch (e) { next(e); }
};
exports.createAnnouncement = async (req, res, next) => {
  try {
    const data = await announcementService.createAnnouncement(req.user, req.body || {}, getClientIp(req));
    res.status(201).json({ success: true, data });
  } catch (e) { next(e); }
};
exports.updateAnnouncement = async (req, res, next) => {
  try {
    const data = await announcementService.updateAnnouncement(req.user, req.params.id, req.body || {}, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.deleteAnnouncement = async (req, res, next) => {
  try {
    const data = await announcementService.deleteAnnouncement(req.user, req.params.id, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};

// System (Developer only)
exports.systemHealth = async (_req, res, next) => {
  try {
    const data = await systemService.getHealth();
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.systemLogs = async (req, res, next) => {
  try {
    const data = await systemService.getSystemLogs(req.query.lines);
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.systemAudit = async (req, res, next) => {
  try {
    const data = await systemService.getAuditLogs(req.query);
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.systemSettingsGet = async (_req, res, next) => {
  try {
    const data = await systemService.getSettings();
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.systemSettingsUpdate = async (req, res, next) => {
  try {
    const data = await systemService.updateSettings(req.user, req.body || {}, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.systemBackup = async (req, res, next) => {
  try {
    const data = await systemService.createBackup(req.user, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};
exports.systemRevokeAllSessions = async (req, res, next) => {
  try {
    const data = await systemService.revokeAllWebsiteSessions(
      req.user,
      req.session.id,
      Boolean(req.body?.include_self),
      getClientIp(req)
    );
    res.json({ success: true, data });
  } catch (e) { next(e); }
};

// Public License Auth REST API
exports.apiHealth = async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({
      success: true,
      code: 'HEALTHY',
      message: 'AURORA IOS Manager API is healthy',
      data: {
        service: 'AURORA IOS Manager',
        timestamp_utc: new Date().toISOString(),
        database: 'connected',
      },
    });
  } catch {
    res.status(503).json({
      success: false,
      code: 'SERVER_ERROR',
      message: 'Database unavailable',
    });
  }
};

exports.apiStatus = async (_req, res, next) => {
  try {
    const [maint, settings] = await Promise.all([
      maintenanceService.getMaintenanceState(),
      systemService.getSettings(),
    ]);
    res.json({
      success: true,
      code: maint.api_enabled ? 'MAINTENANCE' : 'OPERATIONAL',
      message: maint.api_enabled ? maint.api_message : 'AURORA IOS License API is operational',
      data: {
        product: 'AURORA IOS',
        website_status: maint.website_enabled ? 'maintenance' : 'online',
        api_status: maint.api_enabled ? 'maintenance' : 'online',
        website_maintenance_expires_at: maint.website_enabled ? maint.website_expires_at : null,
        api_maintenance_expires_at: maint.api_enabled ? maint.api_expires_at : null,
        min_app_version: settings.min_app_version,
        supported_platforms: settings.allowed_platforms,
        key_format: '^[A-Z0-9]{17}$',
        server_time_utc: new Date().toISOString(),
      },
    });
  } catch (e) { next(e); }
};

exports.licenseActivate = async (req, res, next) => {
  try {
    const out = await licenseApiService.activateLicense(req.body || {}, getClientIp(req));
    res.json({ success: true, ...out });
  } catch (e) { next(e); }
};

exports.licenseValidate = async (req, res, next) => {
  try {
    const out = await licenseApiService.validateLicense(req.body || {}, getClientIp(req));
    res.json({ success: true, ...out });
  } catch (e) { next(e); }
};

exports.licenseHeartbeat = async (req, res, next) => {
  try {
    const out = await licenseApiService.heartbeatLicense(
      req.body || {},
      req.headers.authorization,
      getClientIp(req)
    );
    res.json({ success: true, ...out });
  } catch (e) { next(e); }
};

exports.licenseLogout = async (req, res, next) => {
  try {
    const out = await licenseApiService.logoutLicense(
      req.body || {},
      req.headers.authorization,
      getClientIp(req)
    );
    res.json({ success: true, ...out });
  } catch (e) { next(e); }
};

// Partner / Bot API Keys management (Create & Manage Keys API)
exports.listPartnerApiKeys = async (req, res, next) => {
  try {
    const items = await partnerKeyService.listPartnerApiKeys(req.user);
    res.json({ success: true, data: { items } });
  } catch (e) { next(e); }
};

exports.createPartnerApiKey = async (req, res, next) => {
  try {
    const data = await partnerKeyService.createPartnerApiKey(req.user, req.body?.name, getClientIp(req));
    res.status(201).json({ success: true, data });
  } catch (e) { next(e); }
};

exports.revokePartnerApiKey = async (req, res, next) => {
  try {
    const data = await partnerKeyService.revokePartnerApiKey(req.user, req.params.id, getClientIp(req));
    res.json({ success: true, data });
  } catch (e) { next(e); }
};

exports.partnerAccountSummary = async (req, res, next) => {
  try {
    const [bal, pricing] = await Promise.all([
      creditService.getBalance(req.user),
      pricingService.getPricing(req.user),
    ]);
    res.json({
      success: true,
      data: {
        username: bal.username,
        role: bal.role,
        unlimited_credit: bal.unlimited_credit,
        credit_usd: bal.credit_usd,
        credit_cents: bal.credit_cents,
        plans: pricing.plans.map((p) => ({
          plan: p.id,
          name: p.name,
          duration_hours: p.duration_hours,
          pricing_unit: p.pricing_unit,
          min_duration: p.min_duration,
          max_duration: p.max_duration,
          price_usd: bal.unlimited_credit ? '0.00' : p.effective_price_usd,
        })),
      },
    });
  } catch (e) { next(e); }
};
