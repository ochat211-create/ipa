'use strict';

const express = require('express');
const { ROLES } = require('../config/constants');
const { requireAuth, optionalAuth } = require('../middleware/auth');
const { requirePartnerApiKey } = require('../middleware/apiKeyAuth');
const { requireRole } = require('../middleware/rbac');
const { requireCsrf } = require('../middleware/csrf');
const { checkWebsiteMaintenance, checkLicenseApiMaintenance } = require('../middleware/maintenance');
const { loginRateLimiter, licenseApiRateLimiter, managementRateLimiter } = require('../middleware/rateLimit');
const authCtrl = require('../controllers/authController');
const ctrl = require('../controllers/apiController');
const ipa = require('../controllers/ipaController');

const router = express.Router();

// ============================================================
// 1. Public Health, Status & License Authentication REST API
// ============================================================
router.get('/health', ctrl.apiHealth);
router.get('/status', ctrl.apiStatus);
router.get('/maintenance', ctrl.getMaintenance);
router.get('/ipa/status', licenseApiRateLimiter, ipa.status);
router.post('/ipa/license/activate', licenseApiRateLimiter, ipa.activate);
router.post('/ipa/license/validate', licenseApiRateLimiter, ipa.validate);
router.post('/ipa/license/heartbeat', licenseApiRateLimiter, ipa.heartbeat);
router.post('/ipa/license/logout', licenseApiRateLimiter, ctrl.licenseLogout);
router.post('/ipa/v2/license/challenge', licenseApiRateLimiter, ipa.challenge);
router.post('/ipa/v2/license/activate', licenseApiRateLimiter, ipa.activateV2);
router.post('/ipa/v2/license/validate', licenseApiRateLimiter, ipa.validateV2);
router.post('/ipa/v2/license/heartbeat', licenseApiRateLimiter, ipa.heartbeatV2);
router.post('/ipa/v2/license/logout', licenseApiRateLimiter, ctrl.licenseLogout);

router.post('/license/activate', licenseApiRateLimiter, checkLicenseApiMaintenance, ctrl.licenseActivate);
router.post('/license/validate', licenseApiRateLimiter, checkLicenseApiMaintenance, ctrl.licenseValidate);
router.post('/license/heartbeat', licenseApiRateLimiter, checkLicenseApiMaintenance, ctrl.licenseHeartbeat);
router.post('/license/logout', licenseApiRateLimiter, ctrl.licenseLogout);

// ============================================================
// 2. Authentication
// ============================================================
router.post('/auth/login', loginRateLimiter, authCtrl.login);
router.post('/auth/logout', requireAuth, requireCsrf, authCtrl.logout);
router.get('/auth/me', requireAuth, authCtrl.me);
router.post('/auth/change-password', requireAuth, requireCsrf, authCtrl.changePassword);
router.get('/auth/sessions', requireAuth, checkWebsiteMaintenance, authCtrl.listSessions);
router.delete('/auth/sessions/:id', requireAuth, checkWebsiteMaintenance, requireCsrf, authCtrl.revokeSession);
router.patch('/auth/preferences', requireAuth, requireCsrf, authCtrl.updatePreferences);
router.post('/auth/2fa/setup', requireAuth, checkWebsiteMaintenance, requireCsrf, authCtrl.setupTotp);
router.post('/auth/2fa/enable', requireAuth, checkWebsiteMaintenance, requireCsrf, authCtrl.enableTotp);
router.post('/auth/2fa/disable', requireAuth, checkWebsiteMaintenance, requireCsrf, authCtrl.disableTotp);

// ============================================================
// 3. Protected Management API (Auth + Maintenance + CSRF + RateLimit)
// ============================================================
const protectedStack = [managementRateLimiter, requireAuth, checkWebsiteMaintenance, requireCsrf];

router.get('/ipa/releases', ...protectedStack, requireRole(ROLES.DEVELOPER), ipa.list);
router.post('/ipa/releases', ...protectedStack, requireRole(ROLES.DEVELOPER), ipa.create);
router.patch('/ipa/releases/:id', ...protectedStack, requireRole(ROLES.DEVELOPER), ipa.update);

// Dashboard
router.get('/dashboard/stats', ...protectedStack, ctrl.dashboardStats);
router.get('/dashboard/activity', ...protectedStack, ctrl.dashboardActivity);
router.get('/dashboard/charts', ...protectedStack, ctrl.dashboardCharts);

// Accounts
router.get('/accounts', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.listAccounts);
router.post('/accounts', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.createAccount);
router.get('/accounts/:id', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.getAccount);
router.patch('/accounts/:id', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.updateAccount);
router.delete('/accounts/:id', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.deleteAccount);
router.post('/accounts/:id/suspend', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.suspendAccount);
router.post('/accounts/:id/unsuspend', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.unsuspendAccount);
router.post('/accounts/:id/ban', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.banAccount);
router.post('/accounts/:id/unban', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.unbanAccount);
router.post('/accounts/:id/reset-password', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.resetAccountPassword);
router.post('/accounts/:id/revoke-sessions', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.revokeAccountSessions);

// Credit
router.get('/credit/balance', ...protectedStack, ctrl.creditBalance);
router.get('/credit/transactions', ...protectedStack, ctrl.creditTransactions);
router.post('/credit/add', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.creditAdd);
router.post('/credit/remove', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.creditRemove);
router.post('/credit/set', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.creditSet);
router.post('/credit/refund', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.creditRefund);

// License Keys
router.get('/keys', ...protectedStack, ctrl.listKeys);
router.get('/keys/export', ...protectedStack, ctrl.exportKeys);
router.post('/keys/generate', ...protectedStack, ctrl.generateKeys);
router.post('/keys/bulk/ban', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.bulkKeyAction('ban'));
router.post('/keys/bulk/unban', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.bulkKeyAction('unban'));
router.post('/keys/bulk/delete', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.bulkKeyAction('delete'));
router.post('/keys/bulk/pause', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.bulkKeyAction('pause'));
router.post('/keys/bulk/resume', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.bulkKeyAction('resume'));
router.post('/keys/bulk/extend', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.bulkKeyAction('extend'));
router.post('/keys/bulk/reset-hwid', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.bulkKeyAction('reset-hwid'));
router.get('/keys/:id', ...protectedStack, ctrl.getKeyDetails);
router.delete('/keys/:id', ...protectedStack, ctrl.deleteKey);
router.post('/keys/:id/ban', ...protectedStack, ctrl.banKey);
router.post('/keys/:id/unban', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.unbanKey);
router.post('/keys/:id/pause', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.pauseKey);
router.post('/keys/:id/resume', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.resumeKey);
router.post('/keys/:id/extend', ...protectedStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.extendKey);
router.post('/keys/:id/reduce', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.reduceKey);
router.post('/keys/:id/reset-hwid', ...protectedStack, ctrl.resetKeyHwid);

// Pricing
router.get('/pricing', ...protectedStack, ctrl.getPricing);
router.patch('/pricing/:plan', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.updatePlanPrice);
router.post('/pricing/reseller', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.setResellerPrice);
router.delete('/pricing/reseller/:resellerId/:plan', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.deleteResellerPrice);

// Announcements
router.get('/announcements', optionalAuth, ctrl.listAnnouncements);
router.post('/announcements', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.createAnnouncement);
router.patch('/announcements/:id', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.updateAnnouncement);
router.delete('/announcements/:id', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.deleteAnnouncement);

// Maintenance (Developer controls)
router.post('/maintenance/website', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.setWebsiteMaintenance);
router.post('/maintenance/license-api', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.setApiMaintenance);
router.post('/maintenance/compensate', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.compensateMaintenance);

// System (Developer only)
router.get('/system/health', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.systemHealth);
router.get('/system/logs', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.systemLogs);
router.get('/system/audit', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.systemAudit);
router.get('/system/settings', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.systemSettingsGet);
router.post('/system/settings', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.systemSettingsUpdate);
router.post('/system/backup', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.systemBackup);
router.post('/system/revoke-all-sessions', ...protectedStack, requireRole(ROLES.DEVELOPER), ctrl.systemRevokeAllSessions);

// Partner API Key Management (for Discord/Telegram bots & reseller websites)
router.get('/partner-keys', ...protectedStack, ctrl.listPartnerApiKeys);
router.post('/partner-keys', ...protectedStack, ctrl.createPartnerApiKey);
router.delete('/partner-keys/:id', ...protectedStack, ctrl.revokePartnerApiKey);

// Partner / Bot REST API (Create Key & Manage Keys ONLY, authenticated via X-API-Key)
const partnerStack = [managementRateLimiter, requirePartnerApiKey, checkWebsiteMaintenance];
router.get('/partner/balance', ...partnerStack, ctrl.partnerAccountSummary);
router.post('/partner/keys/generate', ...partnerStack, ctrl.generateKeys);
router.get('/partner/keys', ...partnerStack, ctrl.listKeys);
router.get('/partner/keys/:id', ...partnerStack, ctrl.getKeyDetails);
router.post('/partner/keys/:id/reset-hwid', ...partnerStack, ctrl.resetKeyHwid);
router.post('/partner/keys/:id/ban', ...partnerStack, ctrl.banKey);
router.post('/partner/keys/:id/unban', ...partnerStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.unbanKey);
router.post('/partner/keys/:id/pause', ...partnerStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.pauseKey);
router.post('/partner/keys/:id/resume', ...partnerStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.resumeKey);
router.post('/partner/keys/:id/extend', ...partnerStack, requireRole(ROLES.DEVELOPER, ROLES.ADMIN), ctrl.extendKey);
router.delete('/partner/keys/:id', ...partnerStack, ctrl.deleteKey);

module.exports = router;
