'use strict';

const path = require('node:path');
const express = require('express');
const helmet = require('helmet');
const compression = require('compression');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const env = require('./config/env');
const apiRoutes = require('./routes');
const { errorHandler } = require('./middleware/errorHandler');

const app = express();

app.set('trust proxy', env.trustProxy);
app.disable('x-powered-by');

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:'],
        fontSrc: ["'self'"],
        connectSrc: ["'self'"],
        frameAncestors: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        upgradeInsecureRequests: null,
      },
    },
    crossOriginEmbedderPolicy: false,
    hsts: env.cookieSecure === 'true' ? { maxAge: 31536000, includeSubDomains: true } : false,
  })
);

app.use(
  cors({
    origin(origin, cb) {
      // Allow same-origin / server-to-server / native iOS clients without Origin header
      if (!origin) return cb(null, true);
      if (env.allowedOrigins.length === 0 || env.allowedOrigins.includes(origin)) {
        return cb(null, true);
      }
      return cb(null, false);
    },
    credentials: true,
    methods: ['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-CSRF-Token', 'Idempotency-Key'],
  })
);

app.use(compression());
app.use(express.json({ limit: '256kb' }));
app.use(express.urlencoded({ extended: false, limit: '64kb' }));
app.use(cookieParser());

// API routes
app.use('/api/v1', apiRoutes);

// Frontend static assets (no-cache on JS/CSS/locales so updates reflect immediately)
const frontendDir = path.resolve(__dirname, '../frontend');
const noCacheStatic = { maxAge: 0, etag: true, setHeaders: (res) => res.setHeader('Cache-Control', 'no-cache, must-revalidate') };
app.use('/css', express.static(path.join(frontendDir, 'css'), noCacheStatic));
app.use('/js', express.static(path.join(frontendDir, 'js'), noCacheStatic));
app.use('/components', express.static(path.join(frontendDir, 'components'), noCacheStatic));
app.use('/assets', express.static(path.join(frontendDir, 'assets'), { maxAge: '1d' }));
app.use('/locales', express.static(path.join(frontendDir, 'locales'), noCacheStatic));

// HTML Pages (never cache HTML so cache-busted assets load immediately)
const pagesDir = path.join(frontendDir, 'pages');
function sendPage(file) {
  return (_req, res) => {
    res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
    res.sendFile(path.join(pagesDir, file));
  };
}
app.get('/', sendPage('index.html'));
app.get('/login', sendPage('login.html'));
app.get('/maintenance', sendPage('maintenance.html'));

const appPagePaths = [
  '/dashboard',
  '/generate-key',
  '/manage-keys',
  '/manage-admins',
  '/manage-resellers',
  '/credit',
  '/credit-history',
  '/pricing',
  '/statistics',
  '/announcements',
  '/maintenance-control',
  '/system-settings',
  '/ipa-manage',
  '/audit-logs',
  '/api-management',
  '/api-docs',
  '/account-settings',
  '/change-password',
  '/sessions',
];
for (const p of appPagePaths) {
  app.get(p, sendPage('app.html'));
}

// API 404 fallback
app.use('/api', (_req, res) => {
  res.status(404).json({ success: false, code: 'NOT_FOUND', message: 'API endpoint not found' });
});

// Page 404 fallback
app.use((_req, res) => {
  res.status(404).sendFile(path.join(pagesDir, 'index.html'));
});

app.use(errorHandler);

module.exports = app;
