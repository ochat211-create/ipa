'use strict';

const env = require('./config/env');
const { pool } = require('./config/database');
const app = require('./app');

async function start() {
  try {
    await pool.query('SELECT 1');
    console.log('[server] PostgreSQL connection verified.');

    const server = app.listen(env.port, env.host, () => {
      console.log(`[server] ${env.appName} listening on http://${env.host}:${env.port} (${env.appEnv})`);
    });

    const shutdown = async (signal) => {
      console.log(`[server] Received ${signal}, shutting down gracefully...`);
      server.close(async () => {
        await pool.end();
        process.exit(0);
      });
    };

    process.on('SIGTERM', () => shutdown('SIGTERM'));
    process.on('SIGINT', () => shutdown('SIGINT'));
  } catch (err) {
    console.error('[server] Fatal startup error:', err.message);
    process.exit(1);
  }
}

start();
