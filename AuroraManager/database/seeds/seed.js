'use strict';

const path = require('node:path');
require('dotenv').config({ path: path.resolve(__dirname, '../../.env') });
const { pool } = require('../../backend/config/database');
const env = require('../../backend/config/env');
const { hashPassword } = require('../../backend/utils/crypto');
const { DEFAULT_SYSTEM_SETTINGS } = require('../../backend/config/constants');

async function seedDatabase() {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    // 1. Seed all 5 allowed license plans (idempotent, never overwrite Developer-set prices)
    const plans = [
      { id: 'hour', name: 'Hourly (1-24h)', hours: env.plans.hour, priceCents: 5 },
      { id: '1day', name: '1 Day', hours: env.plans['1day'], priceCents: 50 },
      { id: '7day', name: '7 Days', hours: env.plans['7day'], priceCents: 200 },
      { id: '31day', name: '31 Days', hours: env.plans['31day'], priceCents: 500 },
      { id: 'custom', name: 'Custom Days (1-30d)', hours: env.plans.custom, priceCents: 50 },
    ];
    for (const p of plans) {
      await client.query(
        `INSERT INTO license_plans (id, name, duration_hours, duration_seconds, price_cents, currency)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (id) DO NOTHING`,
        [p.id, p.name, p.hours, p.hours * 3600, p.priceCents, env.defaultCurrency]
      );
    }

    // 2. Seed maintenance settings singleton
    await client.query(
      `INSERT INTO maintenance_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING`
    );

    // 3. Seed default system settings
    for (const [key, value] of Object.entries(DEFAULT_SYSTEM_SETTINGS)) {
      await client.query(
        `INSERT INTO system_settings (key, value) VALUES ($1, $2::jsonb) ON CONFLICT (key) DO NOTHING`,
        [key, JSON.stringify(value)]
      );
    }

    // 4. Seed Developer account ONLY if no developer account exists yet
    // Never recreate or reset the Developer password during normal restarts!
    const existingDev = await client.query(
      `SELECT id, username FROM accounts WHERE role = 'developer' AND deleted_at IS NULL LIMIT 1`
    );

    if (existingDev.rows.length === 0) {
      const passwordHash = await hashPassword(env.developer.password);
      const inserted = await client.query(
        `INSERT INTO accounts (
          username, password_hash, role, owner_account_id,
          unlimited_credit, credit_cents, status, must_change_password, preferred_language
        ) VALUES ($1, $2, 'developer', NULL, $3, 0, 'active', TRUE, 'en')
        RETURNING id, username`,
        [env.developer.username, passwordHash, env.developer.unlimitedCredit]
      );

      await client.query(
        `INSERT INTO audit_logs (actor_account_id, actor_username, actor_role, action, target_resource, new_value, result)
         VALUES ($1, $2, 'developer', 'developer.initialized', $3, $4::jsonb, 'success')`,
        [
          inserted.rows[0].id,
          inserted.rows[0].username,
          `account:${inserted.rows[0].id}`,
          JSON.stringify({ username: inserted.rows[0].username, role: 'developer', must_change_password: true }),
        ]
      );
      console.log(`[seed] Created initial Developer account: ${inserted.rows[0].username}`);
    } else {
      console.log(`[seed] Developer account already exists (${existingDev.rows[0].username}); password untouched.`);
    }

    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

if (require.main === module) {
  seedDatabase()
    .then(() => {
      console.log('[seed] Complete.');
      return pool.end();
    })
    .catch((err) => {
      console.error('[seed] Failed:', err.message);
      process.exit(1);
    });
}

module.exports = { seedDatabase };
