-- AURORA IOS Manager — Initial PostgreSQL Schema
-- All timestamps stored in UTC (TIMESTAMPTZ)

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS schema_migrations (
  version VARCHAR(64) PRIMARY KEY,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS accounts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  username VARCHAR(64) NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role VARCHAR(16) NOT NULL CHECK (role IN ('developer', 'admin', 'reseller')),
  owner_account_id UUID REFERENCES accounts(id) ON DELETE RESTRICT,
  unlimited_credit BOOLEAN NOT NULL DEFAULT FALSE,
  credit_cents BIGINT NOT NULL DEFAULT 0 CHECK (credit_cents >= 0),
  status VARCHAR(16) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'banned', 'deleted')),
  must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
  preferred_language VARCHAR(8) NOT NULL DEFAULT 'en',
  totp_secret_encrypted TEXT,
  totp_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  notes TEXT NOT NULL DEFAULT '',
  last_login_at TIMESTAMPTZ,
  last_activity_at TIMESTAMPTZ,
  created_by UUID REFERENCES accounts(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_accounts_role ON accounts(role);
CREATE INDEX IF NOT EXISTS idx_accounts_owner ON accounts(owner_account_id);
CREATE INDEX IF NOT EXISTS idx_accounts_status ON accounts(status);

CREATE TABLE IF NOT EXISTS account_sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  token_hash CHAR(64) NOT NULL UNIQUE,
  csrf_token CHAR(64) NOT NULL,
  ip_address VARCHAR(64),
  user_agent TEXT,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_account_sessions_account ON account_sessions(account_id);
CREATE INDEX IF NOT EXISTS idx_account_sessions_expires ON account_sessions(expires_at);

CREATE TABLE IF NOT EXISTS license_plans (
  id VARCHAR(16) PRIMARY KEY CHECK (id IN ('hour', '1day', '7day', '31day', 'custom')),
  name VARCHAR(64) NOT NULL,
  duration_hours INTEGER NOT NULL CHECK (duration_hours > 0),
  duration_seconds BIGINT NOT NULL CHECK (duration_seconds > 0),
  price_cents BIGINT NOT NULL CHECK (price_cents >= 0),
  currency VARCHAR(8) NOT NULL DEFAULT 'USD',
  updated_by UUID REFERENCES accounts(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS reseller_pricing (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  reseller_account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  plan_id VARCHAR(16) NOT NULL REFERENCES license_plans(id) ON DELETE CASCADE,
  price_cents BIGINT NOT NULL CHECK (price_cents >= 0),
  updated_by UUID REFERENCES accounts(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (reseller_account_id, plan_id)
);

CREATE INDEX IF NOT EXISTS idx_reseller_pricing_reseller ON reseller_pricing(reseller_account_id);

CREATE TABLE IF NOT EXISTS price_history (
  id BIGSERIAL PRIMARY KEY,
  scope VARCHAR(16) NOT NULL CHECK (scope IN ('global', 'reseller')),
  plan_id VARCHAR(16) NOT NULL REFERENCES license_plans(id),
  reseller_account_id UUID REFERENCES accounts(id) ON DELETE SET NULL,
  previous_price_cents BIGINT,
  new_price_cents BIGINT NOT NULL CHECK (new_price_cents >= 0),
  changed_by UUID REFERENCES accounts(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_price_history_created ON price_history(created_at DESC);

CREATE TABLE IF NOT EXISTS licenses (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  key_hash CHAR(64) NOT NULL UNIQUE,
  encrypted_key TEXT NOT NULL,
  plan VARCHAR(16) NOT NULL REFERENCES license_plans(id),
  duration_seconds BIGINT NOT NULL CHECK (duration_seconds > 0),
  purchase_price BIGINT NOT NULL DEFAULT 0 CHECK (purchase_price >= 0),
  status VARCHAR(16) NOT NULL DEFAULT 'unused' CHECK (status IN ('unused', 'active', 'expired', 'paused', 'banned', 'deleted')),
  created_by UUID NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
  owner_account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  activated_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ,
  paused_at TIMESTAMPTZ,
  remaining_seconds BIGINT,
  hwid_hash CHAR(64),
  hwid_reset_count INTEGER NOT NULL DEFAULT 0,
  last_hwid_reset TIMESTAMPTZ,
  last_validated_at TIMESTAMPTZ,
  banned_at TIMESTAMPTZ,
  ban_reason TEXT,
  deleted_at TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  notes TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_licenses_status ON licenses(status);
CREATE INDEX IF NOT EXISTS idx_licenses_plan ON licenses(plan);
CREATE INDEX IF NOT EXISTS idx_licenses_created_by ON licenses(created_by);
CREATE INDEX IF NOT EXISTS idx_licenses_owner ON licenses(owner_account_id);
CREATE INDEX IF NOT EXISTS idx_licenses_created_at ON licenses(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_licenses_expires_at ON licenses(expires_at);

CREATE TABLE IF NOT EXISTS credit_transactions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
  actor_account_id UUID REFERENCES accounts(id) ON DELETE SET NULL,
  type VARCHAR(24) NOT NULL CHECK (type IN ('add', 'remove', 'deduct', 'refund', 'set')),
  amount_cents BIGINT NOT NULL,
  balance_before_cents BIGINT NOT NULL,
  balance_after_cents BIGINT NOT NULL,
  plan_id VARCHAR(16) REFERENCES license_plans(id),
  quantity INTEGER,
  unit_price_cents BIGINT,
  reference_id TEXT,
  note TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_credit_tx_account ON credit_transactions(account_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_credit_tx_type ON credit_transactions(type);
CREATE INDEX IF NOT EXISTS idx_credit_tx_created ON credit_transactions(created_at DESC);

CREATE TABLE IF NOT EXISTS license_sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  license_id UUID NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  token_hash CHAR(64) NOT NULL UNIQUE,
  hwid_hash CHAR(64) NOT NULL,
  platform VARCHAR(32),
  app_version VARCHAR(32),
  ip_address VARCHAR(64),
  expires_at TIMESTAMPTZ NOT NULL,
  last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_license_sessions_license ON license_sessions(license_id);
CREATE INDEX IF NOT EXISTS idx_license_sessions_expires ON license_sessions(expires_at);

CREATE TABLE IF NOT EXISTS license_activation_history (
  id BIGSERIAL PRIMARY KEY,
  license_id UUID NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  event_type VARCHAR(24) NOT NULL CHECK (event_type IN ('activate', 'validate', 'heartbeat', 'logout', 'rejected')),
  hwid_hash CHAR(64),
  platform VARCHAR(32),
  app_version VARCHAR(32),
  ip_address VARCHAR(64),
  result_code VARCHAR(48) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_license_act_history_license ON license_activation_history(license_id, created_at DESC);

CREATE TABLE IF NOT EXISTS hwid_reset_history (
  id BIGSERIAL PRIMARY KEY,
  license_id UUID NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  actor_account_id UUID REFERENCES accounts(id) ON DELETE SET NULL,
  previous_hwid_hash CHAR(64),
  reason TEXT NOT NULL DEFAULT '',
  scope VARCHAR(24) NOT NULL DEFAULT 'single',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_hwid_reset_license ON hwid_reset_history(license_id, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_logs (
  id BIGSERIAL PRIMARY KEY,
  actor_account_id UUID REFERENCES accounts(id) ON DELETE SET NULL,
  actor_username VARCHAR(64),
  actor_role VARCHAR(16),
  action VARCHAR(64) NOT NULL,
  target_resource VARCHAR(128),
  previous_value JSONB,
  new_value JSONB,
  ip_address VARCHAR(64),
  result VARCHAR(24) NOT NULL DEFAULT 'success',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor ON audit_logs(actor_account_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action);

-- Protect audit logs against modification or deletion
CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs records are append-only and cannot be modified or deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
  BEFORE UPDATE OR DELETE ON audit_logs
  FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();

CREATE TABLE IF NOT EXISTS announcements (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  title VARCHAR(200) NOT NULL,
  content TEXT NOT NULL,
  severity VARCHAR(16) NOT NULL DEFAULT 'info' CHECK (severity IN ('info', 'warning', 'success', 'critical')),
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_by UUID REFERENCES accounts(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_announcements_active ON announcements(is_active, created_at DESC);

CREATE TABLE IF NOT EXISTS maintenance_settings (
  id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  website_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  website_message TEXT NOT NULL DEFAULT 'AURORA IOS Manager is undergoing scheduled maintenance. Please try again shortly.',
  website_expires_at TIMESTAMPTZ,
  api_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  api_message TEXT NOT NULL DEFAULT 'AURORA IOS License API is undergoing scheduled maintenance.',
  api_expires_at TIMESTAMPTZ,
  updated_by UUID REFERENCES accounts(id) ON DELETE SET NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS system_settings (
  key VARCHAR(64) PRIMARY KEY,
  value JSONB NOT NULL,
  updated_by UUID REFERENCES accounts(id) ON DELETE SET NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
  key VARCHAR(128) NOT NULL,
  account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  endpoint VARCHAR(128) NOT NULL,
  response_status INTEGER NOT NULL,
  response_body JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (key, account_id, endpoint)
);

CREATE INDEX IF NOT EXISTS idx_idempotency_created ON idempotency_keys(created_at);
