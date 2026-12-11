-- Add variable Hourly (1-24h) and Custom Days (1-30d) license plans
-- Preserves existing 1day, 7day, and 31day plan prices untouched

ALTER TABLE license_plans DROP CONSTRAINT IF EXISTS license_plans_id_check;
ALTER TABLE license_plans ADD CONSTRAINT license_plans_id_check
  CHECK (id IN ('hour', '1day', '7day', '31day', 'custom'));

ALTER TABLE license_plans DROP CONSTRAINT IF EXISTS license_plans_duration_hours_check;
ALTER TABLE license_plans ADD CONSTRAINT license_plans_duration_hours_check
  CHECK (duration_hours > 0);

ALTER TABLE license_plans DROP CONSTRAINT IF EXISTS license_plans_duration_seconds_check;
ALTER TABLE license_plans ADD CONSTRAINT license_plans_duration_seconds_check
  CHECK (duration_seconds > 0);

INSERT INTO license_plans (id, name, duration_hours, duration_seconds, price_cents, currency)
VALUES
  ('hour', 'Hourly (1-24h)', 1, 3600, 5, 'USD'),
  ('custom', 'Custom Days (1-30d)', 24, 86400, 50, 'USD')
ON CONFLICT (id) DO NOTHING;
