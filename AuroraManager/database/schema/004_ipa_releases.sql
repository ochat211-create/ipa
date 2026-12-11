CREATE TABLE ipa_releases (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  version VARCHAR(32) NOT NULL UNIQUE,
  build_number INTEGER NOT NULL CHECK (build_number > 0),
  enabled BOOLEAN NOT NULL DEFAULT FALSE,
  update_url TEXT,
  created_by UUID REFERENCES accounts(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Initial compiled release identity; generated once with uuid.uuid4, not a secret.
INSERT INTO ipa_releases (id, version, build_number, enabled)
VALUES ('9c3df896-5f13-43ea-a135-1f9e53a7bf92', '1.1', 45, TRUE);

ALTER TABLE license_sessions ADD COLUMN ipa_release_id UUID REFERENCES ipa_releases(id);
CREATE INDEX license_sessions_ipa_release_idx ON license_sessions(ipa_release_id)
  WHERE ipa_release_id IS NOT NULL;
