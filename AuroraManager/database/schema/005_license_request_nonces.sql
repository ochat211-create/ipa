ALTER TABLE license_sessions ADD COLUMN request_protocol SMALLINT NOT NULL DEFAULT 1
  CHECK (request_protocol IN (1, 2));

CREATE TABLE license_request_nonces (
  nonce_hash CHAR(64) PRIMARY KEY,
  context_hash CHAR(64) NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '60 seconds')
);
CREATE INDEX license_request_nonces_expiry_idx ON license_request_nonces(expires_at);
