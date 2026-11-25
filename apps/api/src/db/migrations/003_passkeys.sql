-- 003: WebAuthn passkeys (phishing-resistant authentication for the local identity provider).
CREATE TABLE webauthn_credentials (
  id             TEXT PRIMARY KEY,
  tenant_id      TEXT NOT NULL REFERENCES tenants(id),
  user_id        TEXT NOT NULL REFERENCES users(id),
  credential_id  TEXT NOT NULL UNIQUE,      -- base64url credential ID
  public_key     TEXT NOT NULL,             -- base64url COSE public key
  counter        BIGINT NOT NULL DEFAULT 0,
  transports     JSONB NOT NULL DEFAULT '[]'::jsonb,
  device_type    TEXT,                      -- singleDevice | multiDevice
  backed_up      BOOLEAN NOT NULL DEFAULT false,
  name           TEXT NOT NULL,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_used_at   TIMESTAMPTZ
);
CREATE INDEX webauthn_credentials_user ON webauthn_credentials(user_id);

-- Single-use challenges (registration and authentication), valid for 5 minutes.
CREATE TABLE webauthn_challenges (
  id          TEXT PRIMARY KEY,
  challenge   TEXT NOT NULL UNIQUE,
  purpose     TEXT NOT NULL CHECK (purpose IN ('register', 'authenticate')),
  user_id     TEXT REFERENCES users(id),
  session_id  TEXT,
  expires_at  TIMESTAMPTZ NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
