-- Browsers in which a person has completed a sign-in. Strangers who guess passwords lock the account for strangers;
-- these browsers have their own count (OWASP: device cookies).
CREATE TABLE IF NOT EXISTS sign_in_browsers (
  token_hash    TEXT NOT NULL,
  user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  tenant_id     TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  failed_logins INTEGER NOT NULL DEFAULT 0,
  locked_until  TIMESTAMPTZ,
  last_used_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at    TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (token_hash, user_id)
);
CREATE INDEX IF NOT EXISTS sign_in_browsers_user ON sign_in_browsers (user_id, last_used_at);
CREATE INDEX IF NOT EXISTS sign_in_browsers_expiry ON sign_in_browsers (expires_at);

ALTER TABLE sign_in_browsers ENABLE ROW LEVEL SECURITY;
ALTER TABLE sign_in_browsers FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON sign_in_browsers
  USING (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true))
  WITH CHECK (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true));
GRANT ALL ON sign_in_browsers TO dnb_app;

-- Set by wrong authenticator codes AFTER the right password: that lock applies to every browser.
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_locked_until TIMESTAMPTZ;
