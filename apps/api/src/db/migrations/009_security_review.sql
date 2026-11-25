-- 009: fixes from the security review / penetration test (2026-11-24).

-- MFA brute force across sessions: count failures per account, not per pending session.
ALTER TABLE users ADD COLUMN mfa_failures INTEGER NOT NULL DEFAULT 0;

-- MDM/EDR matching must not trust agent-reported identifiers. `serial_number` stays informational
-- (agent-reported); `mdm_serial` is set by an admin (or by the MDM through device id) and is what
-- MDM/EDR webhooks match on.
ALTER TABLE devices ADD COLUMN mdm_serial TEXT;
CREATE UNIQUE INDEX devices_mdm_serial ON devices(tenant_id, lower(mdm_serial)) WHERE deleted_at IS NULL AND mdm_serial IS NOT NULL;

-- SCIM-provisioned emails are trusted for account linking ONLY by the IdP that feeds that SCIM token.
ALTER TABLE scim_tokens ADD COLUMN idp_id TEXT REFERENCES identity_providers(id);
ALTER TABLE users ADD COLUMN scim_token_id TEXT;

-- Web launch codes are bound to the browser that started the launch (nonce cookie on the app origin)
-- and to the console session of the same user.
ALTER TABLE access_sessions ADD COLUMN launch_nonce_hash TEXT;

-- MDM/EDR webhook replay protection (signature seen within the replay window).
CREATE TABLE webhook_nonces (
  signature_hash TEXT PRIMARY KEY,
  seen_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
