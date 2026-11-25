-- 005: SAML 2.0 service provider.
ALTER TABLE identity_providers ADD COLUMN saml_sso_url TEXT;
ALTER TABLE identity_providers ADD COLUMN saml_idp_entity_id TEXT;
ALTER TABLE identity_providers ADD COLUMN saml_idp_cert TEXT;            -- PEM/base64 signing certificate(s), newline-separated
-- SAML has no email_verified claim: linking an existing account by email is an explicit opt-in.
ALTER TABLE identity_providers ADD COLUMN trust_email_for_linking BOOLEAN NOT NULL DEFAULT false;

-- Outstanding AuthnRequest IDs (InResponseTo validation); shared by all replicas.
CREATE TABLE saml_requests (
  id         TEXT PRIMARY KEY,
  value      TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
