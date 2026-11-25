-- 004: SCIM 2.0 provisioning (RFC 7643/7644).
CREATE TABLE scim_tokens (
  id           TEXT PRIMARY KEY,
  tenant_id    TEXT NOT NULL REFERENCES tenants(id),
  name         TEXT NOT NULL,
  token_hash   TEXT NOT NULL UNIQUE,
  created_by   TEXT,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_used_at TIMESTAMPTZ,
  revoked_at   TIMESTAMPTZ
);
-- The IdP's own identifier for the user/group (SCIM externalId). Distinct from users.external_id,
-- which holds the OIDC subject used for sign-in.
ALTER TABLE users ADD COLUMN scim_external_id TEXT;
ALTER TABLE users ADD COLUMN provisioned_by TEXT;   -- 'scim' when created by provisioning
ALTER TABLE groups ADD COLUMN scim_managed BOOLEAN NOT NULL DEFAULT false;
-- Groups created by SCIM use source 'idp' (allowed by the existing check constraint).
