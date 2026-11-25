-- Multi-tenant SaaS: tenant lifecycle, plan quotas, and verified email domains for sign-in routing.
ALTER TABLE tenants ADD COLUMN status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended'));
ALTER TABLE tenants ADD COLUMN plan TEXT NOT NULL DEFAULT 'standard';
-- {maxUsers, maxApps, maxConnectors, maxDevices, requestsPerMinute}; absent = unlimited
ALTER TABLE tenants ADD COLUMN quotas JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE tenants ADD COLUMN suspended_reason TEXT;

-- A tenant claims an email domain; once verified (DNS TXT or operator), users with that domain are
-- routed to the tenant at sign-in. Any tenant may hold an UNVERIFIED claim (no squatting), but a
-- domain can be VERIFIED by one tenant only.
CREATE TABLE tenant_domains (
  tenant_id          TEXT NOT NULL REFERENCES tenants(id),
  domain             TEXT NOT NULL,
  verification_token TEXT NOT NULL,
  verified_at        TIMESTAMPTZ,
  verified_by        TEXT,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, domain)
);
CREATE UNIQUE INDEX tenant_domains_verified ON tenant_domains(domain) WHERE verified_at IS NOT NULL;
