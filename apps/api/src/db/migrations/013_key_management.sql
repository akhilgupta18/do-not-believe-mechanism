-- Envelope encryption: data keys (per tenant, plus one system scope) wrapped by a KEK provider.
CREATE TABLE data_keys (
  id           TEXT PRIMARY KEY,
  scope        TEXT NOT NULL,                 -- tenant id, or '_system'
  tenant_id    TEXT REFERENCES tenants(id),   -- NULL for the system scope (visible to system mode only)
  version      INTEGER NOT NULL,
  wrapped_key  TEXT,                          -- NULL once destroyed (crypto-shredded)
  kek_id       TEXT NOT NULL,
  status       TEXT NOT NULL CHECK (status IN ('active', 'retired', 'destroyed')),
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  rewrapped_at TIMESTAMPTZ,
  retired_at   TIMESTAMPTZ,
  destroyed_at TIMESTAMPTZ,
  UNIQUE (scope, version)
);
ALTER TABLE data_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE data_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON data_keys
  USING (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true))
  WITH CHECK (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true));
GRANT ALL ON data_keys TO dnb_app;
