-- Device agent enrollment: a user requests a one-time code in the portal; the device agent redeems
-- it (with its CSR) to create the device. The requesting browser is then bound to that device with
-- its OWN credential (browser_token_hash), separate from the agent's token.
CREATE TABLE device_enrollments (
  id          TEXT PRIMARY KEY,
  tenant_id   TEXT NOT NULL REFERENCES tenants(id),
  user_id     TEXT NOT NULL REFERENCES users(id),
  code_hash   TEXT NOT NULL UNIQUE,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at  TIMESTAMPTZ NOT NULL,
  used_at     TIMESTAMPTZ,
  device_id   TEXT REFERENCES devices(id),
  claimed_at  TIMESTAMPTZ,
  agent_ip    TEXT
);
CREATE INDEX device_enrollments_user ON device_enrollments(user_id);
ALTER TABLE devices ADD COLUMN browser_token_hash TEXT UNIQUE;
ALTER TABLE devices ADD COLUMN agent_version TEXT;
ALTER TABLE device_enrollments ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_enrollments FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON device_enrollments
  USING (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true))
  WITH CHECK (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true));
GRANT ALL ON device_enrollments TO dnb_app;
