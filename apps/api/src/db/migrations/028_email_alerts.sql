-- Outgoing email (each organization uses its own mail server) and security alerts to administrators.
CREATE TABLE IF NOT EXISTS email_settings (
  tenant_id       TEXT PRIMARY KEY REFERENCES tenants(id),
  host            TEXT NOT NULL,
  port            INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
  security        TEXT NOT NULL CHECK (security IN ('starttls', 'tls', 'none')),
  username        TEXT,
  password_enc    TEXT,                   -- encrypted; belongs to the host it was entered for
  from_address    TEXT NOT NULL,
  from_name       TEXT NOT NULL,
  last_success_at TIMESTAMPTZ,
  last_error      TEXT,                   -- NULL after a successful send
  last_error_at   TIMESTAMPTZ,
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- Credentials never travel unencrypted.
  CHECK (security <> 'none' OR (username IS NULL AND password_enc IS NULL))
);

-- Where alerts go. Like a SIEM destination it follows the audit log with a cursor, so an unreachable mail
-- server delays alerts but loses none. One email channel per organization.
CREATE TABLE IF NOT EXISTS alert_channels (
  id               TEXT PRIMARY KEY,
  tenant_id        TEXT NOT NULL REFERENCES tenants(id),
  kind             TEXT NOT NULL CHECK (kind IN ('email')),
  enabled          BOOLEAN NOT NULL DEFAULT true,
  categories       TEXT[] NOT NULL,
  to_admins        BOOLEAN NOT NULL DEFAULT true,          -- active super and security admins
  extra_recipients TEXT[] NOT NULL DEFAULT '{}',
  cursor_seq       BIGINT NOT NULL DEFAULT 0,              -- last audit_events.seq looked at
  failures         INTEGER NOT NULL DEFAULT 0,
  next_attempt_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_delivery_at TIMESTAMPTZ,
  last_error       TEXT,
  lease_owner      TEXT,
  lease_until      TIMESTAMPTZ,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS alert_channels_email ON alert_channels (tenant_id) WHERE kind = 'email';
CREATE INDEX IF NOT EXISTS alert_channels_due ON alert_channels (next_attempt_at) WHERE enabled;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['email_settings', 'alert_channels'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I
      USING (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true))
      WITH CHECK (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true))$p$, t);
    EXECUTE format('GRANT ALL ON %I TO dnb_app', t);
  END LOOP;
END $$;

-- Last known state of installation-wide conditions, so each change is reported once (no organization data).
CREATE TABLE IF NOT EXISTS instance_state (
  name       TEXT PRIMARY KEY,
  state      TEXT NOT NULL,
  changed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
GRANT ALL ON instance_state TO dnb_app;
