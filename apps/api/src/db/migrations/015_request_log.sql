-- What people request from apps, line by line (off by default). Next to the audit log, not in it: there are far too many of them
-- for a hash chain. Names are copied, so that a line still says something when the app or the person is gone.

CREATE TABLE request_log (
  seq         BIGSERIAL PRIMARY KEY,
  tenant_id   TEXT NOT NULL REFERENCES tenants(id),
  at          TIMESTAMPTZ NOT NULL,                 -- when the request came
  written_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  user_id     TEXT NOT NULL,
  email       TEXT NOT NULL,
  app_id      TEXT NOT NULL,
  app_name    TEXT NOT NULL,
  session_id  TEXT NOT NULL,
  device_id   TEXT,
  source_ip   TEXT,
  method      TEXT NOT NULL,
  path        TEXT NOT NULL,                        -- never the part after "?"
  status      INTEGER NOT NULL,
  bytes       BIGINT NOT NULL,                      -- sent to the browser
  ms          INTEGER NOT NULL,
  request_id  TEXT NOT NULL
);
CREATE INDEX request_log_tenant ON request_log (tenant_id, seq DESC);
CREATE INDEX request_log_user ON request_log (tenant_id, user_id, seq DESC);
CREATE INDEX request_log_app ON request_log (tenant_id, app_id, seq DESC);
CREATE INDEX request_log_at ON request_log (tenant_id, at);

ALTER TABLE request_log ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON request_log
  USING ((SELECT dnb_system()) OR tenant_id = (SELECT dnb_tenant()))
  WITH CHECK ((SELECT dnb_system()) OR tenant_id = (SELECT dnb_tenant()));
GRANT SELECT, INSERT, DELETE ON request_log TO dnb_app;
GRANT USAGE ON SEQUENCE request_log_seq_seq TO dnb_app;

ALTER TABLE audit_sinks DROP CONSTRAINT audit_sinks_log_check;
ALTER TABLE audit_sinks ADD CONSTRAINT audit_sinks_log_check CHECK (log IN ('organization', 'installation', 'requests'));
