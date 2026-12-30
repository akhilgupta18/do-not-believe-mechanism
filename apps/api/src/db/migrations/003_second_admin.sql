-- Four-eyes approval: a risky change by one administrator waits here until another one approves it, and is only then made.

CREATE TABLE admin_approvals (
  id            TEXT PRIMARY KEY,
  tenant_id     TEXT NOT NULL REFERENCES tenants(id),
  requested_by  TEXT REFERENCES users(id),       -- NULL: the platform operator (crypto-shredding)
  kind          TEXT NOT NULL,
  summary       TEXT NOT NULL,                   -- written by the server, never by the person asking
  changes       JSONB NOT NULL DEFAULT '[]',     -- the same in detail, one line each; nothing secret
  target_type   TEXT,
  target_id     TEXT,
  target_label  TEXT,
  super_only    BOOLEAN NOT NULL,                -- only a super admin may approve it
  route         TEXT NOT NULL,                   -- "METHOD /path/:pattern"
  request_enc   TEXT,                            -- parameters, query and body as sent (a body can hold a client secret); gone once decided
  state         TEXT NOT NULL,                   -- what it was asked about: if that changed, the request no longer means the same
  source_ip     TEXT,
  status        TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'done', 'failed', 'rejected', 'cancelled', 'expired')),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at    TIMESTAMPTZ NOT NULL,
  decided_by    TEXT REFERENCES users(id),
  decided_at    TIMESTAMPTZ,
  note          TEXT,
  CHECK (decided_by IS DISTINCT FROM requested_by OR decided_by IS NULL OR status = 'cancelled')
);
CREATE INDEX admin_approvals_list ON admin_approvals (tenant_id, status, created_at DESC);

ALTER TABLE admin_approvals ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON admin_approvals
  USING ((SELECT dnb_system()) OR tenant_id = (SELECT dnb_tenant()))
  WITH CHECK ((SELECT dnb_system()) OR tenant_id = (SELECT dnb_tenant()));
GRANT SELECT, INSERT, UPDATE, DELETE ON admin_approvals TO dnb_app;
