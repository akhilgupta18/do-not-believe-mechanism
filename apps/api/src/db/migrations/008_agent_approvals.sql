-- A person approves what an AI agent wants to change in their name, one request at a time.

ALTER TABLE agent_delegations ADD COLUMN ask BOOLEAN NOT NULL DEFAULT false;      -- the person wants to be asked, whatever the policy says

CREATE TABLE agent_approvals (
  id             TEXT PRIMARY KEY,
  tenant_id      TEXT NOT NULL REFERENCES tenants(id),
  agent_id       TEXT NOT NULL REFERENCES agents(id),
  delegation_id  TEXT NOT NULL REFERENCES agent_delegations(id),
  user_id        TEXT NOT NULL REFERENCES users(id),               -- who is asked: the person the agent acts for
  application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  what           TEXT NOT NULL,                                    -- "POST /api/tickets" or the name of an MCP tool
  hash           TEXT NOT NULL,                                    -- of the whole request: an approval is for exactly this one
  request_enc    TEXT,                                             -- what the person is shown; gone once it is decided and used
  status         TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'used', 'expired')),
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at     TIMESTAMPTZ NOT NULL,                             -- pending: to be answered by then; approved: to be used; denied: not asked again
  decided_at     TIMESTAMPTZ
);
CREATE UNIQUE INDEX agent_approvals_open ON agent_approvals (delegation_id, hash) WHERE status IN ('pending', 'approved', 'denied');
CREATE INDEX agent_approvals_user ON agent_approvals (user_id, created_at DESC);
CREATE INDEX agent_approvals_expiry ON agent_approvals (expires_at) WHERE status IN ('pending', 'approved', 'denied');

ALTER TABLE agent_approvals ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON agent_approvals
  USING ((SELECT dnb_system()) OR tenant_id = (SELECT dnb_tenant()))
  WITH CHECK ((SELECT dnb_system()) OR tenant_id = (SELECT dnb_tenant()));
GRANT SELECT, INSERT, UPDATE, DELETE ON agent_approvals TO dnb_app;
