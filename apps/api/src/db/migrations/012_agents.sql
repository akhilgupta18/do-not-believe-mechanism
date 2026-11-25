-- Machine and AI-agent identity: non-human principals with OAuth client credentials, short-lived
-- opaque access tokens (revocable instantly), and user delegations ("act on behalf of").
CREATE TABLE agents (
  id                TEXT PRIMARY KEY,
  tenant_id         TEXT NOT NULL REFERENCES tenants(id),
  name              TEXT NOT NULL,
  description       TEXT NOT NULL DEFAULT '',
  kind              TEXT NOT NULL DEFAULT 'ai_agent' CHECK (kind IN ('ai_agent', 'service')),
  owner_user_id     TEXT REFERENCES users(id),
  status            TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  disabled_reason   TEXT,
  token_ttl_seconds INTEGER NOT NULL DEFAULT 900 CHECK (token_ttl_seconds BETWEEN 60 AND 86400),
  created_by        TEXT,
  last_used_at      TIMESTAMPTZ,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  deleted_at        TIMESTAMPTZ
);
CREATE UNIQUE INDEX agents_tenant_name ON agents(tenant_id, lower(name)) WHERE deleted_at IS NULL;

CREATE TABLE agent_credentials (
  id            TEXT PRIMARY KEY,
  tenant_id     TEXT NOT NULL REFERENCES tenants(id),
  agent_id      TEXT NOT NULL REFERENCES agents(id),
  client_id     TEXT NOT NULL UNIQUE,
  secret_hash   TEXT NOT NULL,
  created_by    TEXT,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_used_at  TIMESTAMPTZ,
  expires_at    TIMESTAMPTZ,
  revoked_at    TIMESTAMPTZ
);
CREATE INDEX agent_credentials_agent ON agent_credentials(agent_id);

CREATE TABLE agent_delegations (
  id            TEXT PRIMARY KEY,
  tenant_id     TEXT NOT NULL REFERENCES tenants(id),
  agent_id      TEXT NOT NULL REFERENCES agents(id),
  user_id       TEXT NOT NULL REFERENCES users(id),
  applications  JSONB NOT NULL,                     -- app ids (explicit; never "all")
  actions       JSONB NOT NULL,                     -- subset of read / write / connect
  note          TEXT NOT NULL DEFAULT '',
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at    TIMESTAMPTZ NOT NULL,
  revoked_at    TIMESTAMPTZ,
  revoked_by    TEXT
);
CREATE INDEX agent_delegations_user ON agent_delegations(user_id);
CREATE INDEX agent_delegations_agent ON agent_delegations(agent_id);

CREATE TABLE agent_tokens (
  id             TEXT PRIMARY KEY,
  tenant_id      TEXT NOT NULL REFERENCES tenants(id),
  agent_id       TEXT NOT NULL REFERENCES agents(id),
  credential_id  TEXT NOT NULL REFERENCES agent_credentials(id),
  delegation_id  TEXT REFERENCES agent_delegations(id),
  token_hash     TEXT NOT NULL UNIQUE,
  source_ip      TEXT,
  issued_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at     TIMESTAMPTZ NOT NULL,
  revoked_at     TIMESTAMPTZ
);
CREATE INDEX agent_tokens_agent ON agent_tokens(agent_id) WHERE revoked_at IS NULL;

-- Row-level security for every new tenant table (same policy as migration 011).
DO $$
DECLARE r record;
BEGIN
  FOR r IN
    SELECT c.table_name FROM information_schema.columns c
      JOIN pg_class k ON k.relname = c.table_name AND k.relkind = 'r'
     WHERE c.table_schema = 'public' AND c.column_name = 'tenant_id'
       AND NOT EXISTS (SELECT 1 FROM pg_policies p WHERE p.tablename = c.table_name)
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', r.table_name);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', r.table_name);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I
      USING (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true))
      WITH CHECK (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true))$p$, r.table_name);
  END LOOP;
END $$;
GRANT ALL ON agents, agent_credentials, agent_delegations, agent_tokens TO dnb_app;
