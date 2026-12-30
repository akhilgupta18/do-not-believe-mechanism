-- What each agent usually does: which apps and addresses it uses, how much, and when. An agent that suddenly does something else
-- may have been taken over, although every single request is allowed.

ALTER TABLE agents ADD COLUMN unusual TEXT NOT NULL DEFAULT 'alert' CHECK (unusual IN ('off', 'alert', 'suspend'));

CREATE TABLE agent_habits (
  agent_id   TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id  TEXT NOT NULL REFERENCES tenants(id),
  app_id     TEXT NOT NULL,
  what       TEXT NOT NULL,                 -- '' for the app itself; else 'POST /orders/*' or 'tool create_issue'
  changes    BOOLEAN NOT NULL,
  first_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (agent_id, app_id, what)
);
CREATE INDEX agent_habits_new ON agent_habits (agent_id, first_at DESC);

CREATE TABLE agent_usage (
  agent_id   TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id  TEXT NOT NULL REFERENCES tenants(id),
  hour       TIMESTAMPTZ NOT NULL,          -- start of the hour, UTC
  requests   BIGINT NOT NULL,
  PRIMARY KEY (agent_id, hour)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['agent_habits', 'agent_usage'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I
      USING ((SELECT dnb_system()) OR tenant_id = (SELECT dnb_tenant()))
      WITH CHECK ((SELECT dnb_system()) OR tenant_id = (SELECT dnb_tenant()))$p$, t);
  END LOOP;
END $$;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent_habits, agent_usage TO dnb_app;
