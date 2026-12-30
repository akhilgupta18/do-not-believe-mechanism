-- Refusals of AI agents that count towards their suspension: together for all copies of DNB, so spreading them over the copies doesn't help.
CREATE TABLE agent_refusals (
  id        BIGSERIAL PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  agent_id  TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  settled   BOOLEAN NOT NULL DEFAULT false      -- led to a suspension: doesn't count against this agent again
);
CREATE INDEX agent_refusals_tenant ON agent_refusals (tenant_id, at);
CREATE INDEX agent_refusals_agent ON agent_refusals (agent_id, at) WHERE NOT settled;

-- While this lasts, agents of the organization are suspended after a few refusals.
CREATE TABLE agent_swarms (
  tenant_id TEXT PRIMARY KEY REFERENCES tenants(id),
  until     TIMESTAMPTZ NOT NULL
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['agent_refusals', 'agent_swarms'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I
      USING ((SELECT dnb_system()) OR tenant_id = (SELECT dnb_tenant()))
      WITH CHECK ((SELECT dnb_system()) OR tenant_id = (SELECT dnb_tenant()))$p$, t);
  END LOOP;
END $$;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent_refusals, agent_swarms TO dnb_app;
GRANT USAGE ON SEQUENCE agent_refusals_id_seq TO dnb_app;
