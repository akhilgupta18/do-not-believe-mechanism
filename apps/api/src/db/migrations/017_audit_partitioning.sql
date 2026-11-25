-- Audit log at scale: monthly range partitions on occurred_at (fast time-bounded queries; retention by
-- archiving and dropping whole months instead of deleting rows) and chain checkpoints so verification
-- continues from the last archived event. Append-only triggers and row-level security carry over.
ALTER TABLE audit_events RENAME TO audit_events_old;
ALTER INDEX audit_events_tenant_time RENAME TO audit_events_old_tenant_time;
ALTER INDEX audit_events_action RENAME TO audit_events_old_action;
ALTER INDEX audit_events_actor RENAME TO audit_events_old_actor;
ALTER INDEX audit_events_target RENAME TO audit_events_old_target;

CREATE TABLE audit_events (
  seq          BIGINT NOT NULL DEFAULT nextval('audit_events_seq_seq'),
  id           TEXT NOT NULL,
  tenant_id    TEXT NOT NULL,
  occurred_at  TIMESTAMPTZ NOT NULL,
  actor_type   TEXT NOT NULL,
  actor_id     TEXT,
  actor_label  TEXT,
  action       TEXT NOT NULL,
  target_type  TEXT,
  target_id    TEXT,
  target_label TEXT,
  result       TEXT NOT NULL CHECK (result IN ('success', 'failure', 'denied', 'info')),
  source_ip    TEXT,
  device_id    TEXT,
  request_id   TEXT,
  reason       TEXT,
  details      JSONB NOT NULL DEFAULT '{}'::jsonb,
  risk_context JSONB NOT NULL DEFAULT '{}'::jsonb,
  prev_hash    TEXT NOT NULL,
  hash         TEXT NOT NULL,
  PRIMARY KEY (seq, occurred_at),
  UNIQUE (id, occurred_at)
) PARTITION BY RANGE (occurred_at);
ALTER SEQUENCE audit_events_seq_seq OWNED BY audit_events.seq;
CREATE INDEX audit_events_tenant_seq ON audit_events(tenant_id, seq);
CREATE INDEX audit_events_tenant_time ON audit_events(tenant_id, occurred_at DESC);
CREATE INDEX audit_events_action ON audit_events(tenant_id, action);
CREATE INDEX audit_events_actor ON audit_events(tenant_id, actor_id);
CREATE INDEX audit_events_target ON audit_events(tenant_id, target_id);

-- Partitions get the same protections as the parent: row-level security (in case a partition is
-- ever queried directly) and the append-only triggers (row triggers are inherited from the parent).
CREATE OR REPLACE FUNCTION dnb_secure_audit_partition(t text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = t) THEN
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I
      USING (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true))
      WITH CHECK (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true))$p$, t);
  END IF;
END $$;

-- Create (idempotently) the partition for the month containing `m`. SECURITY DEFINER: the app role
-- may create upcoming months without owning the table; it can do nothing else through this.
CREATE OR REPLACE FUNCTION dnb_audit_partition(m date) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE start date := date_trunc('month', m)::date; t text := 'audit_events_' || to_char(date_trunc('month', m), 'YYYY_MM');
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_class WHERE relname = t) THEN
    EXECUTE format('CREATE TABLE %I PARTITION OF audit_events FOR VALUES FROM (%L) TO (%L)', t, start, (start + interval '1 month')::date);
    PERFORM dnb_secure_audit_partition(t);
  END IF;
  RETURN t;
END $$;
REVOKE ALL ON FUNCTION dnb_audit_partition(date) FROM PUBLIC;

-- Catch-all so an insert never fails if monthly partitions were not created ahead of time.
CREATE TABLE audit_events_default PARTITION OF audit_events DEFAULT;
SELECT dnb_secure_audit_partition('audit_events_default');

-- Existing history lands in monthly partitions; the current and next two months exist up front.
SELECT dnb_audit_partition(m) FROM (SELECT DISTINCT date_trunc('month', occurred_at)::date AS m FROM audit_events_old) x;
SELECT dnb_audit_partition((date_trunc('month', now()) + make_interval(months => i))::date) FROM generate_series(0, 2) AS i;
INSERT INTO audit_events SELECT seq, id, tenant_id, occurred_at, actor_type, actor_id, actor_label, action, target_type, target_id, target_label,
  result, source_ip, device_id, request_id, reason, details, risk_context, prev_hash, hash FROM audit_events_old;
ALTER TABLE audit_events_old ALTER COLUMN seq DROP DEFAULT;
DROP TABLE audit_events_old;

CREATE TRIGGER audit_events_no_update BEFORE UPDATE OR DELETE ON audit_events FOR EACH ROW EXECUTE FUNCTION audit_events_immutable();
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events FOR EACH STATEMENT EXECUTE FUNCTION audit_events_immutable();
ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON audit_events
  USING (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true))
  WITH CHECK (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true));
GRANT SELECT, INSERT ON audit_events TO dnb_app;
GRANT USAGE, SELECT ON SEQUENCE audit_events_seq_seq TO dnb_app;
GRANT EXECUTE ON FUNCTION dnb_audit_partition(date) TO dnb_app;

-- Retention checkpoints: the last archived event of each tenant chain (verification restarts here).
CREATE TABLE audit_checkpoints (
  tenant_id     TEXT NOT NULL,
  seq           BIGINT NOT NULL,
  hash          TEXT NOT NULL,
  occurred_at   TIMESTAMPTZ NOT NULL,
  archive_file  TEXT NOT NULL,
  archive_sha256 TEXT NOT NULL,
  events        INTEGER NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, seq)
);
ALTER TABLE audit_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_checkpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON audit_checkpoints
  USING (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true))
  WITH CHECK (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true));
GRANT SELECT ON audit_checkpoints TO dnb_app;
