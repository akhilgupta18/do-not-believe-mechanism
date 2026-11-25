-- Fourth security review.
-- DV-5: keep what the device agent reports and what MDM/EDR vendors attest separately; the effective
-- value is agent AND vendor (a vendor verdict can no longer be overwritten by the next agent check-in).
ALTER TABLE devices ADD COLUMN agent_disk_encrypted BOOLEAN;
ALTER TABLE devices ADD COLUMN agent_edr_running BOOLEAN;
ALTER TABLE devices ADD COLUMN vendor_disk_encrypted BOOLEAN;
ALTER TABLE devices ADD COLUMN vendor_edr_running BOOLEAN;
UPDATE devices SET agent_disk_encrypted = disk_encrypted, agent_edr_running = edr_running;

-- TO-1: least privilege for the application role. Before this, every table created after migration 011
-- (including audit partitions and audit_checkpoints) granted dnb_app ALL, i.e. TRUNCATE: one SQL injection
-- could wipe an audit month for every tenant (TRUNCATE skips row triggers and row-level security) or
-- every data key.
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM dnb_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO dnb_app;
REVOKE TRUNCATE, REFERENCES, TRIGGER ON ALL TABLES IN SCHEMA public FROM dnb_app;
REVOKE CREATE ON SCHEMA public FROM dnb_app;
REVOKE ALL ON audit_events, audit_checkpoints FROM dnb_app;
GRANT SELECT, INSERT ON audit_events TO dnb_app;
GRANT SELECT ON audit_checkpoints TO dnb_app;

-- Partitions: no direct privileges at all (inserts and reads go through the parent), plus a TRUNCATE
-- guard on each partition (statement triggers on the parent don't cover TRUNCATE of a partition).
CREATE OR REPLACE FUNCTION dnb_secure_audit_partition(t text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = t) THEN
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I
      USING (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true))
      WITH CHECK (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true))$p$, t);
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dnb_app') THEN
    EXECUTE format('REVOKE ALL ON %I FROM dnb_app', t);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'audit_partition_no_truncate' AND tgrelid = t::regclass) THEN
    EXECUTE format('CREATE TRIGGER audit_partition_no_truncate BEFORE TRUNCATE ON %I FOR EACH STATEMENT EXECUTE FUNCTION audit_events_immutable()', t);
  END IF;
END $$;
DO $$
DECLARE r record;
BEGIN
  FOR r IN SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid WHERE i.inhparent = 'audit_events'::regclass LOOP
    PERFORM dnb_secure_audit_partition(r.relname);
  END LOOP;
END $$;

-- ID-13: a pending authenticator setup belongs to the session that started it.
ALTER TABLE users ADD COLUMN mfa_pending_session_id TEXT;
-- ID-15: one account per IdP identity.
CREATE UNIQUE INDEX IF NOT EXISTS users_idp_identity ON users (idp_id, external_id) WHERE deleted_at IS NULL AND external_id IS NOT NULL AND idp_id IS NOT NULL;

-- TO-5: creating a month's partition must also work when events for that month already landed in the
-- default partition (e.g. upkeep didn't run in time). The rows are moved, unchanged (the hash chain is
-- unaffected), into the new partition atomically.
CREATE OR REPLACE FUNCTION dnb_audit_partition(m date) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE start date := date_trunc('month', m)::date; stop date := (date_trunc('month', m) + interval '1 month')::date;
        t text := 'audit_events_' || to_char(date_trunc('month', m), 'YYYY_MM');
BEGIN
  IF EXISTS (SELECT 1 FROM pg_class WHERE relname = t) THEN RETURN t; END IF;
  IF EXISTS (SELECT 1 FROM audit_events_default WHERE occurred_at >= start AND occurred_at < stop) THEN
    EXECUTE format('CREATE TABLE %I (LIKE audit_events INCLUDING DEFAULTS)', t);
    EXECUTE format('INSERT INTO %I SELECT * FROM audit_events_default WHERE occurred_at >= %L AND occurred_at < %L', t, start, stop);
    ALTER TABLE audit_events_default DISABLE TRIGGER USER;
    DELETE FROM audit_events_default WHERE occurred_at >= start AND occurred_at < stop;
    ALTER TABLE audit_events_default ENABLE TRIGGER USER;
    EXECUTE format('ALTER TABLE audit_events ATTACH PARTITION %I FOR VALUES FROM (%L) TO (%L)', t, start, stop);
  ELSE
    EXECUTE format('CREATE TABLE %I PARTITION OF audit_events FOR VALUES FROM (%L) TO (%L)', t, start, stop);
  END IF;
  PERFORM dnb_secure_audit_partition(t);
  RETURN t;
END $$;
REVOKE ALL ON FUNCTION dnb_audit_partition(date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dnb_audit_partition(date) TO dnb_app;
