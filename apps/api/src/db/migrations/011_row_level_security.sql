-- Row-level security: PostgreSQL itself confines every query of an authenticated request to its
-- tenant. The application sets, per connection and only when it changes:
--   dnb.tenant_id = '<tenant>'   (tenant mode)      or      dnb.bypass = 'on'   (system mode)
-- Neither set → no rows (fail closed).
--
-- The app runs queries as the non-superuser role dnb_app (superusers always bypass RLS), and RLS is
-- FORCEd so it also applies to the table owner.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dnb_app') THEN
    CREATE ROLE dnb_app NOLOGIN;
  END IF;
  BEGIN
    EXECUTE format('GRANT dnb_app TO %I', current_user);
  EXCEPTION WHEN OTHERS THEN
    RAISE WARNING 'could not grant dnb_app to %: %', current_user, SQLERRM;
  END;
END $$;

GRANT USAGE, CREATE ON SCHEMA public TO dnb_app;
GRANT ALL ON ALL TABLES IN SCHEMA public TO dnb_app;
GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO dnb_app;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO dnb_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO dnb_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO dnb_app;

DO $$
DECLARE r record;
BEGIN
  FOR r IN
    SELECT c.table_name FROM information_schema.columns c
      JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name AND t.table_type = 'BASE TABLE'
     WHERE c.table_schema = 'public' AND c.column_name = 'tenant_id'
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', r.table_name);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', r.table_name);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I
      USING (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true))
      WITH CHECK (current_setting('dnb.bypass', true) = 'on' OR tenant_id = current_setting('dnb.tenant_id', true))$p$, r.table_name);
  END LOOP;
END $$;

ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenants
  USING (current_setting('dnb.bypass', true) = 'on' OR id = current_setting('dnb.tenant_id', true))
  WITH CHECK (current_setting('dnb.bypass', true) = 'on' OR id = current_setting('dnb.tenant_id', true));

-- Child table without tenant_id: visible only through its (RLS-filtered) user.
ALTER TABLE webauthn_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE webauthn_challenges FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON webauthn_challenges
  USING (current_setting('dnb.bypass', true) = 'on' OR user_id IS NULL OR EXISTS (SELECT 1 FROM users u WHERE u.id = webauthn_challenges.user_id))
  WITH CHECK (current_setting('dnb.bypass', true) = 'on' OR user_id IS NULL OR EXISTS (SELECT 1 FROM users u WHERE u.id = webauthn_challenges.user_id));
