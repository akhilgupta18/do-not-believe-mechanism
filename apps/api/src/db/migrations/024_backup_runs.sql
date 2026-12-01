-- Results of scheduled database backups (written by the dnb-backup tool, connecting as a superuser).
-- Installation-wide, not per tenant. The application only reads it: console banner and /metrics.
CREATE TABLE IF NOT EXISTS backup_runs (
  id BIGSERIAL PRIMARY KEY,
  started_at TIMESTAMPTZ NOT NULL,
  finished_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  ok BOOLEAN NOT NULL,
  size_bytes BIGINT,
  file_name TEXT,
  destinations TEXT,
  error TEXT
);
CREATE INDEX IF NOT EXISTS backup_runs_finished ON backup_runs (finished_at DESC);
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dnb_app') THEN
    REVOKE ALL ON backup_runs FROM dnb_app;
    GRANT SELECT ON backup_runs TO dnb_app;
  END IF;
END $$;
