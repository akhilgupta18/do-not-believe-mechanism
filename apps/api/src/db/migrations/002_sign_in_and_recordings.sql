-- DNB signs in to SSH servers and PostgreSQL databases itself (people never get a key or a password), and records what
-- happens there.

CREATE TABLE app_sign_in (
  application_id TEXT PRIMARY KEY REFERENCES applications(id) ON DELETE CASCADE,
  tenant_id      TEXT NOT NULL REFERENCES tenants(id),
  kind           TEXT NOT NULL CHECK (kind IN ('ssh', 'postgres')),
  -- Connector group, host and port this was set up for. An app that is pointed somewhere else must be set up again: otherwise
  -- whoever may edit the app could send its credentials to a server of their own.
  target         TEXT NOT NULL,
  settings       JSONB NOT NULL,      -- nothing secret: logins, host key fingerprint, database role...
  secret_enc     TEXT NOT NULL,       -- ssh: the certificate authority's and the gateway's keys; postgres: the management password
  record         BOOLEAN NOT NULL DEFAULT true,
  version        INTEGER NOT NULL DEFAULT 1,
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE session_recordings (
  id                TEXT PRIMARY KEY,
  tenant_id         TEXT NOT NULL REFERENCES tenants(id),
  application_id    TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  access_session_id TEXT,
  actor_type        TEXT NOT NULL CHECK (actor_type IN ('user', 'agent')),
  actor_id          TEXT NOT NULL,
  actor_label       TEXT NOT NULL,
  kind              TEXT NOT NULL CHECK (kind IN ('ssh', 'postgres')),
  login             TEXT NOT NULL DEFAULT '',
  key_enc           TEXT NOT NULL,    -- the key of this recording's chunks: rotating the organization's key rewrites only this
  started_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  ended_at          TIMESTAMPTZ,
  end_reason        TEXT,
  chunks            INTEGER NOT NULL DEFAULT 0,
  events            INTEGER NOT NULL DEFAULT 0,
  bytes             BIGINT NOT NULL DEFAULT 0,
  incomplete        BOOLEAN NOT NULL DEFAULT false
);
CREATE INDEX session_recordings_list ON session_recordings (tenant_id, started_at DESC);
CREATE INDEX session_recordings_open ON session_recordings (last_at) WHERE ended_at IS NULL;
CREATE INDEX session_recordings_app ON session_recordings (application_id);

CREATE TABLE session_recording_chunks (
  recording_id TEXT NOT NULL REFERENCES session_recordings(id) ON DELETE CASCADE,
  seq          INTEGER NOT NULL,
  tenant_id    TEXT NOT NULL REFERENCES tenants(id),
  data         BYTEA NOT NULL,
  PRIMARY KEY (recording_id, seq)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['app_sign_in', 'session_recordings', 'session_recording_chunks'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I
      USING ((SELECT dnb_system()) OR tenant_id = (SELECT dnb_tenant()))
      WITH CHECK ((SELECT dnb_system()) OR tenant_id = (SELECT dnb_tenant()))$p$, t);
  END LOOP;
END $$;

GRANT SELECT, INSERT, UPDATE, DELETE ON app_sign_in, session_recordings, session_recording_chunks TO dnb_app;
-- What was recorded is never changed.
REVOKE UPDATE ON session_recording_chunks FROM dnb_app;

CREATE TRIGGER dnb_inval AFTER INSERT OR UPDATE OF target, settings, record, version OR DELETE ON app_sign_in FOR EACH ROW EXECUTE FUNCTION dnb_notify_tenant();
