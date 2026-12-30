-- What is usual for a person: their sign-ins, and how much they take out of each app. Unusual activity raises a risk signal
-- that ends by itself.

ALTER TABLE risk_signals ADD COLUMN expires_at TIMESTAMPTZ;      -- NULL: until someone resolves it
CREATE INDEX risk_signals_expiry ON risk_signals (expires_at) WHERE status = 'open' AND expires_at IS NOT NULL;

CREATE TABLE sign_in_history (
  id          BIGSERIAL PRIMARY KEY,
  tenant_id   TEXT NOT NULL REFERENCES tenants(id),
  user_id     TEXT NOT NULL REFERENCES users(id),
  at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  country     TEXT,                    -- from the edge (DNB_GEO_HEADER); NULL without it
  new_browser BOOLEAN NOT NULL
);
CREATE INDEX sign_in_history_user ON sign_in_history (user_id, at DESC);
CREATE INDEX sign_in_history_at ON sign_in_history (at);

CREATE TABLE app_usage (
  tenant_id      TEXT NOT NULL REFERENCES tenants(id),
  user_id        TEXT NOT NULL REFERENCES users(id),
  application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  hour           TIMESTAMPTZ NOT NULL,             -- start of the hour, UTC
  requests       BIGINT NOT NULL DEFAULT 0,
  bytes          BIGINT NOT NULL DEFAULT 0,        -- from the app to the person
  PRIMARY KEY (user_id, application_id, hour)
);
CREATE INDEX app_usage_hour ON app_usage (hour);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['sign_in_history', 'app_usage'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I
      USING ((SELECT dnb_system()) OR tenant_id = (SELECT dnb_tenant()))
      WITH CHECK ((SELECT dnb_system()) OR tenant_id = (SELECT dnb_tenant()))$p$, t);
  END LOOP;
END $$;
GRANT SELECT, INSERT, UPDATE, DELETE ON sign_in_history, app_usage TO dnb_app;
GRANT USAGE ON SEQUENCE sign_in_history_id_seq TO dnb_app;
