-- Which country an address belongs to, looked up by DNB itself (DNB_GEO_DB): the file, once for all replicas, so that a
-- restart without the internet still knows it. No organization's data.
CREATE TABLE country_file (
  only_one   BOOLEAN PRIMARY KEY DEFAULT true CHECK (only_one),
  source     TEXT NOT NULL,                          -- the address it was fetched from
  content    BYTEA,                                  -- gzip; NULL: not fetched yet
  sha256     TEXT,
  built_at   TIMESTAMPTZ,                            -- as the file says
  checked_at TIMESTAMPTZ NOT NULL DEFAULT 'epoch',
  error      TEXT
);
ALTER TABLE country_file ENABLE ROW LEVEL SECURITY;
CREATE POLICY system_only ON country_file USING ((SELECT dnb_system())) WITH CHECK ((SELECT dnb_system()));
GRANT SELECT, INSERT, UPDATE, DELETE ON country_file TO dnb_app;
