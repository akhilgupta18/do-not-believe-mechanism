-- Access reviews: who still needs which app? Owners answer for their apps; what nobody confirms by the deadline is removed.

CREATE TABLE access_reviews (
  id          TEXT PRIMARY KEY,
  tenant_id   TEXT NOT NULL REFERENCES tenants(id),
  name        TEXT NOT NULL,
  unanswered  TEXT NOT NULL CHECK (unanswered IN ('remove', 'keep')),      -- what the deadline does with what nobody answered
  status      TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closed')),
  created_by  TEXT REFERENCES users(id),                                   -- NULL: started by the schedule
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  due_at      TIMESTAMPTZ NOT NULL,
  reminded_at TIMESTAMPTZ,
  closed_at   TIMESTAMPTZ,
  closed_by   TEXT REFERENCES users(id)
);
CREATE INDEX access_reviews_list ON access_reviews (tenant_id, created_at DESC);
CREATE INDEX access_reviews_due ON access_reviews (due_at) WHERE status = 'open';

-- One person and one app. Names are kept as they were: this is evidence.
CREATE TABLE access_review_items (
  id             TEXT PRIMARY KEY,
  tenant_id      TEXT NOT NULL REFERENCES tenants(id),
  review_id      TEXT NOT NULL REFERENCES access_reviews(id) ON DELETE CASCADE,
  application_id TEXT NOT NULL REFERENCES applications(id),
  app_name       TEXT NOT NULL,
  user_id        TEXT NOT NULL REFERENCES users(id),
  user_email     TEXT NOT NULL,
  user_name      TEXT NOT NULL,
  via            TEXT[] NOT NULL,             -- names of the policies that give the access
  last_used_at   TIMESTAMPTZ,
  reviewer_id    TEXT REFERENCES users(id),   -- the app's owner; NULL: any security admin
  decision       TEXT CHECK (decision IN ('keep', 'remove')),
  decided_by     TEXT REFERENCES users(id),
  decided_at     TIMESTAMPTZ,
  note           TEXT,
  outcome        TEXT CHECK (outcome IN ('kept', 'removed', 'removed_unanswered', 'kept_unanswered', 'gone')),   -- set when the review closes
  UNIQUE (review_id, application_id, user_id)
);
CREATE INDEX access_review_items_reviewer ON access_review_items (reviewer_id) WHERE decision IS NULL;

-- Standing access that was taken away. Policies and groups stay as they are; for this person and app their grants no longer
-- count, until an administrator gives the access back. Temporary access can still be asked for.
CREATE TABLE access_removals (
  id             TEXT PRIMARY KEY,
  tenant_id      TEXT NOT NULL REFERENCES tenants(id),
  user_id        TEXT NOT NULL REFERENCES users(id),
  application_id TEXT NOT NULL REFERENCES applications(id),
  review_id      TEXT REFERENCES access_reviews(id) ON DELETE SET NULL,
  removed_by     TEXT REFERENCES users(id),   -- NULL: the deadline
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (user_id, application_id)
);
CREATE INDEX access_removals_tenant ON access_removals (tenant_id, application_id);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['access_reviews', 'access_review_items', 'access_removals'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I
      USING ((SELECT dnb_system()) OR tenant_id = (SELECT dnb_tenant()))
      WITH CHECK ((SELECT dnb_system()) OR tenant_id = (SELECT dnb_tenant()))$p$, t);
  END LOOP;
END $$;
GRANT SELECT, INSERT, UPDATE, DELETE ON access_reviews, access_review_items, access_removals TO dnb_app;
CREATE TRIGGER dnb_inval AFTER INSERT OR UPDATE OR DELETE ON access_removals FOR EACH ROW EXECUTE FUNCTION dnb_notify_tenant();
