-- Watch a recorded session while it runs, end it, and (per app) let it start only when somebody else watches.

ALTER TABLE app_sign_in ADD COLUMN watch BOOLEAN NOT NULL DEFAULT false, ADD CONSTRAINT app_sign_in_watch CHECK (record OR NOT watch);      -- there is nothing to watch without a recording
ALTER TABLE session_recordings
  ADD COLUMN watch_needed BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN watched_by TEXT REFERENCES users(id),        -- who let it start
  ADD COLUMN watched_at TIMESTAMPTZ,
  ADD COLUMN watch_seen_at TIMESTAMPTZ;                   -- they were still looking
