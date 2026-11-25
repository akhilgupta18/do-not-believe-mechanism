-- Cluster-wide rate-limit counters (fixed one-minute windows). Replicas count locally and add their
-- deltas here once per second (one batched upsert per replica, not one write per request).
CREATE TABLE rate_counters (
  key          TEXT NOT NULL,
  window_start TIMESTAMPTZ NOT NULL,
  count        INTEGER NOT NULL,
  PRIMARY KEY (key, window_start)
);
GRANT ALL ON rate_counters TO dnb_app;
