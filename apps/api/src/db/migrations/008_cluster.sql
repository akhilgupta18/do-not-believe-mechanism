-- 008: multi-replica control plane.
-- Live control-plane replicas and the internal URL other replicas use to reach them.
CREATE TABLE replicas (
  id            TEXT PRIMARY KEY,
  internal_url  TEXT NOT NULL,
  started_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Which replica a connector is currently attached to (long-poll channel and/or stream channel).
CREATE TABLE connector_presence (
  connector_id  TEXT NOT NULL,
  channel       TEXT NOT NULL CHECK (channel IN ('poll', 'stream')),
  group_id      TEXT NOT NULL,
  replica_id    TEXT NOT NULL,
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (connector_id, channel)
);
CREATE INDEX connector_presence_group ON connector_presence(group_id, channel);
-- Cluster-wide single-run leases for periodic jobs (e.g. audit anchoring).
CREATE TABLE job_leases (
  name        TEXT PRIMARY KEY,
  owner       TEXT NOT NULL,
  until       TIMESTAMPTZ NOT NULL
);
-- Per-destination delivery lease: only one replica streams to a SIEM sink at a time.
ALTER TABLE audit_sinks ADD COLUMN lease_owner TEXT;
ALTER TABLE audit_sinks ADD COLUMN lease_until TIMESTAMPTZ;
