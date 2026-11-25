-- 006: stream audit events to external SIEM / log destinations.
CREATE TABLE audit_sinks (
  id                TEXT PRIMARY KEY,
  tenant_id         TEXT NOT NULL REFERENCES tenants(id),
  name              TEXT NOT NULL,
  url               TEXT NOT NULL,
  format            TEXT NOT NULL CHECK (format IN ('json', 'ndjson', 'splunk_hec')),
  auth_header_enc   TEXT,              -- optional "Header-Name: value" (e.g. Splunk/Datadog token), encrypted
  signing_secret_enc TEXT NOT NULL,    -- HMAC key for X-DNB-Signature, encrypted
  enabled           BOOLEAN NOT NULL DEFAULT true,
  cursor_seq        BIGINT NOT NULL DEFAULT 0,   -- last delivered audit_events.seq (at-least-once, ordered)
  failures          INTEGER NOT NULL DEFAULT 0,
  next_attempt_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_delivery_at  TIMESTAMPTZ,
  last_error        TEXT,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  deleted_at        TIMESTAMPTZ
);
CREATE INDEX audit_sinks_due ON audit_sinks(next_attempt_at) WHERE enabled AND deleted_at IS NULL;
