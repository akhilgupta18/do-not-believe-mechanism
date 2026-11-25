-- 007: device certificates (platform CA) and MDM/EDR signal integrations.
CREATE TABLE tenant_device_cas (
  tenant_id    TEXT PRIMARY KEY REFERENCES tenants(id),
  cert_pem     TEXT NOT NULL,
  key_enc      TEXT NOT NULL,          -- PKCS#8 private key, AES-256-GCM encrypted
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE devices ADD COLUMN cert_serial TEXT;
ALTER TABLE devices ADD COLUMN cert_not_after TIMESTAMPTZ;
ALTER TABLE devices ADD COLUMN cert_last_seen_at TIMESTAMPTZ;   -- last check-in that presented the bound certificate
ALTER TABLE devices ADD COLUMN serial_number TEXT;
ALTER TABLE devices ADD COLUMN hostname TEXT;
ALTER TABLE devices ADD COLUMN mdm_compliant BOOLEAN;           -- NULL = no MDM opinion
ALTER TABLE devices ADD COLUMN mdm_source TEXT;
ALTER TABLE devices ADD COLUMN mdm_updated_at TIMESTAMPTZ;
CREATE INDEX devices_serial ON devices(tenant_id, lower(serial_number)) WHERE deleted_at IS NULL;

CREATE TABLE signal_integrations (
  id             TEXT PRIMARY KEY,
  tenant_id      TEXT NOT NULL REFERENCES tenants(id),
  name           TEXT NOT NULL,
  kind           TEXT NOT NULL CHECK (kind IN ('mdm', 'edr', 'generic')),
  secret_enc     TEXT NOT NULL,         -- HMAC key for X-DNB-Signature on incoming webhooks
  enabled        BOOLEAN NOT NULL DEFAULT true,
  last_event_at  TIMESTAMPTZ,
  events_total   INTEGER NOT NULL DEFAULT 0,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  deleted_at     TIMESTAMPTZ
);

-- Before 007, registration stored a non-certificate placeholder in cert_fingerprint; clear it so it is
-- never mistaken for a bound certificate.
UPDATE devices SET cert_fingerprint = NULL WHERE cert_fingerprint LIKE 'placeholder:%';
