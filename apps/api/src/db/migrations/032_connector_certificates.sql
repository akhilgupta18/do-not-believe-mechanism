-- Connector client certificates (mTLS through the ingress, like device agents) and rotating secrets.
-- Renewal replaces both the certificate and the secret; the previous ones stay usable for a short
-- grace period, so a connector that lost the renewal response can retry instead of locking itself out.
ALTER TABLE connectors ADD COLUMN IF NOT EXISTS cert_fingerprint TEXT;
ALTER TABLE connectors ADD COLUMN IF NOT EXISTS cert_serial TEXT;
ALTER TABLE connectors ADD COLUMN IF NOT EXISTS cert_not_after TIMESTAMPTZ;
ALTER TABLE connectors ADD COLUMN IF NOT EXISTS prev_cert_fingerprint TEXT;
ALTER TABLE connectors ADD COLUMN IF NOT EXISTS prev_secret_hash TEXT;
ALTER TABLE connectors ADD COLUMN IF NOT EXISTS prev_valid_until TIMESTAMPTZ;
ALTER TABLE connectors ADD COLUMN IF NOT EXISTS credential_rotated_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS connectors_prev_secret ON connectors (prev_secret_hash) WHERE prev_secret_hash IS NOT NULL;
