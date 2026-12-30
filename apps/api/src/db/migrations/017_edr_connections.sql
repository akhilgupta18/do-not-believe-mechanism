-- Endpoint protection that DNB asks itself (CrowdStrike Falcon, Microsoft Defender), next to the signed webhook that others call.

ALTER TABLE signal_integrations ADD COLUMN provider TEXT NOT NULL DEFAULT 'webhook' CHECK (provider IN ('webhook', 'crowdstrike', 'defender'));
ALTER TABLE signal_integrations ADD COLUMN region TEXT;               -- CrowdStrike: the cloud; Defender: the Entra tenant
ALTER TABLE signal_integrations ADD COLUMN client_id TEXT;            -- its secret is in secret_enc
ALTER TABLE signal_integrations ADD COLUMN alerts_until TIMESTAMPTZ;  -- alerts changed up to here have been read
ALTER TABLE signal_integrations ADD COLUMN hosts_at TIMESTAMPTZ;      -- the list of computers was read
ALTER TABLE signal_integrations ADD COLUMN next_sync_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE signal_integrations ADD COLUMN failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE signal_integrations ADD COLUMN last_error TEXT;

-- The computers the vendor knows. Which of them is which device of ours is confirmed by an administrator (devices.edr_host_id):
-- what a computer says about itself, its name or serial number, only leads to a suggestion.
CREATE TABLE edr_hosts (
  integration_id TEXT NOT NULL REFERENCES signal_integrations(id) ON DELETE CASCADE,
  tenant_id      TEXT NOT NULL REFERENCES tenants(id),
  host_id        TEXT NOT NULL,
  hostname       TEXT,
  serial_number  TEXT,
  platform       TEXT,
  last_seen_at   TIMESTAMPTZ,
  state          TEXT NOT NULL CHECK (state IN ('running', 'off', 'contained')),
  seen_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (integration_id, host_id)
);
ALTER TABLE edr_hosts ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON edr_hosts
  USING ((SELECT dnb_system()) OR tenant_id = (SELECT dnb_tenant()))
  WITH CHECK ((SELECT dnb_system()) OR tenant_id = (SELECT dnb_tenant()));
GRANT SELECT, INSERT, UPDATE, DELETE ON edr_hosts TO dnb_app;

ALTER TABLE devices ADD COLUMN edr_host_id TEXT;
CREATE UNIQUE INDEX devices_edr_host ON devices (edr_integration_id, edr_host_id) WHERE edr_host_id IS NOT NULL AND deleted_at IS NULL;

-- The vendor's own number of an alert: the same alert is one signal, and ends when it is closed there.
ALTER TABLE risk_signals ADD COLUMN integration_id TEXT;
ALTER TABLE risk_signals ADD COLUMN external_id TEXT;
ALTER TABLE risk_signals ADD COLUMN edr_host TEXT;                -- the vendor's computer, so that linking it later finds the signal
CREATE UNIQUE INDEX risk_signals_external ON risk_signals (integration_id, external_id) WHERE external_id IS NOT NULL;
