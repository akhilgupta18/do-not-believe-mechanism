-- Device management that DNB asks itself (Intune, Jamf Pro), as it already asks endpoint protection.
ALTER TABLE signal_integrations DROP CONSTRAINT signal_integrations_provider_check;
ALTER TABLE signal_integrations ADD CONSTRAINT signal_integrations_provider_check CHECK (provider IN ('webhook', 'crowdstrike', 'defender', 'intune', 'jamf'));   -- region: Intune: the Entra tenant; Jamf: the server

-- What device management says about a computer; NULL: it says nothing about that.
ALTER TABLE edr_hosts ADD COLUMN managed    BOOLEAN;
ALTER TABLE edr_hosts ADD COLUMN compliant  BOOLEAN;
ALTER TABLE edr_hosts ADD COLUMN encrypted  BOOLEAN;
ALTER TABLE edr_hosts ADD COLUMN os_version TEXT;

-- Which computer there is which device here, confirmed by an administrator. Next to endpoint protection's: a device can have both.
ALTER TABLE devices ADD COLUMN mdm_host_id TEXT;
CREATE UNIQUE INDEX devices_mdm_host ON devices (mdm_integration_id, mdm_host_id) WHERE mdm_host_id IS NOT NULL AND deleted_at IS NULL;
