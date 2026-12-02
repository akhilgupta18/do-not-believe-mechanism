-- Alerts to Slack and Microsoft Teams channels (next to the one email channel per organization).
ALTER TABLE alert_channels ADD COLUMN IF NOT EXISTS name TEXT NOT NULL DEFAULT 'Email';
ALTER TABLE alert_channels ADD COLUMN IF NOT EXISTS webhook_host TEXT;      -- shown in the console
ALTER TABLE alert_channels ADD COLUMN IF NOT EXISTS webhook_url_enc TEXT;   -- the URL is a credential: whoever has it can post
ALTER TABLE alert_channels DROP CONSTRAINT IF EXISTS alert_channels_kind_check;
ALTER TABLE alert_channels ADD CONSTRAINT alert_channels_kind_check CHECK (kind IN ('email', 'slack', 'teams'));
ALTER TABLE alert_channels ADD CONSTRAINT alert_channels_webhook CHECK ((kind = 'email') = (webhook_url_enc IS NULL));
CREATE INDEX IF NOT EXISTS alert_channels_tenant ON alert_channels (tenant_id);
-- New kind of alert: policy requests waiting for approval.
UPDATE alert_channels SET categories = array_append(categories, 'requests') WHERE NOT ('requests' = ANY(categories));
