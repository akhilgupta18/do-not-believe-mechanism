-- Per-app emergency mode: when a dependency fails (EDR or MDM down, so device posture can't be trusted; or the
-- identity provider down, so people sign in with break-glass accounts), an admin switches an app that was
-- marked eligible in advance into emergency mode for a limited time. Device requirements then relax to
-- "registered device" and break-glass sessions may open it. Every change is audited; it ends by itself.
ALTER TABLE applications ADD COLUMN IF NOT EXISTS emergency_eligible BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE applications ADD COLUMN IF NOT EXISTS emergency_until TIMESTAMPTZ;
ALTER TABLE applications ADD COLUMN IF NOT EXISTS emergency_reason TEXT;
ALTER TABLE applications ADD COLUMN IF NOT EXISTS emergency_started_at TIMESTAMPTZ;
ALTER TABLE applications ADD COLUMN IF NOT EXISTS emergency_started_by TEXT;
-- Only an eligible app can be in emergency mode, and never for longer than 4 hours at a time.
ALTER TABLE applications ADD CONSTRAINT applications_emergency_eligible CHECK (emergency_until IS NULL OR emergency_eligible);
ALTER TABLE applications ADD CONSTRAINT applications_emergency_window CHECK (emergency_until IS NULL OR (emergency_started_at IS NOT NULL AND emergency_until <= emergency_started_at + interval '4 hours 1 minute'));
CREATE INDEX IF NOT EXISTS applications_emergency ON applications (emergency_until) WHERE emergency_until IS NOT NULL;

-- Cached app rows must drop when emergency mode starts or ends (015's trigger lists the columns it watches).
DROP TRIGGER IF EXISTS dnb_inval ON applications;
CREATE TRIGGER dnb_inval AFTER UPDATE ON applications FOR EACH ROW
  WHEN (OLD.status IS DISTINCT FROM NEW.status OR OLD.deleted_at IS DISTINCT FROM NEW.deleted_at OR OLD.public_alias IS DISTINCT FROM NEW.public_alias
     OR OLD.internal_host IS DISTINCT FROM NEW.internal_host OR OLD.internal_port IS DISTINCT FROM NEW.internal_port OR OLD.connector_group_id IS DISTINCT FROM NEW.connector_group_id
     OR OLD.sensitivity IS DISTINCT FROM NEW.sensitivity OR OLD.app_type IS DISTINCT FROM NEW.app_type OR OLD.protocol IS DISTINCT FROM NEW.protocol
     OR OLD.signing_secret_enc IS DISTINCT FROM NEW.signing_secret_enc OR OLD.owner_user_id IS DISTINCT FROM NEW.owner_user_id
     OR OLD.emergency_eligible IS DISTINCT FROM NEW.emergency_eligible OR OLD.emergency_until IS DISTINCT FROM NEW.emergency_until)
  EXECUTE FUNCTION dnb_notify_tenant();
