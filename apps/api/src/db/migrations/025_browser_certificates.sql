-- Browsers have a key and a certificate of their own, not a copy of the agent's: [{"fp": SHA-256 of the certificate, "until": when it
-- stops counting}]. More than one: after a renewal the earlier one counts for another week.
ALTER TABLE devices ADD COLUMN browser_certs jsonb NOT NULL DEFAULT '[]'::jsonb;
-- The gateway keeps device rows for some seconds (services/authCache.ts): a new certificate counts at once.
CREATE TRIGGER dnb_inval_browser_certs AFTER UPDATE ON devices FOR EACH ROW WHEN (OLD.browser_certs IS DISTINCT FROM NEW.browser_certs) EXECUTE FUNCTION dnb_notify_tenant();
