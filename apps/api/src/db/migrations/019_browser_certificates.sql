-- Browser ↔ device proof: browsers present the device certificate on app origins (mTLS at the
-- ingress). After a renewal the previous certificate stays valid for browsers for a grace period,
-- so a key-store update can follow; revocation clears both.
ALTER TABLE devices ADD COLUMN prev_cert_fingerprint TEXT;
ALTER TABLE devices ADD COLUMN prev_cert_valid_until TIMESTAMPTZ;
