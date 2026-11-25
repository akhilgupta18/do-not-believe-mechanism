-- Browser ↔ device binding is completed by a single-use claim link that the AGENT opens in the default
-- browser of the machine it runs on (not by whichever browser requested the enrollment code).
ALTER TABLE device_enrollments ADD COLUMN claim_token_hash TEXT UNIQUE;
