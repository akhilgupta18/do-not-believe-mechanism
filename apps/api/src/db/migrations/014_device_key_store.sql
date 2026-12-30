-- Where the device agent says it keeps its key. "tpm": every call of that agent has to prove the key, also without an ingress that asks for certificates.

ALTER TABLE devices ADD COLUMN key_store TEXT NOT NULL DEFAULT 'file' CHECK (key_store IN ('file', 'tpm'));
