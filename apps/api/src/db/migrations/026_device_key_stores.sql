-- Windows itself and the Mac's Secure Enclave can keep a device's key, too.

ALTER TABLE devices DROP CONSTRAINT devices_key_store_check;
ALTER TABLE devices ADD CONSTRAINT devices_key_store_check CHECK (key_store IN ('file', 'tpm', 'windows', 'secure-enclave'));
