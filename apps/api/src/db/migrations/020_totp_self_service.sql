-- Self-service authenticator-app (TOTP) enrollment: the new secret is held encrypted and pending until
-- the user proves it with a valid code (10-minute window, 5 attempts).
ALTER TABLE users ADD COLUMN mfa_pending_secret_enc TEXT;
ALTER TABLE users ADD COLUMN mfa_pending_expires_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN mfa_pending_attempts INTEGER NOT NULL DEFAULT 0;
