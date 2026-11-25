-- First authenticator enrollment needs proof beyond the password (threat model R16):
--  * the session created by accepting the invitation may enroll for a short window, or
--  * an administrator-issued one-time setup link (hashed here), or
--  * an existing recent MFA / passkey sign-in.
ALTER TABLE user_sessions ADD COLUMN mfa_setup_until TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN mfa_setup_token_hash TEXT;
ALTER TABLE users ADD COLUMN mfa_setup_expires_at TIMESTAMPTZ;
CREATE UNIQUE INDEX users_mfa_setup_token ON users (mfa_setup_token_hash) WHERE mfa_setup_token_hash IS NOT NULL;
