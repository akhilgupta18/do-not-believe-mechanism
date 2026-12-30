-- An app can ask for a passkey at the moment it is opened: a stolen browser session alone then opens nothing.

ALTER TABLE applications ADD COLUMN confirm_sessions BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE webauthn_challenges ADD COLUMN application_id TEXT REFERENCES applications(id) ON DELETE CASCADE;
ALTER TABLE webauthn_challenges DROP CONSTRAINT webauthn_challenges_purpose_check;
ALTER TABLE webauthn_challenges ADD CONSTRAINT webauthn_challenges_purpose_check CHECK (purpose IN ('register', 'authenticate') OR (purpose = 'confirm' AND application_id IS NOT NULL AND user_id IS NOT NULL AND session_id IS NOT NULL));
