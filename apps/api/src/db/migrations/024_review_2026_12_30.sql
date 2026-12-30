-- A code for a new computer belongs to the sign-in it was asked for in: once that is ended (signed out everywhere, disabled, new
-- password), a code somebody else got in a stolen session must not enroll their computer any more.
ALTER TABLE device_enrollments ADD COLUMN user_session_id text;

-- Recovering a lost second factor needs a sign-in that began with the DNB password, not one of a provider.
ALTER TABLE user_sessions ADD COLUMN by_password boolean NOT NULL DEFAULT false;
