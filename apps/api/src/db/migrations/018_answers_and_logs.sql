-- A security admin's answer in an access review is final for the app's owner, whoever owns the app by then.
ALTER TABLE access_review_items ADD COLUMN decided_final BOOLEAN NOT NULL DEFAULT false;
-- Lines of the request log are written and, when they are old enough, deleted. Nothing changes them.
REVOKE UPDATE ON request_log FROM dnb_app;
-- An agent's session: for whom it acts. That person can't be the one who watches it.
ALTER TABLE session_recordings ADD COLUMN acts_for TEXT;
-- Wrong current passwords while changing the password: a handful ends the sign-in.
ALTER TABLE user_sessions ADD COLUMN wrong_passwords INT NOT NULL DEFAULT 0;
-- An agent that does something unusual: when it was last reported, and how many of the hour's requests that was about.
ALTER TABLE agents ADD COLUMN unusual_at TIMESTAMPTZ;
ALTER TABLE agent_usage ADD COLUMN told BIGINT NOT NULL DEFAULT 0;
