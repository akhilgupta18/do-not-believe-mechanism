-- The session sweep runs every 30 s on every replica and the housekeeping job hourly: without these, each run
-- reads tables that grow with every app launch and every device check-in from end to end.
CREATE INDEX IF NOT EXISTS access_sessions_live ON access_sessions (expires_at) WHERE terminated_at IS NULL;
CREATE INDEX IF NOT EXISTS device_posture_checks_created ON device_posture_checks (created_at);
CREATE INDEX IF NOT EXISTS agent_tokens_expires ON agent_tokens (expires_at);
