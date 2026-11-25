-- 002: security hardening from the 2026-11-24 code review.

-- MFA brute-force protection: per-session failure counter and TOTP replay protection.
ALTER TABLE user_sessions ADD COLUMN mfa_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN mfa_last_step BIGINT;

-- Per-app origins: access sessions carry their own app-origin credential, obtained through a
-- one-time launch code (never the long-lived token in a URL).
ALTER TABLE access_sessions ADD COLUMN token_hash TEXT UNIQUE;
ALTER TABLE access_sessions ADD COLUMN launch_code_hash TEXT UNIQUE;
ALTER TABLE access_sessions ADD COLUMN launch_code_expires_at TIMESTAMPTZ;

-- Enrollment tokens can register a bounded number of connectors (HA replicas) within their TTL.
ALTER TABLE connector_groups ADD COLUMN enroll_token_uses_left INTEGER NOT NULL DEFAULT 0;
UPDATE connector_groups SET enroll_token_uses_left = 1 WHERE enroll_token_hash IS NOT NULL;

-- App aliases become hostnames (<alias>.<apps domain>), so they must be globally unique.
DROP INDEX applications_tenant_alias;
CREATE UNIQUE INDEX applications_alias ON applications(lower(public_alias)) WHERE deleted_at IS NULL;
