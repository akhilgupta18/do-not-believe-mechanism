-- Break-glass (emergency) admin accounts: sealed credentials that work when the identity provider is down.
-- They are user rows of kind 'break_glass' (reserved @break-glass.invalid addresses that no IdP or SCIM
-- sync can claim), excluded from normal user management, and usable ONLY through the emergency sign-in:
-- a session of such a user is valid only if it was created there (user_sessions.break_glass).
ALTER TABLE users ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'person' CHECK (kind IN ('person', 'break_glass'));
ALTER TABLE users ADD COLUMN IF NOT EXISTS break_glass_label TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS break_glass_sealed_at TIMESTAMPTZ;   -- credentials (re)generated
ALTER TABLE users ADD COLUMN IF NOT EXISTS break_glass_used_at TIMESTAMPTZ;     -- last emergency sign-in
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS break_glass BOOLEAN NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS users_break_glass ON users (tenant_id) WHERE kind = 'break_glass' AND deleted_at IS NULL;
-- Kind and the reserved domain always go together, whatever path creates or edits a user.
ALTER TABLE users ADD CONSTRAINT users_break_glass_email CHECK ((kind = 'break_glass') = (lower(email) LIKE '%@break-glass.invalid'));
