-- Guests: people of other companies. Someone here vouches for them, and their account ends by itself.

ALTER TABLE users
  ADD COLUMN guest BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN guest_company TEXT,
  ADD COLUMN guest_sponsor_id TEXT REFERENCES users(id),
  ADD COLUMN guest_confirmed_at TIMESTAMPTZ,                     -- the sponsor said they know this person; no sign-in before
  ADD COLUMN guest_expires_at TIMESTAMPTZ,
  ADD COLUMN guest_restricted BOOLEAN NOT NULL DEFAULT true,     -- isolated: look only, no downloads, no device needed
  ADD COLUMN guest_reminded_at TIMESTAMPTZ,
  ADD CONSTRAINT users_guest CHECK (NOT guest OR (kind = 'person' AND guest_sponsor_id IS NOT NULL AND guest_expires_at IS NOT NULL AND password_hash IS NULL));
CREATE INDEX users_guests ON users (guest_expires_at) WHERE guest AND deleted_at IS NULL;
CREATE TRIGGER dnb_inval_guest AFTER UPDATE OF guest_expires_at, guest_restricted, guest_confirmed_at ON users FOR EACH ROW EXECUTE FUNCTION dnb_notify_tenant();

-- A partner's identity provider signs in invited guests only, and guests sign in with no other.
ALTER TABLE identity_providers ADD COLUMN for_guests BOOLEAN NOT NULL DEFAULT false;
