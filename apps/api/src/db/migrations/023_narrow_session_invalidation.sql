-- Review 5: access_sessions changes invalidated the WHOLE tenant's authorization cache on every app
-- launch (token_hash NULL → value) and on every expiry sweep, so in a busy tenant the cache was flushed
-- continuously. Only changes that can revoke something a replica may have cached still notify:
--   * a token that was set is replaced or cleared (rotation / revocation),
--   * a still-valid session is terminated (logout, admin, policy re-evaluation, user disabled, ...),
--   * its expiry moves, or the row is deleted.
-- Launch codes and nonces were never part of any cached value.
DROP TRIGGER IF EXISTS dnb_inval ON access_sessions;
CREATE TRIGGER dnb_inval AFTER UPDATE OF terminated_at, token_hash, expires_at ON access_sessions FOR EACH ROW
  WHEN ((OLD.token_hash IS NOT NULL AND OLD.token_hash IS DISTINCT FROM NEW.token_hash)
     OR (OLD.terminated_at IS NULL AND NEW.terminated_at IS NOT NULL AND NEW.expires_at > now())
     OR (OLD.expires_at IS DISTINCT FROM NEW.expires_at))
  EXECUTE FUNCTION dnb_notify_tenant();
CREATE TRIGGER dnb_inval_del AFTER DELETE ON access_sessions FOR EACH ROW EXECUTE FUNCTION dnb_notify_tenant();
