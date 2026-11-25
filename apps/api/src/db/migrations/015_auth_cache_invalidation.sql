-- Authorization-cache invalidation: security-relevant changes NOTIFY every replica (channel
-- dnb_invalidate, payload = tenant id), which drops that tenant's cached sessions, user facts,
-- policies, settings, risk scores and decisions immediately. Only meaningful column changes fire
-- (no notification storm from heartbeats, last-seen or last-activity updates).
CREATE OR REPLACE FUNCTION dnb_notify_tenant() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE t text;
BEGIN
  IF TG_TABLE_NAME = 'tenants' THEN
    t := CASE WHEN TG_OP = 'DELETE' THEN OLD.id ELSE NEW.id END;
  ELSE
    t := CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant_id ELSE NEW.tenant_id END;
  END IF;
  PERFORM pg_notify('dnb_invalidate', COALESCE(t, ''));
  RETURN NULL;
END $$;

CREATE TRIGGER dnb_inval AFTER UPDATE OF status, deleted_at, email, display_name ON users FOR EACH ROW EXECUTE FUNCTION dnb_notify_tenant();
CREATE TRIGGER dnb_inval AFTER UPDATE OF revoked_at, state, auth_strength, expires_at OR DELETE ON user_sessions FOR EACH ROW EXECUTE FUNCTION dnb_notify_tenant();
CREATE TRIGGER dnb_inval AFTER UPDATE OF terminated_at, token_hash, expires_at OR DELETE ON access_sessions FOR EACH ROW EXECUTE FUNCTION dnb_notify_tenant();
CREATE TRIGGER dnb_inval AFTER INSERT OR UPDATE OR DELETE ON role_assignments FOR EACH ROW EXECUTE FUNCTION dnb_notify_tenant();
CREATE TRIGGER dnb_inval AFTER INSERT OR UPDATE OR DELETE ON group_memberships FOR EACH ROW EXECUTE FUNCTION dnb_notify_tenant();
CREATE TRIGGER dnb_inval AFTER UPDATE OF name, deleted_at OR DELETE ON groups FOR EACH ROW EXECUTE FUNCTION dnb_notify_tenant();
CREATE TRIGGER dnb_inval AFTER UPDATE ON tenants FOR EACH ROW EXECUTE FUNCTION dnb_notify_tenant();
CREATE TRIGGER dnb_inval AFTER INSERT OR UPDATE OR DELETE ON policies FOR EACH ROW EXECUTE FUNCTION dnb_notify_tenant();
CREATE TRIGGER dnb_inval AFTER INSERT OR UPDATE OR DELETE ON policy_bindings FOR EACH ROW EXECUTE FUNCTION dnb_notify_tenant();
CREATE TRIGGER dnb_inval AFTER INSERT OR UPDATE OR DELETE ON risk_signals FOR EACH ROW EXECUTE FUNCTION dnb_notify_tenant();
CREATE TRIGGER dnb_inval_del AFTER DELETE ON devices FOR EACH ROW EXECUTE FUNCTION dnb_notify_tenant();
CREATE TRIGGER dnb_inval AFTER UPDATE ON devices FOR EACH ROW
  WHEN (OLD.posture_status IS DISTINCT FROM NEW.posture_status OR OLD.managed IS DISTINCT FROM NEW.managed OR OLD.deleted_at IS DISTINCT FROM NEW.deleted_at
     OR OLD.token_hash IS DISTINCT FROM NEW.token_hash OR OLD.browser_token_hash IS DISTINCT FROM NEW.browser_token_hash OR OLD.cert_fingerprint IS DISTINCT FROM NEW.cert_fingerprint
     OR OLD.disk_encrypted IS DISTINCT FROM NEW.disk_encrypted OR OLD.edr_running IS DISTINCT FROM NEW.edr_running OR OLD.firewall_enabled IS DISTINCT FROM NEW.firewall_enabled
     OR OLD.os_version IS DISTINCT FROM NEW.os_version OR OLD.mdm_compliant IS DISTINCT FROM NEW.mdm_compliant OR OLD.user_id IS DISTINCT FROM NEW.user_id)
  EXECUTE FUNCTION dnb_notify_tenant();
CREATE TRIGGER dnb_inval_del AFTER DELETE ON applications FOR EACH ROW EXECUTE FUNCTION dnb_notify_tenant();
CREATE TRIGGER dnb_inval AFTER UPDATE ON applications FOR EACH ROW
  WHEN (OLD.status IS DISTINCT FROM NEW.status OR OLD.deleted_at IS DISTINCT FROM NEW.deleted_at OR OLD.public_alias IS DISTINCT FROM NEW.public_alias
     OR OLD.internal_host IS DISTINCT FROM NEW.internal_host OR OLD.internal_port IS DISTINCT FROM NEW.internal_port OR OLD.connector_group_id IS DISTINCT FROM NEW.connector_group_id
     OR OLD.sensitivity IS DISTINCT FROM NEW.sensitivity OR OLD.app_type IS DISTINCT FROM NEW.app_type OR OLD.protocol IS DISTINCT FROM NEW.protocol
     OR OLD.signing_secret_enc IS DISTINCT FROM NEW.signing_secret_enc OR OLD.owner_user_id IS DISTINCT FROM NEW.owner_user_id)
  EXECUTE FUNCTION dnb_notify_tenant();
-- Connector availability (status flips only; heartbeats rewrite the same status and don't fire).
CREATE TRIGGER dnb_inval AFTER UPDATE ON connectors FOR EACH ROW
  WHEN (OLD.status IS DISTINCT FROM NEW.status OR OLD.deleted_at IS DISTINCT FROM NEW.deleted_at OR OLD.connector_group_id IS DISTINCT FROM NEW.connector_group_id)
  EXECUTE FUNCTION dnb_notify_tenant();
CREATE TRIGGER dnb_inval_ins AFTER INSERT OR DELETE ON connectors FOR EACH ROW EXECUTE FUNCTION dnb_notify_tenant();
GRANT EXECUTE ON FUNCTION dnb_notify_tenant() TO dnb_app;
