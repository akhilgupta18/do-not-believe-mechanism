-- Addresses of a web app where its single sign-on answer arrives as a form post from the provider's site (SAML, OIDC form_post).
-- Every other write from another site stays refused.
ALTER TABLE applications ADD COLUMN sign_in_paths TEXT[] NOT NULL DEFAULT '{}';
CREATE TRIGGER dnb_inval_sign_in AFTER UPDATE ON applications FOR EACH ROW WHEN (OLD.sign_in_paths IS DISTINCT FROM NEW.sign_in_paths) EXECUTE FUNCTION dnb_notify_tenant();
