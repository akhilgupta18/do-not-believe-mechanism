-- Mail through Microsoft 365 and Google Workspace without a mailbox password: DNB signs in as an app of the customer's own (OAuth).
ALTER TABLE email_settings ADD COLUMN auth TEXT NOT NULL DEFAULT 'password' CHECK (auth IN ('password', 'microsoft', 'google'));
ALTER TABLE email_settings ADD COLUMN oauth_tenant TEXT;              -- Microsoft: the Entra tenant
ALTER TABLE email_settings ADD COLUMN oauth_client TEXT;              -- Microsoft: the application; Google: the service account. Its secret or key is in password_enc
ALTER TABLE email_settings ADD CONSTRAINT email_settings_oauth CHECK (auth = 'password' OR (username IS NOT NULL AND password_enc IS NOT NULL AND oauth_client IS NOT NULL AND (auth <> 'microsoft' OR oauth_tenant IS NOT NULL)));
