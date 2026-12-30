-- DNB signs in to Kubernetes clusters for people. secret_enc: the token of the service account that may impersonate them.
ALTER TABLE app_sign_in DROP CONSTRAINT app_sign_in_kind_check, ADD CONSTRAINT app_sign_in_kind_check CHECK (kind IN ('ssh', 'postgres', 'mysql', 'kubernetes'));
ALTER TABLE session_recordings DROP CONSTRAINT session_recordings_kind_check, ADD CONSTRAINT session_recordings_kind_check CHECK (kind IN ('ssh', 'postgres', 'mysql', 'kubernetes'));
