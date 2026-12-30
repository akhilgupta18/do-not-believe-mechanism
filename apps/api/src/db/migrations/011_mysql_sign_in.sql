-- DNB signs in to MySQL and MariaDB as well.
ALTER TABLE app_sign_in DROP CONSTRAINT app_sign_in_kind_check, ADD CONSTRAINT app_sign_in_kind_check CHECK (kind IN ('ssh', 'postgres', 'mysql'));
ALTER TABLE session_recordings DROP CONSTRAINT session_recordings_kind_check, ADD CONSTRAINT session_recordings_kind_check CHECK (kind IN ('ssh', 'postgres', 'mysql'));
