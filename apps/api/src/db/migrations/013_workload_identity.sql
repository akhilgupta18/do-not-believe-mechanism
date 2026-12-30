-- Services without a stored secret: a credential is either a client secret, or a rule whose tokens are trusted instead
-- ({ issuer, subject?, claims, keys? }): what a CI system or a Kubernetes cluster signs for the job or program itself.
ALTER TABLE agent_credentials ALTER COLUMN secret_hash DROP NOT NULL, ADD COLUMN trust JSONB,
  ADD CONSTRAINT agent_credentials_one_kind CHECK ((secret_hash IS NULL) <> (trust IS NULL));
