-- The installation's own audit log: what the operator does, and refused requests that belong to no organization. The same
-- append-only, hash-chained table, under a name no organization can have (their ids start with tnt_).

ALTER TABLE audit_sinks ADD COLUMN log TEXT NOT NULL DEFAULT 'organization' CHECK (log IN ('organization', 'installation'));
