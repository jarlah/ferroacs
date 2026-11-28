-- Staged rollout admission (ADR-0008): the scheduler maintains the current stage's limit,
-- so admission is a single conditional UPDATE.
ALTER TABLE jobs ADD COLUMN stage_limit BIGINT;
CREATE INDEX devices_cpe_username ON devices (cpe_username) WHERE cpe_username IS NOT NULL;
