-- 0015_ai_policy.down.sql
DROP TABLE IF EXISTS ai_consents;
ALTER TABLE vaults DROP COLUMN IF EXISTS ai_policy_set_at;
ALTER TABLE vaults DROP COLUMN IF EXISTS ai_policy_set_by;
ALTER TABLE vaults DROP COLUMN IF EXISTS ai_policy;
