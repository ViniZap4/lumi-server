-- 0022_enterprise_mfa.down.sql
-- Enrolment-only sessions must not survive as full sessions once the
-- column that restricts them is gone.
DELETE FROM sessions WHERE restricted IS NOT NULL;
DROP TABLE IF EXISTS account_notices;
ALTER TABLE admin_tokens DROP COLUMN IF EXISTS step_up_at;
ALTER TABLE sessions
  DROP COLUMN IF EXISTS step_up_at,
  DROP COLUMN IF EXISTS restricted;
DROP TABLE IF EXISTS recovery_codes;
DROP TABLE IF EXISTS mfa_factors;
