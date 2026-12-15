-- 0025_sso_mfa.down.sql — reverses 0025_sso_mfa.up.sql. Restricted
-- handoff codes (60 s) are dropped rather than widened into full ones.
DELETE FROM device_link_codes WHERE restricted IS NOT NULL;
ALTER TABLE device_link_codes DROP COLUMN restricted;
