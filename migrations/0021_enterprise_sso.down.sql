-- 0021_enterprise_sso.down.sql
DROP INDEX IF EXISTS users_email_active_uniq;
ALTER TABLE users
  DROP COLUMN IF EXISTS scim_external_id,
  DROP COLUMN IF EXISTS password_set,
  DROP COLUMN IF EXISTS email_verified_at,
  DROP COLUMN IF EXISTS email;

ALTER TABLE admin_tokens DROP COLUMN IF EXISTS auth_method;

DROP INDEX IF EXISTS sessions_root_auth_idx;
ALTER TABLE sessions
  DROP COLUMN IF EXISTS root_expires_at,
  DROP COLUMN IF EXISTS parent_ref,
  DROP COLUMN IF EXISTS root_auth_method,
  DROP COLUMN IF EXISTS auth_method;

DELETE FROM device_link_codes WHERE kind = 'sso' OR issuer_token_hash IS NULL;
ALTER TABLE device_link_codes DROP CONSTRAINT IF EXISTS device_link_codes_kind_issuer;
ALTER TABLE device_link_codes
  DROP COLUMN IF EXISTS root_expires_at,
  DROP COLUMN IF EXISTS root_auth_method,
  DROP COLUMN IF EXISTS kind,
  ALTER COLUMN issuer_token_hash SET NOT NULL;

DROP TABLE IF EXISTS device_codes;
DROP TABLE IF EXISTS sso_link_tickets;
DROP TABLE IF EXISTS sso_states;
DROP TABLE IF EXISTS group_mappings;
DROP TABLE IF EXISTS external_identities;
DROP TABLE IF EXISTS identity_providers;
DROP TABLE IF EXISTS server_settings;
