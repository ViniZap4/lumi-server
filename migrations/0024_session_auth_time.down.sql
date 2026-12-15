-- 0024_session_auth_time.down.sql
ALTER TABLE sso_states DROP COLUMN IF EXISTS link_session_ref;
DROP TABLE IF EXISTS sso_pending_links;
ALTER TABLE device_codes DROP COLUMN IF EXISTS root_authenticated_at;
ALTER TABLE device_link_codes DROP COLUMN IF EXISTS root_authenticated_at;
ALTER TABLE sessions DROP COLUMN IF EXISTS root_authenticated_at;
