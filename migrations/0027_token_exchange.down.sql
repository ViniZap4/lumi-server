-- 0027_token_exchange.down.sql — reverses 0027_token_exchange.up.sql.
-- Exchange sessions end; stable subjects are dropped (the next SSO login
-- after a re-apply records them again).
DELETE FROM sessions WHERE client = 'exchange';
DROP INDEX IF EXISTS sessions_exchange_client_idx;
ALTER TABLE sessions DROP CONSTRAINT sessions_exchange_client_check;
ALTER TABLE sessions DROP CONSTRAINT sessions_client_check;
ALTER TABLE sessions ADD CONSTRAINT sessions_client_check
  CHECK (client IN ('web', 'tui', 'apple', 'cli'));
ALTER TABLE sessions DROP COLUMN exchange_client_id;
DROP INDEX IF EXISTS external_identities_stable_subject_uniq;
ALTER TABLE external_identities DROP COLUMN stable_subject;
DROP TABLE exchange_replay;
DROP TABLE exchange_clients;
