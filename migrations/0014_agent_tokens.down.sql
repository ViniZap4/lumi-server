-- 0014_agent_tokens.down.sql
ALTER TABLE changesets DROP COLUMN IF EXISTS run_id;
ALTER TABLE changesets DROP COLUMN IF EXISTS agent_token_id;
DROP TABLE IF EXISTS ai_confirmations;
DROP TABLE IF EXISTS agent_runs;
DROP TABLE IF EXISTS agent_tokens;
