-- 0023_enterprise_retention.down.sql
-- Removes what 0023 wrote: its 'seed' rows, the group create/delete rows
-- and the book-kind rows. 'baseline' rows written by the prune stay: they
-- are the compacted form of history rows the prune already deleted, so
-- removing them would lose that history (0020's replay-free schema reads
-- them as plain rows). Without 0023 nothing prunes, so no new ones appear.
DELETE FROM access_history WHERE change IN ('seed', 'create', 'delete') OR subject_kind = 'book';
DROP TRIGGER IF EXISTS vaults_history_kind_update ON vaults;
DROP TRIGGER IF EXISTS vaults_history_kind_insert ON vaults;
DROP FUNCTION IF EXISTS lumi_history_vault_kind();
DROP TRIGGER IF EXISTS users_erase_access ON users;
DROP FUNCTION IF EXISTS lumi_erase_user_access();
DROP TRIGGER IF EXISTS groups_history_lifecycle ON groups;
DROP FUNCTION IF EXISTS lumi_history_groups_lifecycle();
DROP INDEX IF EXISTS access_history_at_idx;
DROP INDEX IF EXISTS audit_log_created_at_idx;
