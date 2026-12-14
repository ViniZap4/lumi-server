-- 0020_enterprise_org.down.sql
DROP TRIGGER IF EXISTS group_members_notify ON group_members;
DROP TRIGGER IF EXISTS groups_notify ON groups;
DROP TRIGGER IF EXISTS org_members_notify ON org_members;
DROP TRIGGER IF EXISTS organizations_notify ON organizations;
DROP TRIGGER IF EXISTS vaults_notify ON vaults;
DROP TRIGGER IF EXISTS book_grants_notify ON book_grants;
DROP TRIGGER IF EXISTS vault_roles_notify ON vault_roles;
DROP TRIGGER IF EXISTS vault_members_notify ON vault_members;
DROP FUNCTION IF EXISTS lumi_notify_access();

DROP TRIGGER IF EXISTS users_history_erase ON users;
DROP FUNCTION IF EXISTS lumi_history_erase_user();
DROP TRIGGER IF EXISTS org_members_history ON org_members;
DROP FUNCTION IF EXISTS lumi_history_org_members();
DROP TRIGGER IF EXISTS groups_history ON groups;
DROP FUNCTION IF EXISTS lumi_history_groups();
DROP TRIGGER IF EXISTS group_members_history ON group_members;
DROP FUNCTION IF EXISTS lumi_history_group_members();
DROP TRIGGER IF EXISTS book_grants_history ON book_grants;
DROP FUNCTION IF EXISTS lumi_history_book_grants();
DROP TRIGGER IF EXISTS vault_members_history ON vault_members;
DROP FUNCTION IF EXISTS lumi_history_vault_members();

DROP TRIGGER IF EXISTS org_members_last_owner ON org_members;
DROP FUNCTION IF EXISTS lumi_guard_last_org_owner();
DROP TRIGGER IF EXISTS users_org_member ON users;
DROP FUNCTION IF EXISTS lumi_org_member_on_user();
DROP FUNCTION IF EXISTS lumi_actor();

DROP INDEX IF EXISTS invites_invitee_idx;
-- A targeted invite must not survive as an open link invite.
DELETE FROM invites WHERE invitee_user_id IS NOT NULL;
ALTER TABLE invites DROP COLUMN IF EXISTS invitee_user_id;
ALTER TABLE vault_members DROP COLUMN IF EXISTS invited_by;

DROP TABLE IF EXISTS access_history;
DROP TABLE IF EXISTS book_grants;
DROP INDEX IF EXISTS vault_roles_id_vault_uniq;

DROP INDEX IF EXISTS vaults_owner_group_idx;
ALTER TABLE vaults DROP CONSTRAINT IF EXISTS vaults_owner_group_kind;
ALTER TABLE vaults
  DROP COLUMN IF EXISTS archived_at,
  DROP COLUMN IF EXISTS read_only,
  DROP COLUMN IF EXISTS owner_group_id,
  DROP COLUMN IF EXISTS kind;

DROP TABLE IF EXISTS group_members;
DROP TABLE IF EXISTS groups;
DROP TABLE IF EXISTS org_members;
DROP TABLE IF EXISTS organizations;
