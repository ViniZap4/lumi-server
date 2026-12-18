-- 0028_enterprise_federation.down.sql — reverses 0028_enterprise_federation.up.sql.
-- Remote grant and folder ACL rows stay (their columns predate 0028); a
-- server without trusted_servers ignores them.
DROP TABLE IF EXISTS federation_parked_notes;
ALTER TABLE replicated_control_state DROP COLUMN IF EXISTS held_folders;
ALTER TABLE vault_federations DROP COLUMN IF EXISTS sever_hidden_at;
DROP INDEX IF EXISTS vault_federations_peer_canon;
DROP TABLE trusted_servers;
