-- 0030_federation_files.down.sql — reverses 0030_federation_files.up.sql.
ALTER TABLE trusted_servers DROP COLUMN IF EXISTS file_quota_mb;
ALTER TABLE vault_federations DROP COLUMN IF EXISTS files;
DROP TABLE IF EXISTS note_attachment_refs;
DROP TABLE IF EXISTS federation_file_links;
