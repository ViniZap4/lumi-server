-- 0026_enterprise_folders.down.sql — reverses 0026_enterprise_folders.up.sql.
-- Tombstones lose their reason (every entry reads as a plain delete again).
DROP TRIGGER IF EXISTS folder_acl_notify ON folder_acl;
DROP TRIGGER IF EXISTS folder_rules_notify ON folder_rules;
DROP FUNCTION IF EXISTS lumi_notify_folder_rule();
ALTER TABLE note_tombstones
  DROP COLUMN new_id,
  DROP COLUMN old_path,
  DROP COLUMN reason;
DROP TABLE folder_acl;
DROP TABLE folder_rules;
