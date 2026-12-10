-- 0019_quadro_vivo.down.sql
UPDATE vault_roles
   SET capabilities = capabilities - 'note.comment'
 WHERE is_seed AND name IN ('Editor', 'Commenter');

ALTER TABLE issue_index_rows DROP COLUMN tasks;

DROP TABLE note_comments;
