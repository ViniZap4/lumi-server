-- 0013_ops.down.sql
DROP TABLE IF EXISTS op_requests;
DROP TABLE IF EXISTS changesets;
ALTER TABLE sessions DROP COLUMN IF EXISTS client;
DROP INDEX IF EXISTS note_yjs_updates_changeset_idx;
ALTER TABLE note_yjs_updates DROP COLUMN IF EXISTS changeset_id;
