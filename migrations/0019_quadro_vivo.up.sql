-- 0019_quadro_vivo.up.sql — "Quadro vivo" (docs/SPEC-QUADRO-VIVO.md §10, §6.3).
--
-- 1. note_comments: the verification ledger of comments written through
--    the comment.* ops (§10.2). One row per comment id of a note: who wrote
--    it (user_id; NULL once the account is erased), the origin of the
--    write (op:<client> | ai:<runtime>), and the sha256 of the header
--    after the kind and fold sign (`@author … ^id`), so resolve/reopen
--    never change it and a forged or altered header reads as unverified.
--    `pseudonym` is the `ex-membro-<hex>` an erasure gave the author in
--    this book (random, never derived from the user). No comment text is
--    ever stored here. Rows go with the note and the vault.
-- 2. issue_index_rows.tasks: an issue row's body task counts and open due
--    dates (§6.3); index_schema 2 rebuilds the rows of schema 1.
-- 3. note.comment for the seed roles: Commenter becomes [note.read,
--    note.comment] and Editor gains it (Admin has "*"); custom roles are
--    left alone (§10.3).

CREATE TABLE note_comments (
  vault_id      UUID NOT NULL,
  note_id       TEXT NOT NULL,
  comment_id    TEXT NOT NULL CHECK (comment_id ~ '^c[1-9][0-9]{0,8}$'),
  user_id       UUID REFERENCES users(id) ON DELETE SET NULL,
  origin        TEXT NOT NULL CHECK (length(origin) BETWEEN 4 AND 64),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  edited_at     TIMESTAMPTZ,
  header_sha256 TEXT NOT NULL CHECK (header_sha256 ~ '^[0-9a-f]{64}$'),
  pseudonym     TEXT CHECK (pseudonym IS NULL OR pseudonym ~ '^ex-membro-[0-9a-f]{4,8}$'),
  PRIMARY KEY (vault_id, note_id, comment_id),
  FOREIGN KEY (vault_id, note_id) REFERENCES notes(vault_id, id) ON DELETE CASCADE
);
CREATE INDEX note_comments_user_idx ON note_comments (user_id) WHERE user_id IS NOT NULL;

ALTER TABLE issue_index_rows ADD COLUMN tasks JSONB;

UPDATE vault_roles
   SET capabilities = capabilities || '["note.comment"]'::jsonb
 WHERE is_seed AND name IN ('Editor', 'Commenter')
   AND NOT capabilities ? 'note.comment'
   AND NOT capabilities ? '*';
