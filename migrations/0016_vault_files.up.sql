-- 0016_vault_files.up.sql
-- Attachments v1 (SPEC.md "Files"): the change log of binary files.
--
-- Files live on disk inside the book directory, outside the CRDT; the
-- filesystem stays the source of truth for their bytes. This table only
-- gives each API write a vault seq so GET /changes can carry
-- {kind:"file", path, op, sha256} entries (SPEC-LIVROS §3.4/§3.5): one row
-- per path holding its latest change. A put or delete bumps vault_heads.seq
-- in the same transaction (the same head lock as note writes, so commit
-- order equals seq order) and overwrites the row.
--
-- A delete row is the file's tombstone: it is pruned with the note
-- tombstones (30 days) and raises tombstone_floor the same way.
-- No file content, name or size is ever sent over the account feed.

CREATE TABLE vault_files (
  vault_id    UUID        NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  path        TEXT        NOT NULL,
  op          TEXT        NOT NULL CHECK (op IN ('put', 'delete')),
  sha256      TEXT        NOT NULL DEFAULT '',
  size        BIGINT      NOT NULL DEFAULT 0 CHECK (size >= 0),
  change_seq  BIGINT      NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (vault_id, path)
);
CREATE INDEX vault_files_vault_seq_idx ON vault_files (vault_id, change_seq);
CREATE INDEX vault_files_deleted_idx ON vault_files (updated_at) WHERE op = 'delete';
