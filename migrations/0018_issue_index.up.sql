-- 0018_issue_index.up.sql — the persisted issue index
-- (docs/SPEC-PROJECTS-V2.md §3.5, §7 "Reads without the note limit").
--
-- One row per indexed note (`lumi: issue | project | cycle | release`, plus
-- notes carrying a retired key: released_key / legacy_key), keyed by the
-- note id (a path is an attribute: a move updates one row). meta is the
-- RAW frontmatter (no body): category, levels and every resolution
-- (broken, stale, duplicate_key) are derived at query time. change_seq is
-- the notes.change_seq the row was read at: the delta source of
-- `issue.list {since}` and the reconcile test on boot.
--
-- issue_index_state.watermark is the vault seq the index is current to:
-- on boot the server loads the rows, then reads only what changed after
-- it (notes.change_seq > watermark, tombstones), so a restart at 50 000
-- issues reads no file. `schema` is index_schema: a row set written under
-- another schema is ignored and rebuilt.
--
-- The index holds nothing the notes do not: it is a cache, wiped with the
-- book (ON DELETE CASCADE) and rebuildable from the files at any time.

CREATE TABLE issue_index_state (
  vault_id  UUID   PRIMARY KEY REFERENCES vaults(id) ON DELETE CASCADE,
  watermark BIGINT NOT NULL DEFAULT 0,
  schema    INT    NOT NULL
);

CREATE TABLE issue_index_rows (
  vault_id   UUID   NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  note_id    TEXT   NOT NULL,
  path       TEXT   NOT NULL,
  kind       TEXT   NOT NULL DEFAULT '',
  change_seq BIGINT NOT NULL,
  meta       JSONB  NOT NULL DEFAULT '{}'::jsonb,
  PRIMARY KEY (vault_id, note_id)
);
CREATE INDEX issue_index_rows_seq ON issue_index_rows (vault_id, change_seq);
