-- 0030_federation_files.up.sql — attachments in federation, wave E10a
-- (docs/SPEC-ENTERPRISE.md §14.8.10, LUMI-348).
--
-- federation_file_links is, per link and direction, what travelled: on
-- home ('out') what each link was told and holds, the "who holds this
-- path" index for deletes and the erasure trail (a 'removing' row waits
-- for the peer's fileAck removed); on the follower ('in') what it landed
-- from the link, the dedupe index (only bytes received on this same link)
-- and the sever list. Rows go with the link row.
CREATE TABLE federation_file_links (
  federation_id UUID NOT NULL REFERENCES vault_federations(id) ON DELETE CASCADE,
  direction     TEXT NOT NULL CHECK (direction IN ('in', 'out')),
  path          TEXT NOT NULL CHECK (path <> '' AND octet_length(path) <= 4096),
  sha256        TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  size          BIGINT NOT NULL CHECK (size >= 0),
  state         TEXT NOT NULL CHECK (state IN ('pending', 'present', 'skipped', 'removing')),
  cause         TEXT CHECK (cause IS NULL OR cause IN ('too_large', 'quota', 'type', 'integrity', 'scan', 'path')),
  -- local_path ('in' only): where the follower keeps the file when home's
  -- path folds (case, NFC) to the same key as another received path;
  -- NULL means the file sits at path.
  local_path    TEXT CHECK (local_path IS NULL OR (direction = 'in' AND local_path <> '' AND octet_length(local_path) <= 4200)),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (federation_id, direction, path)
);
CREATE INDEX federation_file_links_sha_idx ON federation_file_links (federation_id, direction, sha256);
CREATE INDEX federation_file_links_removing_idx ON federation_file_links (updated_at) WHERE state = 'removing';

-- note_attachment_refs keeps the raw link targets of each note on home
-- (wikilinks, markdown links, frontmatter values); they are resolved
-- against the book's current paths each time a link's eligible set is
-- computed. Deleted with the note; rebuilt for a book on its first link
-- opening.
CREATE TABLE note_attachment_refs (
  vault_id    UUID NOT NULL,
  note_id     TEXT NOT NULL,
  raw_target  TEXT NOT NULL CHECK (raw_target <> '' AND octet_length(raw_target) <= 4096),
  kind        TEXT NOT NULL CHECK (kind IN ('wikilink', 'markdown', 'frontmatter')),
  base_folder TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (vault_id, note_id, kind, raw_target),
  FOREIGN KEY (vault_id, note_id) REFERENCES notes (vault_id, id) ON DELETE CASCADE
);

-- The per-link switch, on by default for existing links too (decision D3).
ALTER TABLE vault_federations ADD COLUMN files BOOLEAN NOT NULL DEFAULT true;

-- Per-peer receiver quota in MiB: NULL = the server default
-- (LUMI_FEDERATION_FILE_QUOTA_MB), 0 = no files from this peer.
ALTER TABLE trusted_servers ADD COLUMN file_quota_mb INTEGER CHECK (file_quota_mb IS NULL OR file_quota_mb >= 0);
