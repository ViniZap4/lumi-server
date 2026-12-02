-- 0013_ops.up.sql — the operations executor (docs/SPEC-OPS.md §10, §12).
--
-- 1. note_yjs_updates.changeset_id: the changeset an executor write
--    belongs to (§10.5). origin_kind already records the origin
--    (op:web|tui|apple|cli, ai:<runtime>, …:revert).
-- 2. sessions.client: the client kind a session was issued to, so the
--    executor derives op:<client> from the credential, never from a
--    request body. Existing sessions (and logins that do not say) are
--    'cli'.
-- 3. changesets: one per headless write, with the stored inverse (§12).
--    30-day retention; erased with the user, the vault and (by the note
--    store's delete) any note it touched (LGPD).
-- 4. op_requests: idempotency keys (§10.4), 24 h.

ALTER TABLE note_yjs_updates ADD COLUMN changeset_id TEXT;
CREATE INDEX note_yjs_updates_changeset_idx ON note_yjs_updates (changeset_id)
  WHERE changeset_id IS NOT NULL;

ALTER TABLE sessions ADD COLUMN client TEXT NOT NULL DEFAULT 'cli'
  CHECK (client IN ('web', 'tui', 'apple', 'cli'));

CREATE TABLE changesets (
  id          TEXT PRIMARY KEY CHECK (id ~ '^cs_[0-9A-HJKMNP-TV-Z]{26}$'),
  user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  vault_id    UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  origin      TEXT NOT NULL CHECK (length(origin) BETWEEN 4 AND 64),
  -- every note the changeset touched, for erasure with the note
  note_ids    TEXT[] NOT NULL DEFAULT '{}',
  -- op names, note ids and addresses only (no free text)
  ops         JSONB NOT NULL,
  -- per note, in apply order: inverse edits, the text they must remove,
  -- meta_inverse; this is the only copy of removed text (LGPD: erased
  -- with the note and the user, expires after 30 days)
  inverse     JSONB NOT NULL,
  -- the changeset this one reverted (a revert is itself a changeset)
  reverts     TEXT,
  -- set once this changeset has been reverted
  reverted_by TEXT,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX changesets_user_idx ON changesets (user_id, created_at DESC);
CREATE INDEX changesets_vault_idx ON changesets (vault_id, created_at DESC);
CREATE INDEX changesets_notes_idx ON changesets USING GIN (note_ids);
CREATE INDEX changesets_expires_idx ON changesets (expires_at);

CREATE TABLE op_requests (
  user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  idempotency_key TEXT NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 128),
  vault_id        UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  request_sha256  TEXT NOT NULL CHECK (length(request_sha256) = 64),
  -- 0 while the request is running; the HTTP status once it finished
  status          INT NOT NULL DEFAULT 0,
  response        JSONB,
  note_ids        TEXT[] NOT NULL DEFAULT '{}',
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at      TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (user_id, idempotency_key)
);
CREATE INDEX op_requests_expires_idx ON op_requests (expires_at);
CREATE INDEX op_requests_notes_idx ON op_requests USING GIN (note_ids);
