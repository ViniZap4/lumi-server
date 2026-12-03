-- 0017_dates_calendar.up.sql — dates, daily notes and ICS calendar feeds
-- (docs/SPEC-DATES.md §5, §6 in the umbrella repo).
--
-- 1. vaults.book_settings: per-book settings that are not a role or a
--    policy: {"timezone": "America/Sao_Paulo", "daily": {"folder",
--    "format", "template"}}. '{}' = defaults. Local books keep the same
--    shape in <book>/.lumi/book.yaml.
-- 2. calendar_tokens: `lpc_` read-only calendar feed tokens. Per user,
--    scoped to chosen books, revocable. The secret is never stored:
--    token_hash is its sha256 hex. Access is re-checked on every fetch
--    (a book the user left drops out of the feed). Erased with the user.
--    The agenda index itself is in memory (rebuilt lazily per book from
--    notes.change_seq), so it needs no table.

ALTER TABLE vaults ADD COLUMN book_settings JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE calendar_tokens (
  id           UUID        PRIMARY KEY,
  user_id      UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash   TEXT        NOT NULL UNIQUE,
  prefix       TEXT        NOT NULL,
  name         TEXT        NOT NULL,
  books        UUID[]      NOT NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_used_at TIMESTAMPTZ,
  revoked_at   TIMESTAMPTZ
);
CREATE INDEX calendar_tokens_user ON calendar_tokens (user_id);
