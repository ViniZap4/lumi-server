-- 0014_agent_tokens.up.sql — AI agent tokens (docs/SPEC-AI.md §2, §6).
--
-- 1. agent_tokens: `lpk_` tokens a user mints for an AI runtime. Only the
--    sha256 of the token is stored (shown once at mint). Scope: a book
--    list (or all the user's books) and a subset of the AI capability set
--    (read, write, destructive). Erased with the user.
-- 2. agent_runs: one row per (token, run id) from the Lumi-Agent-Run
--    header; carries the taint flag (§6.2). 24 h idle retention.
-- 3. ai_confirmations: pending/decided confirmations of destructive or
--    tainted agent writes (§6.3). The confirm token is stored hashed; the
--    summary holds op names and note ids only (never note text). Decided
--    only from a session; 120 s to decide and redeem; 7-day retention.
-- 4. changesets.agent_token_id / run_id: which token and run made an
--    agent changeset (an lpk_ may revert only its own).

CREATE TABLE agent_tokens (
  id           UUID PRIMARY KEY,
  user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash   TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
  prefix       TEXT NOT NULL CHECK (length(prefix) BETWEEN 1 AND 16),
  name         TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
  runtime      TEXT NOT NULL CHECK (runtime IN ('mcp', 'mac', 'tui', 'server')),
  provider     TEXT NOT NULL CHECK (provider IN ('anthropic', 'apple', 'ollama', 'other')),
  all_books    BOOLEAN NOT NULL DEFAULT FALSE,
  books        UUID[] NOT NULL DEFAULT '{}',
  scope        TEXT[] NOT NULL CHECK (scope <@ ARRAY['read', 'write', 'destructive']::TEXT[] AND cardinality(scope) >= 1),
  created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at   TIMESTAMPTZ NOT NULL,
  last_used_at TIMESTAMPTZ,
  revoked_at   TIMESTAMPTZ,
  CHECK (all_books OR cardinality(books) >= 1)
);
CREATE INDEX agent_tokens_user_idx ON agent_tokens (user_id, created_at DESC);
CREATE INDEX agent_tokens_expires_idx ON agent_tokens (expires_at);

CREATE TABLE agent_runs (
  token_id     UUID NOT NULL REFERENCES agent_tokens(id) ON DELETE CASCADE,
  run_id       TEXT NOT NULL CHECK (run_id ~ '^[A-Za-z0-9_-]{1,64}$'),
  created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  tainted_at   TIMESTAMPTZ,
  -- why the run is tainted (never note text)
  taint_reason TEXT CHECK (taint_reason IN ('shared_read', 'external')),
  PRIMARY KEY (token_id, run_id)
);
CREATE INDEX agent_runs_seen_idx ON agent_runs (last_seen_at);

CREATE TABLE ai_confirmations (
  id                TEXT PRIMARY KEY CHECK (id ~ '^lcf_[0-9A-HJKMNP-TV-Z]{26}$'),
  secret_hash       TEXT NOT NULL UNIQUE CHECK (length(secret_hash) = 64),
  token_id          UUID NOT NULL REFERENCES agent_tokens(id) ON DELETE CASCADE,
  user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  vault_id          UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  run_id            TEXT NOT NULL,
  request_sha256    TEXT NOT NULL CHECK (length(request_sha256) = 64),
  reasons           TEXT[] NOT NULL,
  -- op names, note ids, adds_remote_urls (no free text)
  summary           JSONB NOT NULL,
  status            TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied')),
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at        TIMESTAMPTZ NOT NULL,
  decided_at        TIMESTAMPTZ,
  decided_by_client TEXT CHECK (decided_by_client IN ('web', 'tui', 'apple')),
  used_at           TIMESTAMPTZ
);
CREATE INDEX ai_confirmations_user_idx ON ai_confirmations (user_id, created_at DESC);
CREATE INDEX ai_confirmations_created_idx ON ai_confirmations (created_at);

ALTER TABLE changesets ADD COLUMN agent_token_id UUID REFERENCES agent_tokens(id) ON DELETE SET NULL;
ALTER TABLE changesets ADD COLUMN run_id TEXT;
