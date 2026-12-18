-- 0029_webhooks.up.sql — durable book events and outbound webhooks
-- (docs/SPEC-EVENTS.md, LUMI-347).
--
-- book_events is a per-book transactional outbox written in the
-- transaction of the change, only while vaults.events_enabled is true (a
-- book with an active subscription or the event log turned on). Rows hold
-- ids, key names and paths for filtering only: no title, value or body.
-- Payloads are rendered at send time and never stored.
ALTER TABLE vault_heads ADD COLUMN event_seq BIGINT NOT NULL DEFAULT 0,
                        ADD COLUMN event_floor BIGINT NOT NULL DEFAULT 0;
-- events_enabled: logging on (subscription or pull log); events_log: the
-- book Admin's "Registro de eventos" toggle for the pull API (§2.1).
ALTER TABLE vaults ADD COLUMN events_enabled BOOLEAN NOT NULL DEFAULT FALSE,
                   ADD COLUMN events_log BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE book_events (
  vault_id     UUID   NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  seq          BIGINT NOT NULL,
  id           TEXT   NOT NULL,                 -- evt_<ULID>
  type         TEXT   NOT NULL,
  note_id      TEXT,
  new_note_id  TEXT,
  path_at      TEXT,                            -- filtering only, never sent
  old_path_at  TEXT,                            -- moves: the path before
  kind         TEXT,
  reason       TEXT,                            -- note.deleted
  change_seq   BIGINT,                          -- note.updated
  actor_id     UUID REFERENCES users(id) ON DELETE SET NULL,  -- erasure scrubs it in place
  subject_id   UUID,                            -- actor.erased: the erased actor (outlives the user row)
  origin       TEXT,
  changeset_id TEXT,
  fields       TEXT[] NOT NULL DEFAULT '{}',    -- key names, never values
  ops          TEXT[] NOT NULL DEFAULT '{}',    -- changeset op names
  note_ids     TEXT[] NOT NULL DEFAULT '{}',    -- changeset notes
  note_paths   TEXT[] NOT NULL DEFAULT '{}',    -- their paths, filtering only
  size         BIGINT,                          -- file.put
  created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (vault_id, seq)
);
CREATE INDEX book_events_created_idx ON book_events (created_at);
CREATE INDEX book_events_actor_idx ON book_events (actor_id) WHERE actor_id IS NOT NULL;

CREATE TABLE webhook_subscriptions (
  id                UUID PRIMARY KEY,
  level             TEXT NOT NULL CHECK (level IN ('book', 'org')),
  vault_id          UUID REFERENCES vaults(id) ON DELETE CASCADE,   -- NULL for org
  owner_user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  url_enc           BYTEA NOT NULL,
  url_host          TEXT  NOT NULL,
  url_masked        TEXT  NOT NULL,                                 -- host + masked path, for display
  types             TEXT[] NOT NULL,
  filter            JSONB NOT NULL DEFAULT '{}',
  scope             TEXT NOT NULL DEFAULT 'ids' CHECK (scope IN ('ids')),   -- widened only by a later decision
  ordered           BOOLEAN NOT NULL DEFAULT FALSE,
  secret_enc        BYTEA NOT NULL,
  secret_prev_enc   BYTEA,
  secret_prev_until TIMESTAMPTZ,
  status            TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused', 'disabled')),
  disabled_reason   TEXT CHECK (disabled_reason IN ('failing', 'owner_lost_access', 'gone', 'admin', 'policy')),
  sub_seq           BIGINT NOT NULL DEFAULT 0,
  last_event_seq    BIGINT NOT NULL DEFAULT 0,   -- fan-out watermark
  failing_since     TIMESTAMPTZ,
  last_success_at   TIMESTAMPTZ,
  created_by        UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK ((level = 'book') = (vault_id IS NOT NULL)),
  CHECK ((status = 'disabled') = (disabled_reason IS NOT NULL))
);
CREATE INDEX webhook_subscriptions_vault_idx ON webhook_subscriptions (vault_id) WHERE status <> 'disabled';
CREATE INDEX webhook_subscriptions_owner_idx ON webhook_subscriptions (owner_user_id);

CREATE TABLE webhook_deliveries (
  id              BIGSERIAL PRIMARY KEY,
  subscription_id UUID   NOT NULL REFERENCES webhook_subscriptions(id) ON DELETE CASCADE,
  vault_id        UUID REFERENCES vaults(id) ON DELETE CASCADE,
  event_seq       BIGINT NOT NULL,
  event_id        TEXT   NOT NULL,
  event_type      TEXT   NOT NULL,
  sub_seq         BIGINT NOT NULL,
  state           TEXT   NOT NULL CHECK (state IN ('pending', 'ok', 'dead', 'dropped')),
  attempts        INT    NOT NULL DEFAULT 0,
  next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_status     INT,
  last_error      TEXT,              -- a code (timeout, tls, blocked, http_5xx), never a body
  latency_ms      INT,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (subscription_id, sub_seq)
);
CREATE INDEX webhook_deliveries_due_idx ON webhook_deliveries (next_attempt_at) WHERE state = 'pending';
CREATE INDEX webhook_deliveries_prune_idx ON webhook_deliveries (updated_at) WHERE state IN ('ok', 'dead', 'dropped');
CREATE INDEX webhook_deliveries_sub_idx ON webhook_deliveries (subscription_id, id DESC);

ALTER TABLE organizations ADD COLUMN webhook_destinations TEXT[] NOT NULL DEFAULT '{}';
-- webhook.manage: the seeded Admin role holds '*' already; the capability
-- is in the agent hard floor in code (SPEC-AI §3.4).
