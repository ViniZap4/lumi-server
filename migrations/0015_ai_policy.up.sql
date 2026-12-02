-- 0015_ai_policy.up.sql — per-book AI policy and the consent ledger
-- (docs/SPEC-AI.md §4, §5).
--
-- 1. vaults.ai_policy: NULL = default (a personal book is 'allowed', a
--    shared book is 'off', resolved per request); 'off' | 'read' |
--    'allowed' once a book admin decided. set_by/set_at feed the banner
--    members see on a shared book with AI on.
-- 2. ai_consents: the user's per-provider, per-book decision (always /
--    once / never); vault_id NULL = all the user's books. LGPD: exportable
--    and erasable by the user, erased with the user.

ALTER TABLE vaults ADD COLUMN ai_policy TEXT CHECK (ai_policy IN ('off', 'read', 'allowed'));
ALTER TABLE vaults ADD COLUMN ai_policy_set_by UUID REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE vaults ADD COLUMN ai_policy_set_at TIMESTAMPTZ;

CREATE TABLE ai_consents (
  id         UUID PRIMARY KEY,
  user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider   TEXT NOT NULL CHECK (provider IN ('anthropic', 'apple', 'ollama', 'other')),
  vault_id   UUID REFERENCES vaults(id) ON DELETE CASCADE,
  scope      TEXT NOT NULL CHECK (scope IN ('always', 'once', 'never')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ
);
-- One decision per (user, provider, book); NULLS NOT DISTINCT makes the
-- all-books row unique too (Postgres 15+; production runs 16).
CREATE UNIQUE INDEX ai_consents_key ON ai_consents (user_id, provider, vault_id) NULLS NOT DISTINCT;
