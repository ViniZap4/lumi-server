-- 0027_token_exchange.up.sql — token exchange for trusted backends
-- (docs/SPEC-ENTERPRISE.md §9.12, §17 row token_exchange, wave E9).
--
-- Additive only (§2): the tables are new, the columns nullable. Nothing
-- here is read unless LUMI_TOKEN_EXCHANGE=on and an enabled exchange
-- client exists.

-- Exchange clients authenticate with private_key_jwt only: jwks holds
-- public keys (never a secret, never a private member).
CREATE TABLE exchange_clients (
  id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  slug                  TEXT NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9-]{2,32}$'),
  provider_id           UUID NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
  display_name          TEXT NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 120),
  allowed_azp           TEXT[] NOT NULL CHECK (cardinality(allowed_azp) BETWEEN 1 AND 8),
  required_scope        TEXT NOT NULL CHECK (octet_length(required_scope) BETWEEN 1 AND 128),
  jwks                  JSONB NOT NULL,
  session_ttl_seconds   INT NOT NULL DEFAULT 3600 CHECK (session_ttl_seconds BETWEEN 300 AND 43200),
  max_token_age_seconds INT NOT NULL DEFAULT 900 CHECK (max_token_age_seconds BETWEEN 60 AND 3600),
  mfa_acr_values        TEXT[] NOT NULL DEFAULT '{}' CHECK (cardinality(mfa_acr_values) <= 8),
  rate_per_minute       INT NOT NULL DEFAULT 300 CHECK (rate_per_minute BETWEEN 1 AND 6000),
  enabled               BOOLEAN NOT NULL DEFAULT TRUE,
  created_by            UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX exchange_clients_provider_idx ON exchange_clients (provider_id);

-- Single-use keys (§9.12.3a): subject tokens (jti, uti or the token's
-- hash) and client assertions (jti, per client). Only SHA-256 digests.
CREATE TABLE exchange_replay (
  key_hash   BYTEA PRIMARY KEY CHECK (octet_length(key_hash) = 32),
  kind       TEXT NOT NULL CHECK (kind IN ('subject', 'assertion')),
  client_id  UUID REFERENCES exchange_clients(id) ON DELETE CASCADE,
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX exchange_replay_expires_idx ON exchange_replay (expires_at);

-- The stable provider subject (§9.12.4): written only by an interactive
-- SSO login, immutable once set, unique per provider.
ALTER TABLE external_identities
  ADD COLUMN stable_subject TEXT CHECK (stable_subject IS NULL OR char_length(stable_subject) BETWEEN 1 AND 255);
CREATE UNIQUE INDEX external_identities_stable_subject_uniq
  ON external_identities (provider_id, stable_subject) WHERE stable_subject IS NOT NULL;

-- Exchange sessions: client = 'exchange' (never declarable at sign-in),
-- tied to their exchange client; deleting the client deletes them.
ALTER TABLE sessions
  ADD COLUMN exchange_client_id UUID REFERENCES exchange_clients(id) ON DELETE CASCADE;
ALTER TABLE sessions DROP CONSTRAINT sessions_client_check;
ALTER TABLE sessions ADD CONSTRAINT sessions_client_check
  CHECK (client IN ('web', 'tui', 'apple', 'cli', 'exchange'));
ALTER TABLE sessions ADD CONSTRAINT sessions_exchange_client_check
  CHECK ((client = 'exchange') = (exchange_client_id IS NOT NULL));
CREATE INDEX sessions_exchange_client_idx ON sessions (exchange_client_id, user_id)
  WHERE exchange_client_id IS NOT NULL;
