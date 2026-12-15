-- 0021_enterprise_sso.up.sql — single sign-on, device flow, password
-- policy (docs/SPEC-ENTERPRISE.md §9–§12, §17 row enterprise_sso, wave E2).
--
-- Additive only (§2): every table is new and every column is nullable or
-- defaulted, so a server with no provider configured behaves as before.
-- Secrets (client secrets, PKCE verifiers) are stored AES-256-GCM sealed
-- with LUMI_SECRET_KEY (§9.8); codes, states and bindings only as SHA-256.

-- Editable server policies (SPEC-ADMIN §3.9): password_login,
-- sso_session_ttl. Whoever merges first owns this table (SPEC-ADMIN A5).
CREATE TABLE server_settings (
  key        TEXT PRIMARY KEY CHECK (key ~ '^[a-z][a-z0-9_.]{0,62}$'),
  value      JSONB NOT NULL,
  updated_by UUID REFERENCES users(id) ON DELETE SET NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE identity_providers (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  slug              TEXT NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  display_name      TEXT NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 120),
  kind              TEXT NOT NULL CHECK (kind IN ('oidc', 'github', 'saml')),
  issuer            TEXT NOT NULL CHECK (char_length(issuer) BETWEEN 1 AND 512),
  discovery_url     TEXT CHECK (discovery_url IS NULL OR char_length(discovery_url) <= 1024),
  client_id         TEXT NOT NULL CHECK (char_length(client_id) BETWEEN 1 AND 512),
  client_secret_enc BYTEA,
  secret_key_id     TEXT,
  scopes            TEXT[] NOT NULL DEFAULT '{}',
  config            JSONB NOT NULL DEFAULT '{}',
  enabled           BOOLEAN NOT NULL DEFAULT FALSE,
  -- Reserved for SAML 2.0 / SCIM 2.0 (§18); unused in v1.
  saml_metadata_xml TEXT,
  saml_entity_id    TEXT,
  scim_enabled      BOOLEAN NOT NULL DEFAULT FALSE,
  created_by        UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK ((client_secret_enc IS NULL) = (secret_key_id IS NULL))
);

-- Accounts link by (issuer, subject) only (§10.1). confirmed_at is NULL
-- for an admin pre-link the user has not confirmed yet (§7.4).
CREATE TABLE external_identities (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider_id   UUID NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
  issuer        TEXT NOT NULL,
  subject       TEXT NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 255),
  linked_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  confirmed_at  TIMESTAMPTZ,
  last_login_at TIMESTAMPTZ,
  UNIQUE (issuer, subject),
  UNIQUE (user_id, provider_id)
);
CREATE INDEX external_identities_provider_idx ON external_identities (provider_id);

CREATE TABLE group_mappings (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  provider_id UUID NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
  claim       TEXT NOT NULL CHECK (char_length(claim) BETWEEN 1 AND 128),
  value       TEXT NOT NULL CHECK (char_length(value) BETWEEN 1 AND 512),
  group_id    UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  created_by  UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (provider_id, claim, value, group_id)
);

-- One row per started sign-in (§9.3): single use, 10 minutes.
CREATE TABLE sso_states (
  state_hash           TEXT PRIMARY KEY,
  provider_id          UUID NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
  audience             TEXT NOT NULL DEFAULT 'app' CHECK (audience IN ('app', 'admin')),
  nonce                TEXT NOT NULL,
  pkce_verifier_enc    BYTEA NOT NULL,
  browser_binding_hash TEXT NOT NULL,
  return_to            TEXT NOT NULL,
  client               TEXT NOT NULL,
  client_challenge     TEXT NOT NULL CHECK (length(client_challenge) = 43),
  link_user_id         UUID REFERENCES users(id) ON DELETE CASCADE,
  created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at           TIMESTAMPTZ NOT NULL,
  used_at              TIMESTAMPTZ
);
CREATE INDEX sso_states_expires_idx ON sso_states (expires_at);

-- Pending email-link offers (§10.1 step 3): single use, 10 minutes,
-- bound to (provider, issuer, subject) and the candidate account.
CREATE TABLE sso_link_tickets (
  ticket_hash      TEXT PRIMARY KEY,
  provider_id      UUID NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
  issuer           TEXT NOT NULL,
  subject          TEXT NOT NULL,
  user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  client           TEXT NOT NULL,
  client_challenge TEXT NOT NULL CHECK (length(client_challenge) = 43),
  created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at       TIMESTAMPTZ NOT NULL
);
CREATE INDEX sso_link_tickets_expires_idx ON sso_link_tickets (expires_at);

-- lumi's device flow (§11).
CREATE TABLE device_codes (
  device_code_hash TEXT PRIMARY KEY,
  user_code_hash   TEXT NOT NULL,
  client           TEXT NOT NULL CHECK (client IN ('tui', 'cli')),
  label            TEXT NOT NULL DEFAULT '' CHECK (char_length(label) <= 80),
  requester_ip     TEXT NOT NULL DEFAULT '',
  state            TEXT NOT NULL DEFAULT 'pending'
                   CHECK (state IN ('pending', 'approved', 'denied', 'consumed', 'expired')),
  interval_s       INT NOT NULL DEFAULT 5,
  last_poll_at     TIMESTAMPTZ,
  user_id          UUID REFERENCES users(id) ON DELETE CASCADE,
  approver_ref     TEXT,
  root_auth_method TEXT,
  root_expires_at  TIMESTAMPTZ,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at       TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX device_codes_user_code_live_uniq ON device_codes (user_code_hash)
  WHERE state IN ('pending', 'approved', 'denied');
CREATE INDEX device_codes_expires_idx ON device_codes (expires_at);

-- SSO handoff codes are device-link codes with no issuer session (§9.3).
ALTER TABLE device_link_codes
  ALTER COLUMN issuer_token_hash DROP NOT NULL,
  ADD COLUMN kind        TEXT NOT NULL DEFAULT 'device' CHECK (kind IN ('device', 'sso')),
  ADD COLUMN root_auth_method TEXT,
  ADD COLUMN root_expires_at  TIMESTAMPTZ;
ALTER TABLE device_link_codes
  ADD CONSTRAINT device_link_codes_kind_issuer
  CHECK ((kind = 'device') = (issuer_token_hash IS NOT NULL));

-- Session lineage (§9.8): how a session was established, the method of
-- the session it descends from, its parent, and the absolute deadline it
-- inherits from an SSO root (sliding renewal never passes it).
ALTER TABLE sessions
  ADD COLUMN auth_method      TEXT NOT NULL DEFAULT 'password',
  ADD COLUMN root_auth_method TEXT NOT NULL DEFAULT 'password',
  ADD COLUMN parent_ref       TEXT,
  ADD COLUMN root_expires_at  TIMESTAMPTZ;
CREATE INDEX sessions_root_auth_idx ON sessions (root_auth_method)
  WHERE root_auth_method <> 'password';

ALTER TABLE admin_tokens ADD COLUMN auth_method TEXT;

ALTER TABLE users
  ADD COLUMN email             TEXT CHECK (email IS NULL OR char_length(email) <= 320),
  ADD COLUMN email_verified_at TIMESTAMPTZ,
  ADD COLUMN password_set      BOOLEAN NOT NULL DEFAULT TRUE,
  ADD COLUMN scim_external_id  TEXT;
CREATE UNIQUE INDEX users_email_active_uniq ON users (lower(email))
  WHERE email IS NOT NULL AND disabled_at IS NULL;
