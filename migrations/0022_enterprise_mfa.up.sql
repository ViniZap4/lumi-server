-- 0022_enterprise_mfa.up.sql
-- Enterprise wave E4 (docs/SPEC-ENTERPRISE.md §13, §17): second factors,
-- recovery codes, enrolment-only sessions and persisted step-up marks.
-- Additive only: a user with no factor, on a server whose MFA policy does
-- not require one, behaves exactly as before (§2).

-- One row per factor. TOTP seeds are sealed with LUMI_SECRET_KEY
-- (AES-256-GCM, associated data lumi-secret-v1|mfa_factors|<id>|secret_enc,
-- §9.8); the key never lives here. last_step is the last accepted RFC 6238
-- step: a code for a step <= last_step is a replay (§13.1). A row with
-- confirmed_at NULL is an enrolment in progress and never counts as a
-- factor. kind 'webauthn' is reserved for the WebAuthn wave.
CREATE TABLE mfa_factors (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind          TEXT NOT NULL CHECK (kind IN ('totp', 'webauthn')),
  name          TEXT NOT NULL DEFAULT '' CHECK (char_length(name) <= 64),
  secret_enc    BYTEA,
  secret_key_id BYTEA,
  last_step     BIGINT NOT NULL DEFAULT 0,
  confirmed_at  TIMESTAMPTZ,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_used_at  TIMESTAMPTZ,
  CHECK (kind <> 'totp' OR (secret_enc IS NOT NULL AND secret_key_id IS NOT NULL))
);
CREATE INDEX mfa_factors_user_idx ON mfa_factors (user_id);

-- Recovery codes: SHA-256 (bound to the user id) of the normalised code,
-- single use. Regenerating deletes the whole set.
CREATE TABLE recovery_codes (
  user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash  TEXT NOT NULL CHECK (code_hash ~ '^[0-9a-f]{64}$'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  used_at    TIMESTAMPTZ,
  PRIMARY KEY (user_id, code_hash)
);

-- restricted: 'mfa_enrolment' = a session that may only enrol a factor
-- (§13.3). step_up_at: the last step-up of the session (§13.4), replacing
-- the in-memory marks of E1.
ALTER TABLE sessions
  ADD COLUMN restricted TEXT CHECK (restricted IN ('mfa_enrolment')),
  ADD COLUMN step_up_at TIMESTAMPTZ;
ALTER TABLE admin_tokens
  ADD COLUMN step_up_at TIMESTAMPTZ;

-- Notices a user sees at the next sign-in on every client (§7.4): an
-- admin reset their second factor. Ids and timestamps only.
CREATE TABLE account_notices (
  id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind       TEXT NOT NULL CHECK (kind IN ('mfa_reset', 'password_set', 'identity_prelink')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  seen_at    TIMESTAMPTZ
);
CREATE INDEX account_notices_user_idx ON account_notices (user_id) WHERE seen_at IS NULL;
