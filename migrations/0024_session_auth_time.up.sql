-- 0024_session_auth_time.up.sql — when the person behind a session last
-- authenticated (docs/SPEC-ENTERPRISE.md §9.8, §10.2, §11.3).
--
-- root_authenticated_at is set by a password or SSO login only; sessions
-- derived through a device link or the device flow inherit it from their
-- parent. Fresh-authentication gates (link-start, pre-link confirm,
-- device approval) read it instead of created_at, so redeeming a device
-- link with a stolen token does not look like a fresh sign-in.
ALTER TABLE sessions ADD COLUMN root_authenticated_at TIMESTAMPTZ;
-- Existing root sessions were authenticated when created; existing
-- derived sessions stay NULL (never fresh).
UPDATE sessions SET root_authenticated_at = created_at
 WHERE auth_method NOT IN ('device', 'device_link');
ALTER TABLE device_link_codes ADD COLUMN root_authenticated_at TIMESTAMPTZ;
ALTER TABLE device_codes ADD COLUMN root_authenticated_at TIMESTAMPTZ;

-- Pending SSO links (§10.2): the callback never links; it parks the
-- identity here and the initiating session completes the link with its
-- PKCE verifier.
CREATE TABLE sso_pending_links (
  code_hash        TEXT PRIMARY KEY,
  provider_id      UUID NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
  issuer           TEXT NOT NULL,
  subject          TEXT NOT NULL,
  user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  session_ref      TEXT NOT NULL,
  client_challenge TEXT NOT NULL CHECK (length(client_challenge) = 43),
  created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at       TIMESTAMPTZ NOT NULL
);
CREATE INDEX sso_pending_links_expires_idx ON sso_pending_links (expires_at);

-- The link-start binding of §10.2 is persisted with the state: the
-- session that asked for the link.
ALTER TABLE sso_states ADD COLUMN link_session_ref TEXT;
