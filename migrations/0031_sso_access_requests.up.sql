-- 0031_sso_access_requests.up.sql — who may get an account through single
-- sign-on (docs/SPEC-ENTERPRISE.md §10.7): domain rules per provider, and
-- the requests of people who signed in and got no account.
--
-- Additive: a provider without rules creates accounts as before.

ALTER TABLE identity_providers
  ADD COLUMN access_requests BOOLEAN NOT NULL DEFAULT TRUE,
  ADD COLUMN rules_unmatched TEXT NOT NULL DEFAULT 'ask'
    CHECK (rules_unmatched IN ('ask', 'block'));

-- The first rule by position whose domain equals the person's decides.
-- Domains are stored in ASCII (punycode), lower case.
CREATE TABLE sso_domain_rules (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  provider_id UUID NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
  position    INT NOT NULL,
  domain      TEXT NOT NULL CHECK (domain ~ '^[a-z0-9.-]{1,253}$'),
  action      TEXT NOT NULL CHECK (action IN ('create', 'ask', 'block')),
  UNIQUE (provider_id, position),
  UNIQUE (provider_id, domain)
);

CREATE TABLE sso_domain_rule_groups (
  rule_id  UUID NOT NULL REFERENCES sso_domain_rules(id) ON DELETE CASCADE,
  group_id UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  PRIMARY KEY (rule_id, group_id)
);
CREATE INDEX sso_domain_rule_groups_group_idx ON sso_domain_rule_groups (group_id);

-- Set on an identity let in by an administrator or by a rule: the domain
-- proven then ('' when none was). It stands in for allowed_email_domains
-- on later sign-ins (§9.6). NULL for every other identity.
ALTER TABLE external_identities ADD COLUMN admitted_domain TEXT;

-- One row per identity that signed in and has no account. link_identity_id
-- is the unconfirmed identity an administrator linked it to: while it is
-- there the request waits for that user; when the link goes away the
-- request is pending again.
CREATE TABLE sso_access_requests (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  provider_id        UUID NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
  issuer             TEXT NOT NULL,
  subject            TEXT NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 255),
  stable_subject     TEXT,
  email              TEXT NOT NULL DEFAULT '' CHECK (char_length(email) <= 320),
  email_verified     BOOLEAN NOT NULL DEFAULT FALSE,
  domain             TEXT NOT NULL DEFAULT '',
  name               TEXT NOT NULL DEFAULT '' CHECK (char_length(name) <= 80),
  suggested_username TEXT NOT NULL DEFAULT '' CHECK (char_length(suggested_username) <= 32),
  attempts           INT NOT NULL DEFAULT 1,
  first_seen_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  state              TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'blocked')),
  decided_at         TIMESTAMPTZ,
  link_identity_id   UUID REFERENCES external_identities(id) ON DELETE SET NULL,
  UNIQUE (issuer, subject),
  CHECK (state = 'pending' OR link_identity_id IS NULL)
);
CREATE INDEX sso_access_requests_list_idx ON sso_access_requests (state, last_seen_at DESC, id DESC);
CREATE INDEX sso_access_requests_provider_idx ON sso_access_requests (provider_id, state);
CREATE UNIQUE INDEX sso_access_requests_link_uniq ON sso_access_requests (link_identity_id)
  WHERE link_identity_id IS NOT NULL;
