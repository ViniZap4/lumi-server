-- 0020_enterprise_org.up.sql
-- Enterprise wave E1 (docs/SPEC-ENTERPRISE.md §3–§7, §16.2, §17): one
-- optional organization, org roles, nested groups, book kinds, book grants
-- and the access history. Additive only: a server that creates no
-- organization behaves exactly as before (§2). Also LUMI-21
-- (vault_members.invited_by) and LUMI-26 (invites.invitee_user_id).

-- Organization: zero or one row (the constant primary key enforces it).
CREATE TABLE organizations (
  singleton            BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
  id                   UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  name                 TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
  slug                 TEXT NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  default_role         TEXT NOT NULL DEFAULT 'member' CHECK (default_role IN ('member', 'guest')),
  audit_retention_days INT NOT NULL DEFAULT 365 CHECK (audit_retention_days BETWEEN 30 AND 3650),
  created_by           UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Every active local account holds exactly one org role while the
-- organization exists.
CREATE TABLE org_members (
  user_id  UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  role     TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'guest')),
  added_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX org_members_role_idx ON org_members (role);

-- Groups nest up to depth 5 (root = 1). The service checks cycles and the
-- moved subtree's height under an advisory lock; the CHECKs are the floor.
CREATE TABLE groups (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  slug        TEXT NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  name        TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
  parent_id   UUID REFERENCES groups(id) ON DELETE RESTRICT,
  depth       INT NOT NULL CHECK (depth BETWEEN 1 AND 5),
  description TEXT NOT NULL DEFAULT '' CHECK (char_length(description) <= 2000),
  created_by  UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK (parent_id IS DISTINCT FROM id),
  CHECK ((parent_id IS NULL) = (depth = 1))
);
CREATE INDEX groups_parent_idx ON groups (parent_id);

-- idp_provider_id is set by wave E2 (no FK until identity_providers exists).
CREATE TABLE group_members (
  group_id        UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role            TEXT NOT NULL CHECK (role IN ('owner', 'maintainer', 'member')),
  manual          BOOLEAN NOT NULL DEFAULT TRUE,
  idp_provider_id UUID,
  added_by        UUID REFERENCES users(id) ON DELETE SET NULL,
  added_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (group_id, user_id),
  CHECK (manual OR idp_provider_id IS NOT NULL)
);
CREATE INDEX group_members_user_idx ON group_members (user_id);

-- Book kinds (§5), the read-only flag (§6.4) and archived_at (SPEC-ADMIN
-- A3 reuses this column; whoever merges first owns it).
ALTER TABLE vaults
  ADD COLUMN kind           TEXT NOT NULL DEFAULT 'standard'
                            CHECK (kind IN ('standard', 'personal', 'group', 'org')),
  ADD COLUMN owner_group_id UUID REFERENCES groups(id) ON DELETE RESTRICT,
  ADD COLUMN read_only      BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN archived_at    TIMESTAMPTZ;
ALTER TABLE vaults
  ADD CONSTRAINT vaults_owner_group_kind CHECK ((kind = 'group') = (owner_group_id IS NOT NULL));
CREATE INDEX vaults_owner_group_idx ON vaults (owner_group_id) WHERE owner_group_id IS NOT NULL;

-- A grant's role must belong to the same book: composite FK.
CREATE UNIQUE INDEX vault_roles_id_vault_uniq ON vault_roles (id, vault_id);

-- Book grants (§6.1). Users stay in vault_members; remote_group is
-- reserved for wave E6 (the service refuses it until then).
CREATE TABLE book_grants (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  vault_id     UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  subject_kind TEXT NOT NULL CHECK (subject_kind IN ('group', 'org', 'remote_group')),
  subject_id   UUID REFERENCES groups(id) ON DELETE CASCADE,
  subject_ref  TEXT,
  role_id      UUID NOT NULL,
  no_inherit   BOOLEAN NOT NULL DEFAULT FALSE,
  created_by   UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  FOREIGN KEY (role_id, vault_id) REFERENCES vault_roles (id, vault_id),
  CHECK ((subject_kind = 'group') = (subject_id IS NOT NULL)),
  CHECK ((subject_kind = 'remote_group') = (subject_ref IS NOT NULL))
);
CREATE UNIQUE INDEX book_grants_subject_uniq
  ON book_grants (vault_id, subject_kind, COALESCE(subject_id::text, subject_ref, ''));
CREATE INDEX book_grants_subject_idx ON book_grants (subject_id) WHERE subject_id IS NOT NULL;

-- Access history (§16.2): appended by the triggers below in the same
-- transaction as every access change. The acting user comes from the
-- transaction-local setting lumi.actor_id (NULL when the writer did not
-- set it). Erasure nulls the user's ids and keeps the row.
CREATE TABLE access_history (
  id           BIGSERIAL PRIMARY KEY,
  at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  actor_id     UUID REFERENCES users(id) ON DELETE SET NULL,
  vault_id     UUID,
  subject_kind TEXT NOT NULL,
  subject_id   UUID,
  role_name    TEXT,
  change       TEXT NOT NULL,
  via          TEXT
);
CREATE INDEX access_history_vault_idx ON access_history (vault_id, at);
CREATE INDEX access_history_subject_idx ON access_history (subject_id) WHERE subject_id IS NOT NULL;

-- LUMI-21: who invited a member (NULL for older rows and the creator).
ALTER TABLE vault_members ADD COLUMN invited_by UUID REFERENCES users(id) ON DELETE SET NULL;

-- LUMI-26: an invite addressed to one account (pending until accepted).
ALTER TABLE invites ADD COLUMN invitee_user_id UUID REFERENCES users(id) ON DELETE CASCADE;
CREATE INDEX invites_invitee_idx ON invites (invitee_user_id) WHERE invitee_user_id IS NOT NULL;

-- ---- triggers ---------------------------------------------------------------------------

CREATE FUNCTION lumi_actor() RETURNS UUID LANGUAGE plpgsql STABLE AS $$
DECLARE raw TEXT := current_setting('lumi.actor_id', true);
BEGIN
  IF raw IS NULL OR raw = '' THEN RETURN NULL; END IF;
  RETURN raw::uuid;
EXCEPTION WHEN invalid_text_representation THEN RETURN NULL;
END $$;

-- New accounts get the organization's default role (§3.1).
CREATE FUNCTION lumi_org_member_on_user() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO org_members (user_id, role)
  SELECT NEW.id, o.default_role FROM organizations o
  ON CONFLICT (user_id) DO NOTHING;
  RETURN NEW;
END $$;
CREATE TRIGGER users_org_member AFTER INSERT ON users
  FOR EACH ROW EXECUTE FUNCTION lumi_org_member_on_user();

-- The last org owner cannot be demoted or removed while the organization
-- exists (§3.1, 409 last_org_owner). Deleting the organization row first
-- lifts the guard.
CREATE FUNCTION lumi_guard_last_org_owner() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.role <> 'owner' THEN RETURN COALESCE(NEW, OLD); END IF;
  IF TG_OP = 'UPDATE' AND NEW.role = 'owner' THEN RETURN NEW; END IF;
  IF NOT EXISTS (SELECT 1 FROM organizations) THEN RETURN COALESCE(NEW, OLD); END IF;
  -- Serialise owner removals: two owners demoting each other at once
  -- must not both see the other one still standing.
  PERFORM pg_advisory_xact_lock(hashtext('lumi_org_owners'));
  IF NOT EXISTS (SELECT 1 FROM org_members m
                  WHERE m.role = 'owner' AND m.user_id <> OLD.user_id) THEN
    RAISE EXCEPTION 'last_org_owner' USING ERRCODE = 'P0001';
  END IF;
  RETURN COALESCE(NEW, OLD);
END $$;
CREATE TRIGGER org_members_last_owner BEFORE UPDATE OR DELETE ON org_members
  FOR EACH ROW EXECUTE FUNCTION lumi_guard_last_org_owner();

-- Access history writers.
CREATE FUNCTION lumi_history_vault_members() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE r RECORD; rn TEXT;
BEGIN
  r := COALESCE(NEW, OLD);
  SELECT name INTO rn FROM vault_roles WHERE id = r.role_id;
  INSERT INTO access_history (actor_id, vault_id, subject_kind, subject_id, role_name, change, via)
  VALUES (lumi_actor(), r.vault_id, 'user', r.user_id, rn,
          CASE TG_OP WHEN 'INSERT' THEN 'add' WHEN 'DELETE' THEN 'remove' ELSE 'role' END, 'direct');
  RETURN NULL;
END $$;
CREATE TRIGGER vault_members_history AFTER INSERT OR DELETE OR UPDATE OF role_id ON vault_members
  FOR EACH ROW EXECUTE FUNCTION lumi_history_vault_members();

CREATE FUNCTION lumi_history_book_grants() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE r RECORD; rn TEXT;
BEGIN
  r := COALESCE(NEW, OLD);
  SELECT name INTO rn FROM vault_roles WHERE id = r.role_id;
  INSERT INTO access_history (actor_id, vault_id, subject_kind, subject_id, role_name, change, via)
  VALUES (lumi_actor(), r.vault_id, r.subject_kind, r.subject_id, rn,
          CASE TG_OP WHEN 'INSERT' THEN 'add' WHEN 'DELETE' THEN 'remove' ELSE 'role' END,
          CASE WHEN r.no_inherit THEN 'no_inherit' ELSE NULL END);
  RETURN NULL;
END $$;
CREATE TRIGGER book_grants_history AFTER INSERT OR DELETE OR UPDATE ON book_grants
  FOR EACH ROW EXECUTE FUNCTION lumi_history_book_grants();

CREATE FUNCTION lumi_history_group_members() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE r RECORD;
BEGIN
  r := COALESCE(NEW, OLD);
  INSERT INTO access_history (actor_id, vault_id, subject_kind, subject_id, role_name, change, via)
  VALUES (lumi_actor(), NULL, 'user', r.user_id, r.role,
          CASE TG_OP WHEN 'INSERT' THEN 'add' WHEN 'DELETE' THEN 'remove' ELSE 'role' END,
          'group:' || r.group_id::text);
  RETURN NULL;
END $$;
CREATE TRIGGER group_members_history AFTER INSERT OR DELETE OR UPDATE OF role ON group_members
  FOR EACH ROW EXECUTE FUNCTION lumi_history_group_members();

CREATE FUNCTION lumi_history_groups() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO access_history (actor_id, vault_id, subject_kind, subject_id, role_name, change, via)
  VALUES (lumi_actor(), NULL, 'group', NEW.id, NULL, 'reparent',
          CASE WHEN NEW.parent_id IS NULL THEN NULL ELSE 'parent:' || NEW.parent_id::text END);
  RETURN NULL;
END $$;
CREATE TRIGGER groups_history AFTER UPDATE OF parent_id ON groups
  FOR EACH ROW WHEN (OLD.parent_id IS DISTINCT FROM NEW.parent_id)
  EXECUTE FUNCTION lumi_history_groups();

CREATE FUNCTION lumi_history_org_members() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE r RECORD;
BEGIN
  r := COALESCE(NEW, OLD);
  INSERT INTO access_history (actor_id, vault_id, subject_kind, subject_id, role_name, change, via)
  VALUES (lumi_actor(), NULL, 'user', r.user_id, r.role,
          CASE TG_OP WHEN 'INSERT' THEN 'add' WHEN 'DELETE' THEN 'remove' ELSE 'role' END, 'org');
  RETURN NULL;
END $$;
CREATE TRIGGER org_members_history AFTER INSERT OR DELETE OR UPDATE OF role ON org_members
  FOR EACH ROW EXECUTE FUNCTION lumi_history_org_members();

CREATE FUNCTION lumi_history_erase_user() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  UPDATE access_history SET subject_id = NULL
   WHERE subject_kind = 'user' AND subject_id = OLD.id;
  RETURN NULL;
END $$;
CREATE TRIGGER users_history_erase AFTER DELETE ON users
  FOR EACH ROW EXECUTE FUNCTION lumi_history_erase_user();

-- Change propagation (§6.7): every access change notifies 'lumi_access'
-- so the resolver cache is invalidated and live sockets and feeds are
-- re-authorised, whatever code path wrote it. Payloads: 'm:<vault>:<user>'
-- (a membership), 'v:<vault>' (a book, its roles or grants), 'o' (org,
-- org roles, groups, group members). Identical payloads in one
-- transaction are delivered once.
CREATE FUNCTION lumi_notify_access() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE r RECORD;
BEGIN
  r := COALESCE(NEW, OLD);
  IF TG_TABLE_NAME = 'vault_members' THEN
    PERFORM pg_notify('lumi_access', 'm:' || r.vault_id::text || ':' || r.user_id::text);
    IF TG_OP = 'UPDATE' AND (OLD.vault_id <> NEW.vault_id OR OLD.user_id <> NEW.user_id) THEN
      PERFORM pg_notify('lumi_access', 'm:' || OLD.vault_id::text || ':' || OLD.user_id::text);
    END IF;
  ELSIF TG_TABLE_NAME = 'vault_roles' OR TG_TABLE_NAME = 'book_grants' THEN
    PERFORM pg_notify('lumi_access', 'v:' || r.vault_id::text);
  ELSIF TG_TABLE_NAME = 'vaults' THEN
    PERFORM pg_notify('lumi_access', 'v:' || r.id::text);
  ELSE
    PERFORM pg_notify('lumi_access', 'o');
  END IF;
  RETURN NULL;
END $$;
CREATE TRIGGER vault_members_notify AFTER INSERT OR UPDATE OR DELETE ON vault_members
  FOR EACH ROW EXECUTE FUNCTION lumi_notify_access();
CREATE TRIGGER vault_roles_notify AFTER UPDATE OR DELETE ON vault_roles
  FOR EACH ROW EXECUTE FUNCTION lumi_notify_access();
CREATE TRIGGER book_grants_notify AFTER INSERT OR UPDATE OR DELETE ON book_grants
  FOR EACH ROW EXECUTE FUNCTION lumi_notify_access();
CREATE TRIGGER vaults_notify AFTER UPDATE OF owner_user_id, kind, owner_group_id, read_only, archived_at OR DELETE ON vaults
  FOR EACH ROW EXECUTE FUNCTION lumi_notify_access();
CREATE TRIGGER organizations_notify AFTER INSERT OR UPDATE OR DELETE ON organizations
  FOR EACH ROW EXECUTE FUNCTION lumi_notify_access();
CREATE TRIGGER org_members_notify AFTER INSERT OR UPDATE OR DELETE ON org_members
  FOR EACH ROW EXECUTE FUNCTION lumi_notify_access();
CREATE TRIGGER groups_notify AFTER INSERT OR UPDATE OF parent_id, slug OR DELETE ON groups
  FOR EACH ROW EXECUTE FUNCTION lumi_notify_access();
CREATE TRIGGER group_members_notify AFTER INSERT OR UPDATE OR DELETE ON group_members
  FOR EACH ROW EXECUTE FUNCTION lumi_notify_access();
