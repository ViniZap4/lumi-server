-- 0023_enterprise_retention.up.sql
-- Enterprise wave E7 (docs/SPEC-ENTERPRISE.md §16.2): audit retention,
-- the access history report and its prune.
--
-- 1. Index the time columns the nightly prune deletes by.
-- 2. Record group creation and deletion in access_history (0020 records
--    only re-parents), so "who had access on date Y" can rebuild the
--    group tree as it stood then.
-- 3. Record each book's kind (subject_kind 'book', role_name = kind) on
--    create and kind change, so the report can refuse a book that was
--    personal at any time in the asked window (§7.1).
-- 4. Seed one 'seed' row per access fact that predates the history
--    (members, grants, groups, memberships and book kinds that existed
--    before this migration), stamped with the fact's own creation time.
--    The prune compacts the rows it removes into 'baseline' rows of the
--    same shape; 'seed' marks only what this migration wrote, so the down
--    migration can remove exactly that.

CREATE INDEX audit_log_created_at_idx ON audit_log (created_at);
CREATE INDEX access_history_at_idx ON access_history (at);

CREATE FUNCTION lumi_history_groups_lifecycle() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    INSERT INTO access_history (actor_id, vault_id, subject_kind, subject_id, role_name, change, via)
    VALUES (lumi_actor(), NULL, 'group', NEW.id, NULL, 'create',
            CASE WHEN NEW.parent_id IS NULL THEN NULL ELSE 'parent:' || NEW.parent_id::text END);
  ELSE
    INSERT INTO access_history (actor_id, vault_id, subject_kind, subject_id, role_name, change, via)
    VALUES (lumi_actor(), NULL, 'group', OLD.id, NULL, 'delete', NULL);
  END IF;
  RETURN NULL;
END $$;
CREATE TRIGGER groups_history_lifecycle AFTER INSERT OR DELETE ON groups
  FOR EACH ROW EXECUTE FUNCTION lumi_history_groups_lifecycle();

-- LGPD erasure (§16.2, §16.3): remove the user's access rows BEFORE the
-- users row goes, so the history rows their removal writes exist when
-- users_history_erase (0020, AFTER DELETE) nulls the user's ids. Under
-- the FK cascade those rows were written after it and kept the id. The
-- invites the user created go too: an erased person's pending invite must
-- not stay redeemable (and the NOT NULL FKs otherwise refuse erasure).
CREATE FUNCTION lumi_erase_user_access() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  DELETE FROM vault_members WHERE user_id = OLD.id;
  DELETE FROM group_members WHERE user_id = OLD.id;
  DELETE FROM org_members WHERE user_id = OLD.id;
  DELETE FROM invites WHERE inviter_user_id = OLD.id OR invitee_user_id = OLD.id;
  DELETE FROM federation_invites WHERE inviter_user_id = OLD.id;
  RETURN OLD;
END $$;
CREATE TRIGGER users_erase_access BEFORE DELETE ON users
  FOR EACH ROW EXECUTE FUNCTION lumi_erase_user_access();

CREATE FUNCTION lumi_history_vault_kind() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO access_history (actor_id, vault_id, subject_kind, subject_id, role_name, change, via)
  VALUES (lumi_actor(), NEW.id, 'book', NULL, NEW.kind, 'kind', NULL);
  RETURN NULL;
END $$;
CREATE TRIGGER vaults_history_kind_insert AFTER INSERT ON vaults
  FOR EACH ROW EXECUTE FUNCTION lumi_history_vault_kind();
CREATE TRIGGER vaults_history_kind_update AFTER UPDATE OF kind ON vaults
  FOR EACH ROW WHEN (OLD.kind IS DISTINCT FROM NEW.kind)
  EXECUTE FUNCTION lumi_history_vault_kind();

INSERT INTO access_history (at, actor_id, vault_id, subject_kind, subject_id, role_name, change, via)
SELECT v.created_at, NULL, v.id, 'book', NULL, v.kind, 'seed', NULL FROM vaults v;

-- Seeds (no actor: the change predates the history).
INSERT INTO access_history (at, actor_id, vault_id, subject_kind, subject_id, role_name, change, via)
SELECT m.joined_at, NULL, m.vault_id, 'user', m.user_id, r.name, 'seed', 'direct'
  FROM vault_members m JOIN vault_roles r ON r.id = m.role_id
 WHERE NOT EXISTS (SELECT 1 FROM access_history h
                    WHERE h.vault_id = m.vault_id AND h.subject_kind = 'user'
                      AND h.subject_id = m.user_id AND h.via = 'direct' AND h.change = 'add');

INSERT INTO access_history (at, actor_id, vault_id, subject_kind, subject_id, role_name, change, via)
SELECT g.created_at, NULL, g.vault_id, g.subject_kind, g.subject_id, r.name, 'seed',
       CASE WHEN g.no_inherit THEN 'no_inherit' ELSE NULL END
  FROM book_grants g JOIN vault_roles r ON r.id = g.role_id
 WHERE g.subject_kind IN ('group', 'org')
   AND NOT EXISTS (SELECT 1 FROM access_history h
                    WHERE h.vault_id = g.vault_id AND h.subject_kind = g.subject_kind
                      AND h.subject_id IS NOT DISTINCT FROM g.subject_id AND h.change = 'add');

INSERT INTO access_history (at, actor_id, vault_id, subject_kind, subject_id, role_name, change, via)
SELECT g.created_at, NULL, NULL, 'group', g.id, NULL, 'seed',
       CASE WHEN g.parent_id IS NULL THEN NULL ELSE 'parent:' || g.parent_id::text END
  FROM groups g;

INSERT INTO access_history (at, actor_id, vault_id, subject_kind, subject_id, role_name, change, via)
SELECT gm.added_at, NULL, NULL, 'user', gm.user_id, gm.role, 'seed', 'group:' || gm.group_id::text
  FROM group_members gm
 WHERE NOT EXISTS (SELECT 1 FROM access_history h
                    WHERE h.vault_id IS NULL AND h.subject_kind = 'user' AND h.subject_id = gm.user_id
                      AND h.via = 'group:' || gm.group_id::text AND h.change = 'add');

INSERT INTO access_history (at, actor_id, vault_id, subject_kind, subject_id, role_name, change, via)
SELECT om.added_at, NULL, NULL, 'user', om.user_id, om.role, 'seed', 'org'
  FROM org_members om
 WHERE NOT EXISTS (SELECT 1 FROM access_history h
                    WHERE h.vault_id IS NULL AND h.subject_kind = 'user' AND h.subject_id = om.user_id
                      AND h.via = 'org' AND h.change = 'add');
