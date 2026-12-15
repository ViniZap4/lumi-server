-- 0026_enterprise_folders.up.sql — restricted folders (docs/SPEC-ENTERPRISE.md
-- §8, §17). A rule restricts every note and attachment under its prefix to
-- an allow-list; `none` is the default for anyone not listed and is never
-- stored. `sealed_keyring_id` is reserved for "restricted folder = sealed
-- sub-keyring" (§8.10) and stays NULL in v1.
CREATE TABLE folder_rules (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  vault_id          UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  prefix            TEXT NOT NULL CHECK (prefix LIKE '%/' AND length(prefix) BETWEEN 2 AND 1024),
  prefix_fold       TEXT NOT NULL CHECK (prefix_fold LIKE '%/'),
  restricted        BOOLEAN NOT NULL DEFAULT TRUE CHECK (restricted),
  sealed_keyring_id UUID,
  created_by        UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (vault_id, prefix_fold)
);

CREATE TABLE folder_acl (
  rule_id      UUID NOT NULL REFERENCES folder_rules(id) ON DELETE CASCADE,
  subject_kind TEXT NOT NULL CHECK (subject_kind IN ('user', 'group', 'org', 'remote_user', 'remote_group')),
  subject_id   UUID,
  subject_ref  TEXT,
  level        TEXT NOT NULL CHECK (level IN ('read', 'write')),
  CHECK ((subject_kind = 'org' AND subject_id IS NULL)
      OR (subject_kind IN ('user', 'group') AND subject_id IS NOT NULL)
      OR (subject_kind IN ('remote_user', 'remote_group') AND subject_ref IS NOT NULL))
);
CREATE UNIQUE INDEX folder_acl_subject_uniq
  ON folder_acl (rule_id, subject_kind, COALESCE(subject_id::text, ''), COALESCE(subject_ref, ''));
CREATE INDEX folder_acl_subject_idx ON folder_acl (subject_kind, subject_id);

-- Tombstones say why a note left a caller's view (§8.8): a plain delete,
-- a move into a folder the caller cannot see, or a re-key to an opaque id.
ALTER TABLE note_tombstones
  ADD COLUMN reason   TEXT NOT NULL DEFAULT 'deleted' CHECK (reason IN ('deleted', 'hidden', 'rekeyed')),
  ADD COLUMN old_path TEXT,
  ADD COLUMN new_id   TEXT;

-- Change propagation (§6.7): a rule or ACL change re-resolves the book.
CREATE FUNCTION lumi_notify_folder_rule() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE v UUID;
BEGIN
  IF TG_TABLE_NAME = 'folder_rules' THEN
    v := COALESCE(NEW.vault_id, OLD.vault_id);
  ELSE
    SELECT vault_id INTO v FROM folder_rules WHERE id = COALESCE(NEW.rule_id, OLD.rule_id);
  END IF;
  IF v IS NOT NULL THEN
    PERFORM pg_notify('lumi_access', 'v:' || v::text);
  END IF;
  RETURN NULL;
END $$;
CREATE TRIGGER folder_rules_notify AFTER INSERT OR UPDATE OR DELETE ON folder_rules
  FOR EACH ROW EXECUTE FUNCTION lumi_notify_folder_rule();
CREATE TRIGGER folder_acl_notify AFTER INSERT OR UPDATE OR DELETE ON folder_acl
  FOR EACH ROW EXECUTE FUNCTION lumi_notify_folder_rule();
