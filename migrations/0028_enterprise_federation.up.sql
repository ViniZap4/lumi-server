-- 0028_enterprise_federation.up.sql — federation v2, org trust between
-- servers (docs/SPEC-ENTERPRISE.md §14, wave E6).
--
-- trusted_servers pins a peer to (url, public key) once an admin compared
-- the key fingerprint out of band (§14.2). A live trust per url at most;
-- a revoked row stays for the audit trail. previous_key is accepted until
-- previous_key_until after a rotation signed by the pinned key (§14.4);
-- pending_key is a new key that was NOT signed by the pinned one, shown to
-- admins for a manual re-pin and never trusted by itself.
--
-- Grant and folder ACL remote_* subjects already exist in the schema
-- (0020, 0026); from E6 the server accepts them on trusted peers.
CREATE TABLE trusted_servers (
  id                 UUID PRIMARY KEY,
  url                TEXT NOT NULL CHECK (url <> '' AND url !~ '/$'),
  public_key         BYTEA NOT NULL CHECK (octet_length(public_key) = 32),
  org_name           TEXT NOT NULL DEFAULT '' CHECK (char_length(org_name) <= 200),
  trust_level        TEXT NOT NULL CHECK (trust_level IN ('link', 'link_groups')),
  -- NULL: no capability ceiling beyond the per-link one.
  ceiling            TEXT[],
  -- NULL: every user@peer / group@peer subject may appear in grants.
  allowed_subjects   TEXT[],
  expires_at         TIMESTAMPTZ,
  expired_at         TIMESTAMPTZ,
  approved_by        UUID REFERENCES users(id) ON DELETE SET NULL,
  approved_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  previous_key       BYTEA CHECK (previous_key IS NULL OR octet_length(previous_key) = 32),
  previous_key_until TIMESTAMPTZ,
  pending_key        BYTEA CHECK (pending_key IS NULL OR octet_length(pending_key) = 32),
  pending_key_at     TIMESTAMPTZ,
  rotated_at         TIMESTAMPTZ,
  revoked_at         TIMESTAMPTZ,
  -- Keys this peer rotated or was re-pinned away from: a notice naming
  -- one again is refused (no replay of an old rotation).
  retired_keys       BYTEA[] NOT NULL DEFAULT '{}',
  updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK ((previous_key IS NULL) = (previous_key_until IS NULL))
);
CREATE UNIQUE INDEX trusted_servers_live_url ON trusted_servers (url) WHERE revoked_at IS NULL;
-- Every link with one peer (trust revoke, rotation): indexed by the
-- canonical form the federation service compares.
CREATE INDEX vault_federations_peer_canon ON vault_federations (lower(rtrim(peer_url, '/')));
-- A kept replica whose follower link ended drops home's restricted
-- notes once (§14.5); the mark keeps a later sweep from touching notes
-- written on the replica after the sever.
ALTER TABLE vault_federations ADD COLUMN sever_hidden_at TIMESTAMPTZ;
-- Folders that left home's document stay enforced on the follower until
-- a link has seen home's full listing and hidden what home no longer
-- lists under them (§14.5): [{prefix, acl}] as in the document.
ALTER TABLE replicated_control_state ADD COLUMN held_folders JSONB NOT NULL DEFAULT '[]'::jsonb;
-- A note a follower hides on a live link keeps here, on no surface, only
-- the edits home does not have (a CRDT delta since home's known state,
-- never home content; a sever parks nothing). Restored when home lists
-- the note again under the same epoch; erased by home's delete, a sever,
-- or after 30 days.
CREATE TABLE federation_parked_notes (
  vault_id   UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  note_id    TEXT NOT NULL,
  crdt_epoch TEXT NOT NULL,
  state      BYTEA NOT NULL,
  parked_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (vault_id, note_id)
);
CREATE INDEX federation_parked_notes_at ON federation_parked_notes (parked_at);
