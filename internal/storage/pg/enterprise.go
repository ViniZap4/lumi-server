package pg

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ViniZap4/lumi-server/internal/access"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// EnterpriseStore persists the organization, groups, book kinds and
// grants (migration 0020, docs/SPEC-ENTERPRISE.md). It is also the
// access.Store the effective-role resolver reads. Every mutation runs in
// one transaction with its audit row and stamps lumi.actor_id so the
// access_history triggers name the actor.
type EnterpriseStore struct {
	pool *pgxpool.Pool
}

func NewEnterpriseStore(pool *pgxpool.Pool) *EnterpriseStore { return &EnterpriseStore{pool: pool} }

// groupTreeLock serialises every group tree edit (create, re-parent,
// delete) so two concurrent re-parents cannot form a cycle (§4.2).
const groupTreeLock = 0x6c756d69_67727073 // "lumigrps"

func (s *EnterpriseStore) tx(ctx context.Context, actor *uuid.UUID, fn func(pgx.Tx) error) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if actor != nil {
			if _, err := tx.Exec(ctx, `SELECT set_config('lumi.actor_id', $1, true)`, actor.String()); err != nil {
				return fmt.Errorf("set actor: %w", err)
			}
		}
		return fn(tx)
	})
}

func auditAll(ctx context.Context, tx pgx.Tx, entries []domain.AuditEntry) error {
	for _, e := range entries {
		if err := insertAudit(ctx, tx, e); err != nil {
			return err
		}
	}
	return nil
}

// ---- resolver reads (access.Store) ------------------------------------------------------

// LoadSnapshot reads the organization state. Without an organization it
// answers an empty snapshot after one query.
func (s *EnterpriseStore) LoadSnapshot(ctx context.Context) (*access.Snapshot, error) {
	snap := &access.Snapshot{OrgRoles: map[uuid.UUID]string{}, Groups: map[uuid.UUID]*access.Group{},
		Memberships: map[uuid.UUID]map[uuid.UUID]string{}}
	err := s.pool.QueryRow(ctx, `SELECT name, slug, default_role FROM organizations`).
		Scan(&snap.Name, &snap.Slug, &snap.DefaultRole)
	if errors.Is(err, pgx.ErrNoRows) {
		return snap, nil
	}
	if err != nil {
		return nil, fmt.Errorf("enterprise: snapshot org: %w", errMap(err))
	}
	snap.Exists = true
	// One consistent view of members, groups and memberships.
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, fmt.Errorf("enterprise: snapshot tx: %w", errMap(err))
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := tx.QueryRow(ctx, `SELECT name, slug, default_role FROM organizations`).
		Scan(&snap.Name, &snap.Slug, &snap.DefaultRole); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return &access.Snapshot{OrgRoles: map[uuid.UUID]string{}, Groups: map[uuid.UUID]*access.Group{},
				Memberships: map[uuid.UUID]map[uuid.UUID]string{}}, nil
		}
		return nil, fmt.Errorf("enterprise: snapshot org: %w", errMap(err))
	}
	rows, err := tx.Query(ctx, `SELECT user_id, role FROM org_members`)
	if err != nil {
		return nil, fmt.Errorf("enterprise: snapshot org members: %w", errMap(err))
	}
	for rows.Next() {
		var u uuid.UUID
		var r string
		if err := rows.Scan(&u, &r); err != nil {
			rows.Close()
			return nil, err
		}
		snap.OrgRoles[u] = r
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT id, slug, name, parent_id, depth FROM groups`)
	if err != nil {
		return nil, fmt.Errorf("enterprise: snapshot groups: %w", errMap(err))
	}
	for rows.Next() {
		g := &access.Group{}
		if err := rows.Scan(&g.ID, &g.Slug, &g.Name, &g.ParentID, &g.Depth); err != nil {
			rows.Close()
			return nil, err
		}
		snap.Groups[g.ID] = g
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT group_id, user_id, role FROM group_members`)
	if err != nil {
		return nil, fmt.Errorf("enterprise: snapshot group members: %w", errMap(err))
	}
	defer rows.Close()
	for rows.Next() {
		var g, u uuid.UUID
		var r string
		if err := rows.Scan(&g, &u, &r); err != nil {
			return nil, err
		}
		if snap.Memberships[u] == nil {
			snap.Memberships[u] = map[uuid.UUID]string{}
		}
		snap.Memberships[u][g] = r
	}
	return snap, rows.Err()
}

// LoadBooks reads books with their roles and grants (three queries for
// any number of books).
func (s *EnterpriseStore) LoadBooks(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]*access.Book, error) {
	out := map[uuid.UUID]*access.Book{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `
SELECT id, kind, owner_user_id, owner_group_id, read_only, archived_at IS NOT NULL
  FROM vaults WHERE id = ANY($1::uuid[])`, ids)
	if err != nil {
		return nil, fmt.Errorf("enterprise: load books: %w", errMap(err))
	}
	for rows.Next() {
		b := &access.Book{Roles: map[uuid.UUID]domain.Role{}}
		if err := rows.Scan(&b.ID, &b.Kind, &b.Owner, &b.OwnerGroup, &b.ReadOnly, &b.Archived); err != nil {
			rows.Close()
			return nil, err
		}
		out[b.ID] = b
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return out, nil
	}
	rows, err = s.pool.Query(ctx, `
SELECT id, vault_id, name, capabilities, is_seed FROM vault_roles WHERE vault_id = ANY($1::uuid[])`, ids)
	if err != nil {
		return nil, fmt.Errorf("enterprise: load book roles: %w", errMap(err))
	}
	for rows.Next() {
		r, err := scanRole(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		if b := out[r.VaultID]; b != nil {
			b.Roles[r.ID] = r
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = s.pool.Query(ctx, `
SELECT id, vault_id, subject_kind, subject_id, role_id, no_inherit
  FROM book_grants WHERE vault_id = ANY($1::uuid[]) ORDER BY created_at, id`, ids)
	if err != nil {
		return nil, fmt.Errorf("enterprise: load grants: %w", errMap(err))
	}
	defer rows.Close()
	for rows.Next() {
		var g access.Grant
		var vault uuid.UUID
		var subject *uuid.UUID
		if err := rows.Scan(&g.ID, &vault, &g.SubjectKind, &subject, &g.RoleID, &g.NoInherit); err != nil {
			return nil, err
		}
		if subject != nil {
			g.SubjectID = *subject
		}
		if b := out[vault]; b != nil {
			b.Grants = append(b.Grants, g)
		}
	}
	return out, rows.Err()
}

const directRoleSelect = `
SELECT vr.id, vr.vault_id, vr.name, vr.capabilities, vr.is_seed, vm.user_id
  FROM vault_members vm
  JOIN vault_roles vr ON vr.id = vm.role_id AND vr.vault_id = vm.vault_id`

// DirectRole is the user's membership role in the book.
func (s *EnterpriseStore) DirectRole(ctx context.Context, vaultID, userID uuid.UUID) (domain.Role, error) {
	var r domain.Role
	var caps []byte
	var u uuid.UUID
	err := s.pool.QueryRow(ctx, directRoleSelect+` WHERE vm.vault_id = $1 AND vm.user_id = $2`, vaultID, userID).
		Scan(&r.ID, &r.VaultID, &r.Name, &caps, &r.IsSeed, &u)
	if err != nil {
		if errors.Is(errMap(err), domain.ErrNotFound) {
			return domain.Role{}, fmt.Errorf("enterprise: direct role: %w", domain.ErrNotFound)
		}
		return domain.Role{}, fmt.Errorf("enterprise: direct role: %w", errMap(err))
	}
	if r.Capabilities, err = unmarshalCaps(caps); err != nil {
		return domain.Role{}, err
	}
	return r, nil
}

func (s *EnterpriseStore) directRoles(ctx context.Context, where string, arg uuid.UUID, byVault bool) (map[uuid.UUID]domain.Role, error) {
	rows, err := s.pool.Query(ctx, directRoleSelect+where, arg)
	if err != nil {
		return nil, fmt.Errorf("enterprise: direct roles: %w", errMap(err))
	}
	defer rows.Close()
	out := map[uuid.UUID]domain.Role{}
	for rows.Next() {
		var r domain.Role
		var caps []byte
		var u uuid.UUID
		if err := rows.Scan(&r.ID, &r.VaultID, &r.Name, &caps, &r.IsSeed, &u); err != nil {
			return nil, err
		}
		if r.Capabilities, err = unmarshalCaps(caps); err != nil {
			return nil, err
		}
		if byVault {
			out[r.VaultID] = r
		} else {
			out[u] = r
		}
	}
	return out, rows.Err()
}

// DirectRoles lists a book's members (user → role).
func (s *EnterpriseStore) DirectRoles(ctx context.Context, vaultID uuid.UUID) (map[uuid.UUID]domain.Role, error) {
	return s.directRoles(ctx, ` WHERE vm.vault_id = $1`, vaultID, false)
}

// BooksDirectRoles lists the members of several books (book → user → role).
func (s *EnterpriseStore) BooksDirectRoles(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]map[uuid.UUID]domain.Role, error) {
	out := map[uuid.UUID]map[uuid.UUID]domain.Role{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, directRoleSelect+` WHERE vm.vault_id = ANY($1::uuid[])`, ids)
	if err != nil {
		return nil, fmt.Errorf("enterprise: books direct roles: %w", errMap(err))
	}
	defer rows.Close()
	for rows.Next() {
		var r domain.Role
		var caps []byte
		var u uuid.UUID
		if err := rows.Scan(&r.ID, &r.VaultID, &r.Name, &caps, &r.IsSeed, &u); err != nil {
			return nil, err
		}
		if r.Capabilities, err = unmarshalCaps(caps); err != nil {
			return nil, err
		}
		if out[r.VaultID] == nil {
			out[r.VaultID] = map[uuid.UUID]domain.Role{}
		}
		out[r.VaultID][u] = r
	}
	return out, rows.Err()
}

// UserDirectRoles lists a user's memberships (vault → role).
func (s *EnterpriseStore) UserDirectRoles(ctx context.Context, userID uuid.UUID) (map[uuid.UUID]domain.Role, error) {
	return s.directRoles(ctx, ` WHERE vm.user_id = $1`, userID, true)
}

// CandidateBooks lists every book the user may reach.
func (s *EnterpriseStore) CandidateBooks(ctx context.Context, userID uuid.UUID, groups, ancestors, ownedGroups []uuid.UUID, orgGrant bool) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `
SELECT m.vault_id FROM vault_members m WHERE m.user_id = $1
UNION
SELECT v.id FROM vaults v WHERE v.owner_user_id = $1
UNION
SELECT g.vault_id FROM book_grants g
 WHERE g.subject_kind = 'group'
   AND (g.subject_id = ANY($2::uuid[]) OR (NOT g.no_inherit AND g.subject_id = ANY($3::uuid[])))
UNION
SELECT g.vault_id FROM book_grants g WHERE g.subject_kind = 'org' AND $5
UNION
SELECT x.id FROM vaults x WHERE x.kind = 'group' AND x.owner_group_id = ANY($4::uuid[])`,
		userID, nonNilIDs(groups), nonNilIDs(ancestors), nonNilIDs(ownedGroups), orgGrant)
	if err != nil {
		return nil, fmt.Errorf("enterprise: candidate books: %w", errMap(err))
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

func nonNilIDs(ids []uuid.UUID) []uuid.UUID {
	if ids == nil {
		return []uuid.UUID{}
	}
	return ids
}

// ---- organization -------------------------------------------------------------------------

func (s *EnterpriseStore) GetOrg(ctx context.Context) (access.Org, error) {
	var o access.Org
	err := s.pool.QueryRow(ctx, `SELECT id, name, slug, default_role, audit_retention_days, created_at FROM organizations`).
		Scan(&o.ID, &o.Name, &o.Slug, &o.DefaultRole, &o.AuditRetentionDays, &o.CreatedAt)
	if err != nil {
		return access.Org{}, fmt.Errorf("enterprise: org: %w", errMap(err))
	}
	return o, nil
}

// CreateOrg creates the organization: every existing account becomes
// member, then owners become owner (§3.1).
func (s *EnterpriseStore) CreateOrg(ctx context.Context, o access.Org, owners []uuid.UUID, actor *uuid.UUID, e domain.AuditEntry) error {
	return s.tx(ctx, actor, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE organizations IN EXCLUSIVE MODE`); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM organizations)`).Scan(&exists); err != nil {
			return errMap(err)
		}
		if exists {
			return domain.ErrOrgExists
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO organizations (id, name, slug, default_role, audit_retention_days, created_by)
VALUES ($1, $2, $3, $4, $5, $6)`, o.ID, o.Name, o.Slug, o.DefaultRole, o.AuditRetentionDays, actor); err != nil {
			return fmt.Errorf("enterprise: create org: %w", errMap(err))
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO org_members (user_id, role)
SELECT id, CASE WHEN id = ANY($1::uuid[]) THEN 'owner' ELSE 'member' END FROM users
ON CONFLICT (user_id) DO UPDATE SET role = EXCLUDED.role`, owners); err != nil {
			return fmt.Errorf("enterprise: org members: %w", errMap(err))
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM org_members WHERE role = 'owner'`).Scan(&n); err != nil {
			return errMap(err)
		}
		if n == 0 {
			return fmt.Errorf("%w: at least one existing owner is required", domain.ErrValidation)
		}
		return insertAudit(ctx, tx, e)
	})
}

// UpdateOrg changes the name and/or default role.
func (s *EnterpriseStore) UpdateOrg(ctx context.Context, name, defaultRole *string, actor *uuid.UUID, e domain.AuditEntry) error {
	return s.tx(ctx, actor, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
UPDATE organizations SET name = COALESCE($1, name), default_role = COALESCE($2, default_role)`, name, defaultRole)
		if err != nil {
			return fmt.Errorf("enterprise: update org: %w", errMap(err))
		}
		if tag.RowsAffected() == 0 {
			return domain.ErrNotFound
		}
		return insertAudit(ctx, tx, e)
	})
}

// DeleteOrg removes the organization, refused while anything depends on
// it (§3.1, 409 org_in_use).
func (s *EnterpriseStore) DeleteOrg(ctx context.Context, actor *uuid.UUID, e domain.AuditEntry) error {
	return s.tx(ctx, actor, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE organizations IN EXCLUSIVE MODE`); err != nil {
			return err
		}
		var inUse bool
		if err := tx.QueryRow(ctx, `
SELECT EXISTS (SELECT 1 FROM groups)
    OR EXISTS (SELECT 1 FROM vaults WHERE kind IN ('group', 'org'))
    OR EXISTS (SELECT 1 FROM book_grants WHERE subject_kind = 'org')`).Scan(&inUse); err != nil {
			return errMap(err)
		}
		if inUse {
			return domain.ErrOrgInUse
		}
		tag, err := tx.Exec(ctx, `DELETE FROM organizations`)
		if err != nil {
			return fmt.Errorf("enterprise: delete org: %w", errMap(err))
		}
		if tag.RowsAffected() == 0 {
			return domain.ErrNotFound
		}
		if _, err := tx.Exec(ctx, `DELETE FROM org_members`); err != nil {
			return fmt.Errorf("enterprise: delete org members: %w", errMap(err))
		}
		return insertAudit(ctx, tx, e)
	})
}

// ListOrgMembers pages accounts by username with their org role.
func (s *EnterpriseStore) ListOrgMembers(ctx context.Context, q, after string, limit int) ([]access.OrgMemberRow, bool, error) {
	rows, err := s.pool.Query(ctx, `
SELECT u.id, u.username, u.display_name, m.role, u.disabled_at IS NOT NULL
  FROM org_members m JOIN users u ON u.id = m.user_id
 WHERE u.username > $1
   AND ($3 = '' OR u.username ILIKE $3 ESCAPE '\' OR u.display_name ILIKE $3 ESCAPE '\')
 ORDER BY u.username
 LIMIT $2`, after, limitArg(limit), likePattern(q))
	if err != nil {
		return nil, false, fmt.Errorf("enterprise: org members: %w", errMap(err))
	}
	return collectPage(rows, limit, func(r pgx.Rows) (access.OrgMemberRow, error) {
		var m access.OrgMemberRow
		err := r.Scan(&m.UserID, &m.Username, &m.DisplayName, &m.Role, &m.Disabled)
		return m, err
	})
}

// SetOrgRole changes one account's org role (the last-owner trigger
// refuses demoting the last owner).
func (s *EnterpriseStore) SetOrgRole(ctx context.Context, userID uuid.UUID, role string, actor *uuid.UUID, e domain.AuditEntry) (string, error) {
	var prev string
	err := s.tx(ctx, actor, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT role FROM org_members WHERE user_id = $1 FOR UPDATE`, userID).Scan(&prev); err != nil {
			return fmt.Errorf("enterprise: org role: %w", errMap(err))
		}
		if prev == role {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE org_members SET role = $2 WHERE user_id = $1`, userID, role); err != nil {
			return fmt.Errorf("enterprise: org role: %w", errMap(err))
		}
		return insertAudit(ctx, tx, e)
	})
	return prev, err
}

const bookMetaSelect = `
SELECT v.id, v.slug, v.name, v.kind, v.owner_user_id, COALESCE(o.username, ''),
       v.owner_group_id, COALESCE(g.slug, ''), COALESCE(g.name, ''), v.read_only, v.archived_at IS NOT NULL, v.created_at,
       (COALESCE((SELECT sum(octet_length(sn.state)) FROM note_yjs_snapshots sn WHERE sn.vault_id = v.id), 0)
      + COALESCE((SELECT sum(octet_length(up.update_blob)) FROM note_yjs_updates up WHERE up.vault_id = v.id), 0)
      + COALESCE((SELECT sum(f.size) FROM vault_files f WHERE f.vault_id = v.id AND f.op = 'put'), 0))::bigint,
       (SELECT count(*) FROM notes n WHERE n.vault_id = v.id),
       (SELECT count(*) FROM vault_files f WHERE f.vault_id = v.id AND f.op = 'put'),
       h.updated_at,
       (SELECT count(*) FROM vault_members m WHERE m.vault_id = v.id),
       (SELECT count(*) FROM book_grants bg WHERE bg.vault_id = v.id),
       (SELECT count(*) FROM vault_federations f WHERE f.vault_id = v.id AND f.status = 'active')
  FROM vaults v
  LEFT JOIN users o ON o.id = v.owner_user_id
  LEFT JOIN groups g ON g.id = v.owner_group_id
  LEFT JOIN vault_heads h ON h.vault_id = v.id`

func scanBookMeta(r pgx.Row) (access.BookMeta, error) {
	var b access.BookMeta
	err := r.Scan(&b.ID, &b.Slug, &b.Name, &b.Kind, &b.OwnerID, &b.OwnerUsername, &b.GroupID, &b.GroupSlug, &b.GroupName,
		&b.ReadOnly, &b.Archived, &b.CreatedAt, &b.Bytes, &b.Notes, &b.Attachments, &b.LastActivityAt,
		&b.Members, &b.Grants, &b.FederationLinks)
	if err != nil {
		return access.BookMeta{}, err
	}
	if b.Kind == domain.KindPersonal {
		// Metadata only (§7.1): a personal book has its owner and nothing
		// else to show.
		b.Members, b.Grants, b.FederationLinks = 0, 0, 0
	}
	return b, nil
}

// ListBookMeta pages books by slug for org admins (§3.3, §7.1).
func (s *EnterpriseStore) ListBookMeta(ctx context.Context, kind, q, after string, limit int) ([]access.BookMeta, bool, error) {
	rows, err := s.pool.Query(ctx, bookMetaSelect+`
 WHERE v.slug > $1 AND ($3 = '' OR v.kind = $3)
   AND ($4 = '' OR v.slug ILIKE $4 ESCAPE '\' OR v.name ILIKE $4 ESCAPE '\')
 ORDER BY v.slug
 LIMIT $2`, after, limitArg(limit), kind, likePattern(q))
	if err != nil {
		return nil, false, fmt.Errorf("enterprise: books: %w", errMap(err))
	}
	return collectPage(rows, limit, func(r pgx.Rows) (access.BookMeta, error) { return scanBookMeta(r) })
}

// GetBookMeta reads one book's metadata.
func (s *EnterpriseStore) GetBookMeta(ctx context.Context, vaultID uuid.UUID) (access.BookMeta, error) {
	b, err := scanBookMeta(s.pool.QueryRow(ctx, bookMetaSelect+` WHERE v.id = $1`, vaultID))
	if err != nil {
		return access.BookMeta{}, fmt.Errorf("enterprise: book: %w", errMap(err))
	}
	return b, nil
}

// ---- groups -------------------------------------------------------------------------------

const groupSelect = `
SELECT g.id, g.slug, g.name, g.parent_id, g.depth, g.description, g.created_at,
       (SELECT count(*) FROM group_members m WHERE m.group_id = g.id)
  FROM groups g`

func scanGroup(r pgx.Row) (access.GroupInfo, error) {
	var g access.GroupInfo
	err := r.Scan(&g.ID, &g.Slug, &g.Name, &g.ParentID, &g.Depth, &g.Description, &g.CreatedAt, &g.Members)
	return g, err
}

func (s *EnterpriseStore) ListGroups(ctx context.Context) ([]access.GroupInfo, error) {
	rows, err := s.pool.Query(ctx, groupSelect+` ORDER BY g.depth, g.slug`)
	if err != nil {
		return nil, fmt.Errorf("enterprise: groups: %w", errMap(err))
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (access.GroupInfo, error) { return scanGroup(r) })
}

func (s *EnterpriseStore) GetGroup(ctx context.Context, id uuid.UUID) (access.GroupInfo, error) {
	g, err := scanGroup(s.pool.QueryRow(ctx, groupSelect+` WHERE g.id = $1`, id))
	if err != nil {
		return access.GroupInfo{}, fmt.Errorf("enterprise: group: %w", errMap(err))
	}
	return g, nil
}

func (s *EnterpriseStore) GetGroupBySlug(ctx context.Context, slug string) (access.GroupInfo, error) {
	g, err := scanGroup(s.pool.QueryRow(ctx, groupSelect+` WHERE g.slug = $1`, slug))
	if err != nil {
		return access.GroupInfo{}, fmt.Errorf("enterprise: group: %w", errMap(err))
	}
	return g, nil
}

// treeParents reads every group's parent under the tree lock.
func treeParents(ctx context.Context, tx pgx.Tx) (map[uuid.UUID]*uuid.UUID, error) {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(groupTreeLock)); err != nil {
		return nil, fmt.Errorf("enterprise: tree lock: %w", err)
	}
	rows, err := tx.Query(ctx, `SELECT id, parent_id FROM groups`)
	if err != nil {
		return nil, fmt.Errorf("enterprise: tree: %w", errMap(err))
	}
	defer rows.Close()
	out := map[uuid.UUID]*uuid.UUID{}
	for rows.Next() {
		var id uuid.UUID
		var p *uuid.UUID
		if err := rows.Scan(&id, &p); err != nil {
			return nil, err
		}
		out[id] = p
	}
	return out, rows.Err()
}

func treeError(code string) error {
	switch code {
	case access.TreeCycle:
		return domain.ErrGroupCycle
	case access.TreeDepth:
		return domain.ErrGroupDepth
	case access.TreeExists:
		return domain.ErrGroupExists
	case access.TreeUnknownGroup:
		return domain.ErrUnknownGroup
	}
	return fmt.Errorf("%w: %s", domain.ErrValidation, code)
}

// CreateGroup inserts a group after the depth check, and adds firstOwner
// (when not nil) as its owner, in one transaction under the tree lock.
func (s *EnterpriseStore) CreateGroup(ctx context.Context, g access.GroupInfo, firstOwner *uuid.UUID, actor *uuid.UUID, entries []domain.AuditEntry) error {
	return s.tx(ctx, actor, func(tx pgx.Tx) error {
		parents, err := treeParents(ctx, tx)
		if err != nil {
			return err
		}
		depths, code := access.ApplyTree(parents, true, g.ID, g.ParentID)
		if code != "" {
			return treeError(code)
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO groups (id, slug, name, parent_id, depth, description, created_by)
VALUES ($1, $2, $3, $4, $5, $6, $7)`, g.ID, g.Slug, g.Name, g.ParentID, depths[g.ID], g.Description, actor); err != nil {
			if errors.Is(errMap(err), domain.ErrConflict) {
				return domain.ErrGroupExists
			}
			return fmt.Errorf("enterprise: create group: %w", errMap(err))
		}
		if firstOwner != nil {
			if _, err := tx.Exec(ctx, `
INSERT INTO group_members (group_id, user_id, role, added_by) VALUES ($1, $2, 'owner', $3)`, g.ID, *firstOwner, actor); err != nil {
				return fmt.Errorf("enterprise: create group owner: %w", errMap(err))
			}
		}
		return auditAll(ctx, tx, entries)
	})
}

// UpdateGroup changes the name and/or description.
func (s *EnterpriseStore) UpdateGroup(ctx context.Context, id uuid.UUID, name, description *string, actor *uuid.UUID, e domain.AuditEntry) error {
	return s.tx(ctx, actor, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
UPDATE groups SET name = COALESCE($2, name), description = COALESCE($3, description) WHERE id = $1`, id, name, description)
		if err != nil {
			return fmt.Errorf("enterprise: update group: %w", errMap(err))
		}
		if tag.RowsAffected() == 0 {
			return domain.ErrNotFound
		}
		return insertAudit(ctx, tx, e)
	})
}

// Reparent moves a group (with its subtree) under parent (nil = root),
// rewriting every depth that changed.
func (s *EnterpriseStore) Reparent(ctx context.Context, id uuid.UUID, parent *uuid.UUID, actor *uuid.UUID, e domain.AuditEntry) error {
	return s.tx(ctx, actor, func(tx pgx.Tx) error {
		parents, err := treeParents(ctx, tx)
		if err != nil {
			return err
		}
		depths, code := access.ApplyTree(parents, false, id, parent)
		if code != "" {
			return treeError(code)
		}
		// Depth CHECK (parent_id IS NULL) = (depth = 1) holds after both
		// writes; set depths first with the constraint deferred by doing
		// the parent update and depth together for the moved group.
		if _, err := tx.Exec(ctx, `UPDATE groups SET parent_id = $2, depth = $3 WHERE id = $1`, id, parent, depths[id]); err != nil {
			return fmt.Errorf("enterprise: reparent: %w", errMap(err))
		}
		for g, d := range depths {
			if g == id {
				continue
			}
			if _, err := tx.Exec(ctx, `UPDATE groups SET depth = $2 WHERE id = $1 AND depth <> $2`, g, d); err != nil {
				return fmt.Errorf("enterprise: reparent depths: %w", errMap(err))
			}
		}
		return insertAudit(ctx, tx, e)
	})
}

// DeleteGroup deletes a group with its memberships and grants (§4.3);
// refused while it has sub-groups or owns books.
func (s *EnterpriseStore) DeleteGroup(ctx context.Context, id uuid.UUID, actor *uuid.UUID, e domain.AuditEntry) error {
	return s.tx(ctx, actor, func(tx pgx.Tx) error {
		if _, err := treeParents(ctx, tx); err != nil {
			return err
		}
		var children, books bool
		if err := tx.QueryRow(ctx, `
SELECT EXISTS (SELECT 1 FROM groups WHERE parent_id = $1),
       EXISTS (SELECT 1 FROM vaults WHERE owner_group_id = $1)`, id).Scan(&children, &books); err != nil {
			return errMap(err)
		}
		if children {
			return domain.ErrGroupHasChildren
		}
		if books {
			return domain.ErrGroupOwnsBooks
		}
		tag, err := tx.Exec(ctx, `DELETE FROM groups WHERE id = $1`, id)
		if err != nil {
			return fmt.Errorf("enterprise: delete group: %w", errMap(err))
		}
		if tag.RowsAffected() == 0 {
			return domain.ErrNotFound
		}
		return insertAudit(ctx, tx, e)
	})
}

// GroupMembers lists a group's members by username.
func (s *EnterpriseStore) GroupMembers(ctx context.Context, id uuid.UUID) ([]access.GroupMemberRow, error) {
	rows, err := s.pool.Query(ctx, `
SELECT m.group_id, m.user_id, u.username, u.display_name, m.role, m.manual, m.idp_provider_id IS NOT NULL, m.added_at
  FROM group_members m JOIN users u ON u.id = m.user_id
 WHERE m.group_id = $1
 ORDER BY u.username`, id)
	if err != nil {
		return nil, fmt.Errorf("enterprise: group members: %w", errMap(err))
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (access.GroupMemberRow, error) {
		var m access.GroupMemberRow
		err := r.Scan(&m.GroupID, &m.UserID, &m.Username, &m.DisplayName, &m.Role, &m.Manual, &m.IdP, &m.AddedAt)
		return m, err
	})
}

// UserGroups lists the groups a user belongs to.
func (s *EnterpriseStore) UserGroups(ctx context.Context, userID uuid.UUID) ([]access.UserGroup, error) {
	rows, err := s.pool.Query(ctx, `
SELECT g.id, g.slug, g.name, g.parent_id, g.depth, g.description, g.created_at,
       (SELECT count(*) FROM group_members x WHERE x.group_id = g.id), m.role
  FROM group_members m JOIN groups g ON g.id = m.group_id
 WHERE m.user_id = $1
 ORDER BY g.slug`, userID)
	if err != nil {
		return nil, fmt.Errorf("enterprise: user groups: %w", errMap(err))
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (access.UserGroup, error) {
		var ug access.UserGroup
		g := &ug.Group
		err := r.Scan(&g.ID, &g.Slug, &g.Name, &g.ParentID, &g.Depth, &g.Description, &g.CreatedAt, &g.Members, &ug.Role)
		return ug, err
	})
}

// lastOwnerOfBookGroup reports whether user is the only owner of a group
// that owns books.
func lastOwnerOfBookGroup(ctx context.Context, tx pgx.Tx, group, user uuid.UUID) (bool, error) {
	var last bool
	err := tx.QueryRow(ctx, `
SELECT EXISTS (SELECT 1 FROM vaults WHERE owner_group_id = $1)
   AND EXISTS (SELECT 1 FROM group_members WHERE group_id = $1 AND user_id = $2 AND role = 'owner')
   AND NOT EXISTS (SELECT 1 FROM group_members WHERE group_id = $1 AND user_id <> $2 AND role = 'owner')`,
		group, user).Scan(&last)
	return last, errMap(err)
}

// SetGroupMember adds a member or changes their role (upsert). The last
// owner of a group that owns books cannot be demoted unless force (an org
// admin acting, §4.3). Returns the previous role ("" when added).
func (s *EnterpriseStore) SetGroupMember(ctx context.Context, group, user uuid.UUID, role string, force bool, actor *uuid.UUID, entries []domain.AuditEntry) (string, error) {
	var prev string
	err := s.tx(ctx, actor, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM groups WHERE id = $1 FOR UPDATE`, group); err != nil {
			return errMap(err)
		}
		err := tx.QueryRow(ctx, `SELECT role FROM group_members WHERE group_id = $1 AND user_id = $2`, group, user).Scan(&prev)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return errMap(err)
		}
		if prev == role {
			return nil
		}
		if prev == access.GroupOwner && !force {
			last, err := lastOwnerOfBookGroup(ctx, tx, group, user)
			if err != nil {
				return err
			}
			if last {
				return domain.ErrLastGroupOwner
			}
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO group_members (group_id, user_id, role, added_by) VALUES ($1, $2, $3, $4)
ON CONFLICT (group_id, user_id) DO UPDATE SET role = EXCLUDED.role, manual = TRUE`, group, user, role, actor); err != nil {
			return fmt.Errorf("enterprise: set group member: %w", errMap(err))
		}
		return auditAll(ctx, tx, entries)
	})
	return prev, err
}

// RemoveGroupMember removes a membership. The last owner of a group that
// owns books stays unless force (§4.3). Books of the group the removed
// user owned move to their next owner (§5.3) in the same transaction.
func (s *EnterpriseStore) RemoveGroupMember(ctx context.Context, group, user uuid.UUID, force bool, actor *uuid.UUID, entries func(prev string, moved []access.OwnerTransfer) []domain.AuditEntry) ([]access.OwnerTransfer, error) {
	var moved []access.OwnerTransfer
	err := s.tx(ctx, actor, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM groups WHERE id = $1 FOR UPDATE`, group); err != nil {
			return errMap(err)
		}
		var prev string
		if err := tx.QueryRow(ctx, `SELECT role FROM group_members WHERE group_id = $1 AND user_id = $2`, group, user).Scan(&prev); err != nil {
			return fmt.Errorf("enterprise: group member: %w", errMap(err))
		}
		if prev == access.GroupOwner && !force {
			last, err := lastOwnerOfBookGroup(ctx, tx, group, user)
			if err != nil {
				return err
			}
			if last {
				return domain.ErrLastGroupOwner
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM group_members WHERE group_id = $1 AND user_id = $2`, group, user); err != nil {
			return fmt.Errorf("enterprise: remove group member: %w", errMap(err))
		}
		var err error
		if moved, err = moveOwnedBooks(ctx, tx, user, &group); err != nil {
			return err
		}
		return auditAll(ctx, tx, entries(prev, moved))
	})
	return moved, err
}

// moveOwnedBooks moves the group books of group (or, with group nil, every
// group and org book) owned by user to the next owner of §5.3: the
// longest-standing owner of the owning group, else its longest-standing
// maintainer, else the longest-standing org owner; org books go to the
// longest-standing org owner. The new owner gets a direct Admin
// membership. Books without a candidate stay put.
func moveOwnedBooks(ctx context.Context, tx pgx.Tx, user uuid.UUID, group *uuid.UUID) ([]access.OwnerTransfer, error) {
	rows, err := tx.Query(ctx, `
SELECT v.id, v.kind, v.owner_group_id FROM vaults v
 WHERE v.owner_user_id = $1 AND v.kind IN ('group', 'org')
   AND ($2::uuid IS NULL OR v.owner_group_id = $2)
 FOR UPDATE`, user, group)
	if err != nil {
		return nil, fmt.Errorf("enterprise: owned books: %w", errMap(err))
	}
	type book struct {
		id    uuid.UUID
		kind  string
		group *uuid.UUID
	}
	var books []book
	for rows.Next() {
		var b book
		if err := rows.Scan(&b.id, &b.kind, &b.group); err != nil {
			rows.Close()
			return nil, err
		}
		books = append(books, b)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var moved []access.OwnerTransfer
	for _, b := range books {
		var next uuid.UUID
		err := tx.QueryRow(ctx, `
SELECT c.user_id FROM (
  SELECT m.user_id, CASE m.role WHEN 'owner' THEN 0 ELSE 1 END AS rank, m.added_at
    FROM group_members m JOIN users u ON u.id = m.user_id AND u.disabled_at IS NULL
   WHERE $2::uuid IS NOT NULL AND m.group_id = $2 AND m.user_id <> $1 AND m.role IN ('owner', 'maintainer')
  UNION ALL
  SELECT o.user_id, 2, o.added_at
    FROM org_members o JOIN users u ON u.id = o.user_id AND u.disabled_at IS NULL
   WHERE o.role = 'owner' AND o.user_id <> $1
) c ORDER BY c.rank, c.added_at, c.user_id LIMIT 1`, user, b.group).Scan(&next)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("enterprise: next owner: %w", errMap(err))
		}
		if _, err := tx.Exec(ctx, `UPDATE vaults SET owner_user_id = $2 WHERE id = $1`, b.id, next); err != nil {
			return nil, fmt.Errorf("enterprise: move owner: %w", errMap(err))
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO vault_members (vault_id, user_id, role_id)
SELECT $1, $2, r.id FROM vault_roles r WHERE r.vault_id = $1 AND r.is_seed AND r.name = 'Admin'
ON CONFLICT (vault_id, user_id) DO UPDATE SET role_id = EXCLUDED.role_id`, b.id, next); err != nil {
			return nil, fmt.Errorf("enterprise: new owner admin: %w", errMap(err))
		}
		// The former owner's direct row goes: from here they reach the book
		// only through the grants that still cover them (group, org).
		if _, err := tx.Exec(ctx, `DELETE FROM vault_members WHERE vault_id = $1 AND user_id = $2`, b.id, user); err != nil {
			return nil, fmt.Errorf("enterprise: former owner row: %w", errMap(err))
		}
		moved = append(moved, access.OwnerTransfer{VaultID: b.id, OldOwner: user, NewOwner: next})
	}
	return moved, nil
}

// MoveOwnedBooks moves every group and org book the user owns (erasure).
func (s *EnterpriseStore) MoveOwnedBooks(ctx context.Context, user uuid.UUID, entries func([]access.OwnerTransfer) []domain.AuditEntry) ([]access.OwnerTransfer, error) {
	var moved []access.OwnerTransfer
	err := s.tx(ctx, nil, func(tx pgx.Tx) error {
		var err error
		if moved, err = moveOwnedBooks(ctx, tx, user, nil); err != nil {
			return err
		}
		return auditAll(ctx, tx, entries(moved))
	})
	return moved, err
}

// GroupGrantBooks lists the books granted to the group or to an ancestor
// whose grant inherits, plus the books it owns (matrix by group).
func (s *EnterpriseStore) GroupGrantBooks(ctx context.Context, group uuid.UUID, ancestors []uuid.UUID) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `
SELECT vault_id FROM book_grants WHERE subject_kind = 'group' AND subject_id = $1
UNION
SELECT vault_id FROM book_grants WHERE subject_kind = 'group' AND NOT no_inherit AND subject_id = ANY($2::uuid[])
UNION
SELECT id FROM vaults WHERE owner_group_id = $1`, group, nonNilIDs(ancestors))
	if err != nil {
		return nil, fmt.Errorf("enterprise: group books: %w", errMap(err))
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

// ---- grants -------------------------------------------------------------------------------

const grantSelect = `
SELECT bg.id, bg.vault_id, bg.subject_kind, bg.subject_id, COALESCE(bg.subject_ref, ''), COALESCE(g.slug, ''), COALESCE(g.name, ''),
       bg.role_id, r.name, bg.no_inherit, bg.created_at
  FROM book_grants bg
  JOIN vault_roles r ON r.id = bg.role_id
  LEFT JOIN groups g ON g.id = bg.subject_id`

func scanGrant(r pgx.Row) (access.GrantRow, error) {
	var g access.GrantRow
	err := r.Scan(&g.ID, &g.VaultID, &g.SubjectKind, &g.SubjectID, &g.SubjectRef, &g.GroupSlug, &g.GroupName, &g.RoleID, &g.RoleName, &g.NoInherit, &g.CreatedAt)
	return g, err
}

func (s *EnterpriseStore) ListGrants(ctx context.Context, vaultID uuid.UUID) ([]access.GrantRow, error) {
	rows, err := s.pool.Query(ctx, grantSelect+` WHERE bg.vault_id = $1 ORDER BY bg.created_at, bg.id`, vaultID)
	if err != nil {
		return nil, fmt.Errorf("enterprise: grants: %w", errMap(err))
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (access.GrantRow, error) { return scanGrant(r) })
}

func (s *EnterpriseStore) GetGrant(ctx context.Context, vaultID, id uuid.UUID) (access.GrantRow, error) {
	g, err := scanGrant(s.pool.QueryRow(ctx, grantSelect+` WHERE bg.vault_id = $1 AND bg.id = $2`, vaultID, id))
	if err != nil {
		return access.GrantRow{}, fmt.Errorf("enterprise: grant: %w", errMap(err))
	}
	return g, nil
}

// FindGrant returns the grant of (vault, subject), domain.ErrNotFound
// when none.
func (s *EnterpriseStore) FindGrant(ctx context.Context, vaultID uuid.UUID, kind string, subject *uuid.UUID) (access.GrantRow, error) {
	g, err := scanGrant(s.pool.QueryRow(ctx, grantSelect+`
 WHERE bg.vault_id = $1 AND bg.subject_kind = $2 AND bg.subject_id IS NOT DISTINCT FROM $3`, vaultID, kind, subject))
	if err != nil {
		return access.GrantRow{}, fmt.Errorf("enterprise: grant: %w", errMap(err))
	}
	return g, nil
}

// FindRemoteGrant returns the remote_group grant of (vault, ref).
func (s *EnterpriseStore) FindRemoteGrant(ctx context.Context, vaultID uuid.UUID, ref string) (access.GrantRow, error) {
	g, err := scanGrant(s.pool.QueryRow(ctx, grantSelect+`
 WHERE bg.vault_id = $1 AND bg.subject_kind = 'remote_group' AND bg.subject_ref = $2`, vaultID, ref))
	if err != nil {
		return access.GrantRow{}, fmt.Errorf("enterprise: grant: %w", errMap(err))
	}
	return g, nil
}

// RemoteGrants lists a book's remote_group grants (E6 control state).
func (s *EnterpriseStore) RemoteGrants(ctx context.Context, vaultID uuid.UUID) ([]access.GrantRow, error) {
	rows, err := s.pool.Query(ctx, grantSelect+` WHERE bg.vault_id = $1 AND bg.subject_kind = 'remote_group' ORDER BY bg.subject_ref`, vaultID)
	if err != nil {
		return nil, fmt.Errorf("enterprise: remote grants: %w", errMap(err))
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (access.GrantRow, error) { return scanGrant(r) })
}

// PutGrant creates the grant of (vault, subject) or changes its role and
// inheritance. Returns the stored row and whether it was created.
func (s *EnterpriseStore) PutGrant(ctx context.Context, g access.GrantRow, actor *uuid.UUID, entry func(created bool, prev access.GrantRow) domain.AuditEntry) (access.GrantRow, bool, error) {
	var out access.GrantRow
	var created bool
	err := s.tx(ctx, actor, func(tx pgx.Tx) error {
		var kindNow string
		if err := tx.QueryRow(ctx, `SELECT kind FROM vaults WHERE id = $1 FOR UPDATE`, g.VaultID).Scan(&kindNow); err != nil {
			return fmt.Errorf("enterprise: grant vault: %w", errMap(err))
		}
		if kindNow == domain.KindPersonal {
			return domain.ErrBookKind
		}
		prev, err := scanGrant(tx.QueryRow(ctx, grantSelect+`
 WHERE bg.vault_id = $1 AND bg.subject_kind = $2 AND bg.subject_id IS NOT DISTINCT FROM $3
   AND bg.subject_ref IS NOT DISTINCT FROM $4 FOR UPDATE OF bg`,
			g.VaultID, g.SubjectKind, g.SubjectID, refOrNil(g.SubjectRef)))
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			created = true
			if g.ID == uuid.Nil {
				g.ID = uuid.New()
			}
			if _, err := tx.Exec(ctx, `
INSERT INTO book_grants (id, vault_id, subject_kind, subject_id, subject_ref, role_id, no_inherit, created_by)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, g.ID, g.VaultID, g.SubjectKind, g.SubjectID, refOrNil(g.SubjectRef), g.RoleID, g.NoInherit, actor); err != nil {
				return fmt.Errorf("enterprise: create grant: %w", errMap(err))
			}
		case err != nil:
			return errMap(err)
		default:
			g.ID = prev.ID
			if _, err := tx.Exec(ctx, `UPDATE book_grants SET role_id = $2, no_inherit = $3 WHERE id = $1`,
				g.ID, g.RoleID, g.NoInherit); err != nil {
				return fmt.Errorf("enterprise: update grant: %w", errMap(err))
			}
		}
		if out, err = scanGrant(tx.QueryRow(ctx, grantSelect+` WHERE bg.id = $1`, g.ID)); err != nil {
			return errMap(err)
		}
		return insertAudit(ctx, tx, entry(created, prev))
	})
	return out, created, err
}

// DeleteGrant removes one grant of the book.
func (s *EnterpriseStore) DeleteGrant(ctx context.Context, vaultID, id uuid.UUID, actor *uuid.UUID, entry func(access.GrantRow) domain.AuditEntry) error {
	return s.tx(ctx, actor, func(tx pgx.Tx) error {
		g, err := scanGrant(tx.QueryRow(ctx, grantSelect+` WHERE bg.vault_id = $1 AND bg.id = $2 FOR UPDATE OF bg`, vaultID, id))
		if err != nil {
			return fmt.Errorf("enterprise: grant: %w", errMap(err))
		}
		if _, err := tx.Exec(ctx, `DELETE FROM book_grants WHERE id = $1`, id); err != nil {
			return fmt.Errorf("enterprise: delete grant: %w", errMap(err))
		}
		return insertAudit(ctx, tx, entry(g))
	})
}

// ---- book kinds, read-only, self-add -------------------------------------------------------

// PersonalBlocker returns why a standard book cannot become personal
// (§5.4), "" when it can.
func (s *EnterpriseStore) PersonalBlocker(ctx context.Context, vaultID uuid.UUID) (string, error) {
	var members, grants, invites, feds, tokens int
	err := s.pool.QueryRow(ctx, `
SELECT (SELECT count(*) FROM vault_members WHERE vault_id = $1),
       (SELECT count(*) FROM book_grants WHERE vault_id = $1),
       (SELECT count(*) FROM invites WHERE vault_id = $1 AND revoked_at IS NULL AND expires_at > NOW() AND use_count < max_uses),
       (SELECT count(*) FROM vault_federations WHERE vault_id = $1 AND status = 'active'),
       (SELECT count(*) FROM agent_tokens WHERE revoked_at IS NULL AND $1 = ANY(books))`, vaultID).
		Scan(&members, &grants, &invites, &feds, &tokens)
	if err != nil {
		return "", fmt.Errorf("enterprise: personal check: %w", errMap(err))
	}
	switch {
	case members > 1:
		return "members", nil
	case grants > 0:
		return "grants", nil
	case invites > 0:
		return "invites", nil
	case feds > 0:
		return "federation", nil
	case tokens > 0:
		return "agent_tokens", nil
	}
	return "", nil
}

// SetBookKind writes a book's kind and owning group with its audit row.
func (s *EnterpriseStore) SetBookKind(ctx context.Context, vaultID uuid.UUID, kind string, group *uuid.UUID, actor *uuid.UUID, e domain.AuditEntry) error {
	return s.tx(ctx, actor, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE vaults SET kind = $2, owner_group_id = $3 WHERE id = $1`, vaultID, kind, group)
		if err != nil {
			return fmt.Errorf("enterprise: set kind: %w", errMap(err))
		}
		if tag.RowsAffected() == 0 {
			return domain.ErrNotFound
		}
		if kind == domain.KindPersonal {
			// Defence in depth (§5.1): nothing but the owner stays.
			if _, err := tx.Exec(ctx, `DELETE FROM book_grants WHERE vault_id = $1`, vaultID); err != nil {
				return errMap(err)
			}
		}
		return insertAudit(ctx, tx, e)
	})
}

// SetReadOnly writes the read-only flag with its audit row.
func (s *EnterpriseStore) SetReadOnly(ctx context.Context, vaultID uuid.UUID, readOnly bool, actor *uuid.UUID, e domain.AuditEntry) error {
	return s.tx(ctx, actor, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE vaults SET read_only = $2 WHERE id = $1`, vaultID, readOnly)
		if err != nil {
			return fmt.Errorf("enterprise: read only: %w", errMap(err))
		}
		if tag.RowsAffected() == 0 {
			return domain.ErrNotFound
		}
		return insertAudit(ctx, tx, e)
	})
}

// SetMember adds or re-roles a direct membership (org self-add, §7.3).
// Returns the previous role id (nil when added).
func (s *EnterpriseStore) SetMember(ctx context.Context, vaultID, userID, roleID uuid.UUID, actor *uuid.UUID, e domain.AuditEntry) (*uuid.UUID, error) {
	var prev *uuid.UUID
	err := s.tx(ctx, actor, func(tx pgx.Tx) error {
		var p uuid.UUID
		err := tx.QueryRow(ctx, `SELECT role_id FROM vault_members WHERE vault_id = $1 AND user_id = $2 FOR UPDATE`, vaultID, userID).Scan(&p)
		if err == nil {
			prev = &p
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return errMap(err)
		}
		tag, err := tx.Exec(ctx, `
INSERT INTO vault_members (vault_id, user_id, role_id, joined_at)
SELECT $1, $2, r.id, NOW() FROM vault_roles r WHERE r.id = $3 AND r.vault_id = $1
ON CONFLICT (vault_id, user_id) DO UPDATE SET role_id = EXCLUDED.role_id`, vaultID, userID, roleID)
		if err != nil {
			return fmt.Errorf("enterprise: set member: %w", errMap(err))
		}
		if tag.RowsAffected() == 0 {
			return domain.ErrUnknownRole
		}
		return insertAudit(ctx, tx, e)
	})
	return prev, err
}

const (
	mirrorHere = `EXISTS (SELECT 1 FROM vault_federations f WHERE f.vault_id = v.id
  AND f.role = 'follower' AND f.mode = 'mirror' AND f.promoted_at IS NULL)`
	followerHere = `EXISTS (SELECT 1 FROM vault_federations f WHERE f.vault_id = v.id
  AND f.role = 'follower' AND f.status = 'active')`
)

// ChangeBookMember is one admin membership change
// (docs/SPEC-ADMIN.md §2.11 rule 11): it locks the book's row, reads the
// state, and lets decide refuse it, call it a no-op (nil entry) or give
// its audit row. roleID nil removes the direct role. It returns the state
// the change was decided on, with JoinedAt set for a new member.
func (s *EnterpriseStore) ChangeBookMember(ctx context.Context, vaultID, userID uuid.UUID, roleID, actor *uuid.UUID,
	decide func(access.BookMemberState) (*domain.AuditEntry, error)) (access.BookMemberState, error) {
	var st access.BookMemberState
	err := s.tx(ctx, actor, func(tx pgx.Tx) error {
		b, err := lockBook(ctx, tx, vaultID)
		if err != nil {
			return fmt.Errorf("enterprise: book member: %w", err)
		}
		st = access.BookMemberState{Kind: b.kind, Owner: b.owner, Archived: b.archived}
		if err := tx.QueryRow(ctx, `SELECT `+mirrorHere+`, `+followerHere+` FROM vaults v WHERE v.id = $1`, vaultID).
			Scan(&st.Mirror, &st.Follower); err != nil {
			return errMap(err)
		}
		err = tx.QueryRow(ctx, `SELECT username, display_name, disabled_at IS NOT NULL FROM users WHERE id = $1`, userID).
			Scan(&st.Username, &st.DisplayName, &st.UserDisabled)
		if err == nil {
			st.UserFound = true
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return errMap(err)
		}
		cur, err := scanRole(tx.QueryRow(ctx, memberRoleSelect, vaultID, userID))
		if err == nil {
			st.Current = &cur
			if err := tx.QueryRow(ctx, `SELECT joined_at FROM vault_members WHERE vault_id = $1 AND user_id = $2`, vaultID, userID).
				Scan(&st.JoinedAt); err != nil {
				return errMap(err)
			}
		} else if !errors.Is(errMap(err), domain.ErrNotFound) {
			return errMap(err)
		}
		if roleID != nil {
			r, err := scanRole(tx.QueryRow(ctx, `SELECT id, vault_id, name, capabilities, is_seed FROM vault_roles WHERE vault_id = $1 AND id = $2`, vaultID, *roleID))
			if err == nil {
				st.Target = &r
			} else if !errors.Is(errMap(err), domain.ErrNotFound) {
				return errMap(err)
			}
		}
		if st.OtherAdmins, err = otherAdmins(ctx, tx, vaultID, userID); err != nil {
			return err
		}
		e, err := decide(st)
		if err != nil || e == nil {
			return err
		}
		switch {
		case roleID == nil:
			_, err = tx.Exec(ctx, `DELETE FROM vault_members WHERE vault_id = $1 AND user_id = $2`, vaultID, userID)
		case st.Current != nil:
			_, err = tx.Exec(ctx, `UPDATE vault_members SET role_id = $3 WHERE vault_id = $1 AND user_id = $2`, vaultID, userID, *roleID)
		default:
			if err = tx.QueryRow(ctx, `INSERT INTO vault_members (vault_id, user_id, role_id, joined_at, invited_by)
VALUES ($1, $2, $3, NOW(), $4) RETURNING joined_at`, vaultID, userID, *roleID, actor).Scan(&st.JoinedAt); err == nil {
				// The invite they had is answered.
				_, err = tx.Exec(ctx, `DELETE FROM invites WHERE vault_id = $1 AND invitee_user_id = $2
  AND revoked_at IS NULL AND expires_at > NOW() AND use_count < max_uses`, vaultID, userID)
			}
		}
		if err != nil {
			return fmt.Errorf("enterprise: book member: %w", errMap(err))
		}
		return insertAudit(ctx, tx, *e)
	})
	return st, err
}

// BookNames pages the given books by slug then id, for one person: a
// personal book only for its owner.
func (s *EnterpriseStore) BookNames(ctx context.Context, ids []uuid.UUID, user uuid.UUID, q, afterSlug string, afterID uuid.UUID, limit int) ([]access.BookName, bool, error) {
	rows, err := s.pool.Query(ctx, `
SELECT v.id, v.slug, v.name, v.kind, `+mirrorHere+`, `+followerHere+`
  FROM vaults v
 WHERE v.id = ANY($1::uuid[]) AND (v.kind <> 'personal' OR v.owner_user_id = $2)
   AND ($3 = '' OR v.slug ILIKE $3 ESCAPE '\' OR v.name ILIKE $3 ESCAPE '\')
   AND ($4 = '' OR (v.slug, v.id) > ($4, $5::uuid))
 ORDER BY v.slug, v.id
 LIMIT $6`, nonNilIDs(ids), user, likePattern(q), afterSlug, afterID, limitArg(limit))
	if err != nil {
		return nil, false, fmt.Errorf("enterprise: book names: %w", errMap(err))
	}
	return collectPage(rows, limit, func(r pgx.Rows) (access.BookName, error) {
		var b access.BookName
		err := r.Scan(&b.ID, &b.Slug, &b.Name, &b.Kind, &b.Mirror, &b.Follower)
		return b, err
	})
}

// RoleByName finds a role of the book by name (case-sensitive).
func (s *EnterpriseStore) RoleByName(ctx context.Context, vaultID uuid.UUID, name string) (domain.Role, error) {
	row := s.pool.QueryRow(ctx, `SELECT id, vault_id, name, capabilities, is_seed FROM vault_roles WHERE vault_id = $1 AND name = $2`,
		vaultID, strings.TrimSpace(name))
	r, err := scanRole(row)
	if err != nil {
		return domain.Role{}, fmt.Errorf("enterprise: role: %w", errMap(err))
	}
	return r, nil
}

// RoleByID finds a role of the book by id.
func (s *EnterpriseStore) RoleByID(ctx context.Context, vaultID, roleID uuid.UUID) (domain.Role, error) {
	row := s.pool.QueryRow(ctx, `SELECT id, vault_id, name, capabilities, is_seed FROM vault_roles WHERE vault_id = $1 AND id = $2`,
		vaultID, roleID)
	r, err := scanRole(row)
	if err != nil {
		return domain.Role{}, fmt.Errorf("enterprise: role: %w", errMap(err))
	}
	return r, nil
}

// IsFederated reports whether the book has any federation link.
func (s *EnterpriseStore) IsFederated(ctx context.Context, vaultID uuid.UUID) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM vault_federations WHERE vault_id = $1 AND status = 'active')`, vaultID).Scan(&ok)
	return ok, errMap(err)
}

// UserExists reports whether an account exists and is not disabled.
func (s *EnterpriseStore) ActiveUser(ctx context.Context, userID uuid.UUID) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND disabled_at IS NULL)`, userID).Scan(&ok)
	return ok, errMap(err)
}

// RecordAudit writes one audit row outside any change.
func (s *EnterpriseStore) RecordAudit(ctx context.Context, e domain.AuditEntry) error {
	return insertAudit(ctx, s.pool, e)
}

func refOrNil(ref string) any {
	if ref == "" {
		return nil
	}
	return ref
}
