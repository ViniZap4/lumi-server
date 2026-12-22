package pg

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ViniZap4/lumi-server/internal/access"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/members"
)

// MemberStore persists vault membership rows.
type MemberStore struct {
	pool *pgxpool.Pool
}

func NewMemberStore(pool *pgxpool.Pool) *MemberStore {
	return &MemberStore{pool: pool}
}

func (s *MemberStore) Add(ctx context.Context, m domain.Member) error {
	const q = `
INSERT INTO vault_members (vault_id, user_id, role_id, joined_at, invited_by)
SELECT $1::uuid, $2::uuid, $3::uuid, $4::timestamptz, $5::uuid
 WHERE EXISTS (SELECT 1 FROM vault_roles WHERE id = $3::uuid AND vault_id = $1::uuid)`
	tag, err := s.pool.Exec(ctx, q, m.VaultID, m.UserID, m.RoleID, m.JoinedAt, m.InvitedBy)
	if err != nil {
		return fmt.Errorf("member store: add: %w", errMap(err))
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("member store: add: %w: role does not belong to vault", domain.ErrValidation)
	}
	return nil
}

// lockedBook is a vaults row held FOR UPDATE: every change that can take
// a book's last Admin away holds it, so two of them cannot cross
// (docs/SPEC-ADMIN.md §2.11 rule 11).
type lockedBook struct {
	kind     string
	owner    uuid.UUID
	archived bool
}

func lockBook(ctx context.Context, tx pgx.Tx, vaultID uuid.UUID) (lockedBook, error) {
	var b lockedBook
	err := tx.QueryRow(ctx, `SELECT kind, owner_user_id, archived_at IS NOT NULL FROM vaults WHERE id = $1 FOR UPDATE`, vaultID).
		Scan(&b.kind, &b.owner, &b.archived)
	return b, errMap(err)
}

// otherAdmins counts the holders of the seed Admin role except the user.
func otherAdmins(ctx context.Context, tx pgx.Tx, vaultID, userID uuid.UUID) (int, error) {
	var n int
	err := tx.QueryRow(ctx, `
SELECT count(*) FROM vault_members m
  JOIN vault_roles r ON r.id = m.role_id AND r.vault_id = m.vault_id
 WHERE m.vault_id = $1 AND m.user_id <> $2 AND r.is_seed AND r.name = 'Admin'`, vaultID, userID).Scan(&n)
	return n, errMap(err)
}

const memberRoleSelect = `
SELECT r.id, r.vault_id, r.name, r.capabilities, r.is_seed
  FROM vault_members m
  JOIN vault_roles r ON r.id = m.role_id AND r.vault_id = m.vault_id
 WHERE m.vault_id = $1 AND m.user_id = $2`

// keepAdmin locks the book and refuses to take the seed Admin role from
// its owner or from its only holder.
func keepAdmin(ctx context.Context, tx pgx.Tx, vaultID, userID uuid.UUID) error {
	b, err := lockBook(ctx, tx, vaultID)
	if err != nil {
		return err
	}
	cur, err := scanRole(tx.QueryRow(ctx, memberRoleSelect, vaultID, userID))
	if err != nil {
		return errMap(err)
	}
	if b.owner == userID {
		return members.ErrOwnerProtection{VaultID: vaultID, UserID: userID}
	}
	if !access.IsSeedAdmin(&cur) {
		return nil
	}
	n, err := otherAdmins(ctx, tx, vaultID, userID)
	if err != nil {
		return err
	}
	if n == 0 {
		return members.ErrSoleAdminProtection{VaultID: vaultID, UserID: userID}
	}
	return nil
}

// Remove deletes a membership; never the owner's nor the only Admin's.
func (s *MemberStore) Remove(ctx context.Context, vaultID, userID uuid.UUID) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if err := keepAdmin(ctx, tx, vaultID, userID); err != nil {
			return fmt.Errorf("member store: remove: %w", err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM vault_members WHERE vault_id = $1 AND user_id = $2`, vaultID, userID); err != nil {
			return fmt.Errorf("member store: remove: %w", errMap(err))
		}
		return nil
	})
}

// ChangeRole re-roles a member; the owner and the only Admin keep the
// seed Admin role.
func (s *MemberStore) ChangeRole(ctx context.Context, vaultID, userID, newRoleID uuid.UUID) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := lockBook(ctx, tx, vaultID); err != nil {
			return fmt.Errorf("member store: change role: %w", err)
		}
		next, err := scanRole(tx.QueryRow(ctx, `SELECT id, vault_id, name, capabilities, is_seed FROM vault_roles WHERE id = $1 AND vault_id = $2`, newRoleID, vaultID))
		if err != nil {
			return fmt.Errorf("member store: change role: %w", errMap(err))
		}
		if !access.IsSeedAdmin(&next) {
			if err := keepAdmin(ctx, tx, vaultID, userID); err != nil {
				return fmt.Errorf("member store: change role: %w", err)
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE vault_members SET role_id = $3 WHERE vault_id = $1 AND user_id = $2`, vaultID, userID, newRoleID)
		if err != nil {
			return fmt.Errorf("member store: change role: %w", errMap(err))
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("member store: change role: %w", domain.ErrNotFound)
		}
		return nil
	})
}

// TransferOwner moves a book from its owner to a direct member, who gets
// the seed Admin role, with the audit row, all under the book's lock: a
// removal or a second transfer at the same time sees the result.
func (s *MemberStore) TransferOwner(ctx context.Context, vaultID, from, to uuid.UUID, e domain.AuditEntry) (bool, error) {
	promoted := false
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		b, err := lockBook(ctx, tx, vaultID)
		if err != nil {
			return err
		}
		if b.owner != from {
			return fmt.Errorf("%w: only the owner can transfer ownership", domain.ErrForbidden)
		}
		cur, err := scanRole(tx.QueryRow(ctx, memberRoleSelect, vaultID, to))
		if errors.Is(errMap(err), domain.ErrNotFound) {
			return fmt.Errorf("%w: new owner must be a vault member", domain.ErrValidation)
		} else if err != nil {
			return errMap(err)
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('lumi.actor_id', $1, true)`, from.String()); err != nil {
			return errMap(err)
		}
		if !access.IsSeedAdmin(&cur) {
			tag, err := tx.Exec(ctx, `UPDATE vault_members SET role_id = r.id FROM vault_roles r
 WHERE vault_members.vault_id = $1 AND vault_members.user_id = $2 AND r.vault_id = $1 AND r.is_seed AND r.name = 'Admin'`, vaultID, to)
			if err != nil {
				return errMap(err)
			}
			if tag.RowsAffected() == 0 {
				return errors.New("the book has no Admin role")
			}
			promoted = true
		}
		if _, err := tx.Exec(ctx, `UPDATE vaults SET owner_user_id = $2 WHERE id = $1`, vaultID, to); err != nil {
			return errMap(err)
		}
		return insertAudit(ctx, tx, e)
	})
	if err != nil {
		return false, fmt.Errorf("member store: transfer owner: %w", err)
	}
	return promoted, nil
}

func (s *MemberStore) Get(ctx context.Context, vaultID, userID uuid.UUID) (domain.Member, error) {
	const q = `
SELECT vault_id, user_id, role_id, joined_at
  FROM vault_members
 WHERE vault_id = $1 AND user_id = $2`
	var m domain.Member
	err := s.pool.QueryRow(ctx, q, vaultID, userID).
		Scan(&m.VaultID, &m.UserID, &m.RoleID, &m.JoinedAt)
	if err != nil {
		if errors.Is(errMap(err), domain.ErrNotFound) {
			return domain.Member{}, fmt.Errorf("member store: get: %w", domain.ErrNotFound)
		}
		return domain.Member{}, fmt.Errorf("member store: get: %w", errMap(err))
	}
	return m, nil
}

// MemberJoined is the JOIN-resolved view used by ListForVault.
type MemberJoined struct {
	Member domain.Member
	User   domain.User
	Role   domain.Role
}

// ListForVault returns members joined with their user + role rows.
func (s *MemberStore) ListForVault(ctx context.Context, vaultID uuid.UUID) ([]MemberJoined, error) {
	const q = `
SELECT m.vault_id, m.user_id, m.role_id, m.joined_at, m.invited_by,
       u.id, u.username, u.password_hash, u.display_name, u.created_at,
       r.id, r.vault_id, r.name, r.capabilities, r.is_seed
  FROM vault_members m
  JOIN users u ON u.id = m.user_id
  JOIN vault_roles r ON r.id = m.role_id AND r.vault_id = m.vault_id
 WHERE m.vault_id = $1
 ORDER BY m.joined_at ASC`
	rows, err := s.pool.Query(ctx, q, vaultID)
	if err != nil {
		return nil, fmt.Errorf("member store: list: %w", errMap(err))
	}
	defer rows.Close()

	var out []MemberJoined
	for rows.Next() {
		var (
			mj   MemberJoined
			caps []byte
		)
		err := rows.Scan(
			&mj.Member.VaultID, &mj.Member.UserID, &mj.Member.RoleID, &mj.Member.JoinedAt, &mj.Member.InvitedBy,
			&mj.User.ID, &mj.User.Username, &mj.User.PasswordHash, &mj.User.DisplayName, &mj.User.CreatedAt,
			&mj.Role.ID, &mj.Role.VaultID, &mj.Role.Name, &caps, &mj.Role.IsSeed,
		)
		if err != nil {
			return nil, fmt.Errorf("member store: list scan: %w", err)
		}
		cs, err := unmarshalCaps(caps)
		if err != nil {
			return nil, fmt.Errorf("member store: list caps: %w", err)
		}
		mj.Role.Capabilities = cs
		out = append(out, mj)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("member store: list rows: %w", err)
	}
	return out, nil
}

// IsSoleAdmin reports whether the user is the only admin of a vault.
func (s *MemberStore) IsSoleAdmin(ctx context.Context, vaultID, userID uuid.UUID) (bool, error) {
	const q = `
SELECT
  EXISTS (
    SELECT 1 FROM vault_members vm
    JOIN vault_roles vr ON vr.id = vm.role_id AND vr.vault_id = vm.vault_id
    WHERE vm.vault_id = $1 AND vm.user_id = $2
      AND vr.is_seed = TRUE AND vr.name = 'Admin'
  ) AS is_admin,
  (
    SELECT COUNT(*) FROM vault_members vm
    JOIN vault_roles vr ON vr.id = vm.role_id AND vr.vault_id = vm.vault_id
    WHERE vm.vault_id = $1
      AND vr.is_seed = TRUE AND vr.name = 'Admin'
  ) AS admin_count`

	var isAdmin bool
	var adminCount int64
	if err := s.pool.QueryRow(ctx, q, vaultID, userID).Scan(&isAdmin, &adminCount); err != nil {
		return false, fmt.Errorf("member store: is sole admin: %w", errMap(err))
	}
	return isAdmin && adminCount == 1, nil
}

// RoleForUser returns the user's role in a vault via JOIN.
func (s *MemberStore) RoleForUser(ctx context.Context, vaultID, userID uuid.UUID) (domain.Role, error) {
	const q = `
SELECT vr.id, vr.vault_id, vr.name, vr.capabilities, vr.is_seed
  FROM vault_members vm
  JOIN vault_roles vr ON vr.id = vm.role_id AND vr.vault_id = vm.vault_id
 WHERE vm.vault_id = $1 AND vm.user_id = $2`

	row := s.pool.QueryRow(ctx, q, vaultID, userID)
	r, err := scanRole(row)
	if err != nil {
		if errors.Is(errMap(err), domain.ErrNotFound) {
			return domain.Role{}, fmt.Errorf("member store: role for user: %w", domain.ErrNotFound)
		}
		return domain.Role{}, fmt.Errorf("member store: role for user: %w", errMap(err))
	}
	return r, nil
}
