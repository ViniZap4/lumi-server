package pg

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// MFAStore persists second factors, recovery codes and account notices
// (docs/SPEC-ENTERPRISE.md §13, migration 0022). Seeds arrive sealed;
// recovery codes arrive hashed: nothing here ever sees a secret in clear.
type MFAStore struct {
	pool *pgxpool.Pool
}

func NewMFAStore(pool *pgxpool.Pool) *MFAStore { return &MFAStore{pool: pool} }

const mfaFactorCols = `id, user_id, kind, name, secret_enc, secret_key_id, last_step, confirmed_at, created_at, last_used_at`

func scanFactor(row pgx.Row) (domain.MFAFactor, error) {
	var f domain.MFAFactor
	err := row.Scan(&f.ID, &f.UserID, &f.Kind, &f.Name, &f.SecretEnc, &f.SecretKeyID, &f.LastStep,
		&f.ConfirmedAt, &f.CreatedAt, &f.LastUsedAt)
	return f, err
}

// CreatePendingTOTP inserts an unconfirmed TOTP factor and drops the
// user's other unconfirmed ones (one enrolment at a time). maxFactors
// bounds the confirmed factors a user may hold.
func (s *MFAStore) CreatePendingTOTP(ctx context.Context, f domain.MFAFactor, maxFactors int) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		// Serialise per user so two enrolments cannot both pass the cap.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('mfa:' || $1::text))`, f.UserID); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM mfa_factors WHERE user_id = $1 AND confirmed_at IS NOT NULL`, f.UserID).Scan(&n); err != nil {
			return err
		}
		if n >= maxFactors {
			return domain.ErrMFATooManyFactors
		}
		if _, err := tx.Exec(ctx, `DELETE FROM mfa_factors WHERE user_id = $1 AND confirmed_at IS NULL`, f.UserID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO mfa_factors (id, user_id, kind, name, secret_enc, secret_key_id)
VALUES ($1, $2, 'totp', $3, $4, $5)`, f.ID, f.UserID, f.Name, f.SecretEnc, f.SecretKeyID)
		return errMap(err)
	})
}

// Factor returns one factor of the user (confirmed or not).
func (s *MFAStore) Factor(ctx context.Context, user, id uuid.UUID) (domain.MFAFactor, error) {
	f, err := scanFactor(s.pool.QueryRow(ctx,
		`SELECT `+mfaFactorCols+` FROM mfa_factors WHERE id = $1 AND user_id = $2`, id, user))
	if err != nil {
		return domain.MFAFactor{}, fmt.Errorf("mfa store: factor: %w", errMap(err))
	}
	return f, nil
}

// Factors lists the user's confirmed factors, oldest first.
func (s *MFAStore) Factors(ctx context.Context, user uuid.UUID) ([]domain.MFAFactor, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+mfaFactorCols+` FROM mfa_factors
 WHERE user_id = $1 AND confirmed_at IS NOT NULL ORDER BY created_at, id`, user)
	if err != nil {
		return nil, fmt.Errorf("mfa store: factors: %w", errMap(err))
	}
	defer rows.Close()
	var out []domain.MFAFactor
	for rows.Next() {
		f, err := scanFactor(rows)
		if err != nil {
			return nil, fmt.Errorf("mfa store: factors: %w", errMap(err))
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// HasFactor reports a confirmed factor.
func (s *MFAStore) HasFactor(ctx context.Context, user uuid.UUID) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM mfa_factors WHERE user_id = $1 AND confirmed_at IS NOT NULL)`, user).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("mfa store: has factor: %w", errMap(err))
	}
	return ok, nil
}

// ConfirmFactor confirms a pending factor at step (its first accepted
// code); false when it is not pending. With onlyFirst it confirms only
// while the user has no confirmed factor (serialised per user), so an
// enrolment without a step-up can never add a second factor (§13.4).
func (s *MFAStore) ConfirmFactor(ctx context.Context, user, id uuid.UUID, step int64, onlyFirst bool) (bool, error) {
	var ok bool
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('mfa:' || $1::text))`, user); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE mfa_factors
   SET confirmed_at = NOW(), last_step = $3, last_used_at = NOW()
 WHERE id = $1 AND user_id = $2 AND confirmed_at IS NULL
   AND (NOT $4 OR NOT EXISTS (SELECT 1 FROM mfa_factors WHERE user_id = $2 AND confirmed_at IS NOT NULL))`, id, user, step, onlyFirst)
		if err != nil {
			return err
		}
		ok = tag.RowsAffected() == 1
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("mfa store: confirm: %w", errMap(err))
	}
	return ok, nil
}

// AdvanceStep records step as the factor's last accepted step, only if
// it is newer: the compare-and-set makes a concurrent replay of the same
// code lose (§13.1).
func (s *MFAStore) AdvanceStep(ctx context.Context, id uuid.UUID, step int64) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE mfa_factors
   SET last_step = $2, last_used_at = NOW()
 WHERE id = $1 AND confirmed_at IS NOT NULL AND last_step < $2`, id, step)
	if err != nil {
		return false, fmt.Errorf("mfa store: advance: %w", errMap(err))
	}
	return tag.RowsAffected() == 1, nil
}

// DeleteFactor removes a factor; when it was the user's last confirmed
// factor the recovery codes go too. With keepOne the last confirmed
// factor is refused (domain.ErrMFARequiredByPolicy), checked under the
// per-user lock. found=false: no such factor.
func (s *MFAStore) DeleteFactor(ctx context.Context, user, id uuid.UUID, keepOne bool) (found bool, err error) {
	err = runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('mfa:' || $1::text))`, user); err != nil {
			return err
		}
		if keepOne {
			var confirmed bool
			var n int
			if err := tx.QueryRow(ctx, `SELECT COALESCE(bool_or(id = $2 AND confirmed_at IS NOT NULL), false),
       count(*) FILTER (WHERE confirmed_at IS NOT NULL)
  FROM mfa_factors WHERE user_id = $1`, user, id).Scan(&confirmed, &n); err != nil {
				return err
			}
			if confirmed && n <= 1 {
				return domain.ErrMFARequiredByPolicy
			}
		}
		tag, err := tx.Exec(ctx, `DELETE FROM mfa_factors WHERE id = $1 AND user_id = $2`, id, user)
		if err != nil {
			return err
		}
		found = tag.RowsAffected() == 1
		_, err = tx.Exec(ctx, `DELETE FROM recovery_codes WHERE user_id = $1
   AND NOT EXISTS (SELECT 1 FROM mfa_factors WHERE user_id = $1 AND confirmed_at IS NOT NULL)`, user)
		return err
	})
	if err != nil {
		if errors.Is(err, domain.ErrMFARequiredByPolicy) {
			return false, domain.ErrMFARequiredByPolicy
		}
		return false, fmt.Errorf("mfa store: delete factor: %w", errMap(err))
	}
	return found, nil
}

// ConfirmedCount is the number of confirmed factors.
func (s *MFAStore) ConfirmedCount(ctx context.Context, user uuid.UUID) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM mfa_factors WHERE user_id = $1 AND confirmed_at IS NOT NULL`, user).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("mfa store: count: %w", errMap(err))
	}
	return n, nil
}

// ReplaceRecoveryCodes voids the user's codes and stores hashes.
func (s *MFAStore) ReplaceRecoveryCodes(ctx context.Context, user uuid.UUID, hashes []string) error {
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM recovery_codes WHERE user_id = $1`, user); err != nil {
			return err
		}
		for _, h := range hashes {
			if _, err := tx.Exec(ctx, `INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)`, user, h); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("mfa store: recovery codes: %w", errMap(err))
	}
	return nil
}

// UseRecoveryCode spends one unused code; false when none matches.
func (s *MFAStore) UseRecoveryCode(ctx context.Context, user uuid.UUID, hash string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE recovery_codes SET used_at = NOW()
 WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL`, user, hash)
	if err != nil {
		return false, fmt.Errorf("mfa store: use recovery: %w", errMap(err))
	}
	return tag.RowsAffected() == 1, nil
}

// RecoveryRemaining counts unused codes.
func (s *MFAStore) RecoveryRemaining(ctx context.Context, user uuid.UUID) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL`, user).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("mfa store: recovery remaining: %w", errMap(err))
	}
	return n, nil
}

// ResetUser deletes every factor and recovery code of the user and
// leaves the §7.4 notice, in one transaction. It returns the number of
// confirmed factors removed.
func (s *MFAStore) ResetUser(ctx context.Context, user uuid.UUID) (int, error) {
	var n int
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM mfa_factors WHERE user_id = $1 AND confirmed_at IS NOT NULL`, user)
		if err != nil {
			return err
		}
		n = int(tag.RowsAffected())
		if _, err := tx.Exec(ctx, `DELETE FROM mfa_factors WHERE user_id = $1`, user); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM recovery_codes WHERE user_id = $1`, user); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO account_notices (user_id, kind) VALUES ($1, $2)`, user, domain.NoticeMFAReset)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("mfa store: reset: %w", errMap(err))
	}
	return n, nil
}

// OrgRole is the user's organization role, "" without one.
func (s *MFAStore) OrgRole(ctx context.Context, user uuid.UUID) (string, error) {
	var role string
	err := s.pool.QueryRow(ctx, `SELECT role FROM org_members WHERE user_id = $1`, user).Scan(&role)
	if err != nil {
		if errMap(err) == domain.ErrNotFound {
			return "", nil
		}
		return "", fmt.Errorf("mfa store: org role: %w", errMap(err))
	}
	return role, nil
}

// OrgExists reports whether the organization exists.
func (s *MFAStore) OrgExists(ctx context.Context) (bool, error) {
	var ok bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM organizations)`).Scan(&ok); err != nil {
		return false, fmt.Errorf("mfa store: org exists: %w", errMap(err))
	}
	return ok, nil
}

// Notices lists the user's unseen notices, oldest first.
func (s *MFAStore) Notices(ctx context.Context, user uuid.UUID) ([]domain.AccountNotice, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, kind, created_at FROM account_notices
 WHERE user_id = $1 AND seen_at IS NULL ORDER BY created_at, id LIMIT 50`, user)
	if err != nil {
		return nil, fmt.Errorf("mfa store: notices: %w", errMap(err))
	}
	defer rows.Close()
	var out []domain.AccountNotice
	for rows.Next() {
		var n domain.AccountNotice
		if err := rows.Scan(&n.ID, &n.Kind, &n.CreatedAt); err != nil {
			return nil, fmt.Errorf("mfa store: notices: %w", errMap(err))
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// AckNotice marks one of the user's notices seen; false if not theirs.
func (s *MFAStore) AckNotice(ctx context.Context, user, id uuid.UUID, at time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE account_notices SET seen_at = $3
 WHERE id = $1 AND user_id = $2 AND seen_at IS NULL`, id, user, at)
	if err != nil {
		return false, fmt.Errorf("mfa store: ack notice: %w", errMap(err))
	}
	return tag.RowsAffected() == 1, nil
}
