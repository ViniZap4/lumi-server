package pg

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// hashSessionToken is the at-rest form of a session bearer token: lowercase
// hex SHA-256. Tokens are 256-bit random values, so an unsalted fast hash
// is sufficient (no dictionary to attack) and keeps lookup O(1) by index.
// Must match migration 0005's encode(sha256(convert_to(t,'UTF8')),'hex').
func hashSessionToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// SessionStore persists bearer tokens. Only token hashes touch the
// database; the raw token exists solely client-side and in the request
// being served. Returned domain.Session values carry the caller's raw
// token back (never the stored hash).
type SessionStore struct {
	pool *pgxpool.Pool
}

func NewSessionStore(pool *pgxpool.Pool) *SessionStore {
	return &SessionStore{pool: pool}
}

// Create / CreateSession (alias) inserts a new session row.
func (s *SessionStore) Create(ctx context.Context, sess domain.Session) error {
	const q = `
INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_used_at, client,
                      auth_method, root_auth_method, parent_ref, root_expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, ''), $10)`
	_, err := s.pool.Exec(ctx, q,
		hashSessionToken(sess.Token), sess.UserID, sess.CreatedAt, sess.ExpiresAt, sess.LastUsedAt, sess.ClientOf(),
		sess.AuthMethodOf(), sess.RootAuthMethodOf(), sess.ParentRef, sess.RootExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("session store: create: %w", errMap(err))
	}
	return nil
}

// CreateSession is an alias matching internal/auth.SessionStore.
func (s *SessionStore) CreateSession(ctx context.Context, sess domain.Session) error {
	return s.Create(ctx, sess)
}

// Get returns the session for the given token if it has not expired. Side
// effect: bumps last_used_at.
func (s *SessionStore) Get(ctx context.Context, token string) (domain.Session, error) {
	const q = `
UPDATE sessions
   SET last_used_at = NOW()
 WHERE token_hash = $1
   AND expires_at > NOW()
RETURNING user_id, created_at, expires_at, last_used_at, client`

	h := hashSessionToken(token)
	out := domain.Session{Token: token}
	err := s.pool.QueryRow(ctx, q, h).Scan(
		&out.UserID, &out.CreatedAt, &out.ExpiresAt, &out.LastUsedAt, &out.Client,
	)
	if err != nil {
		if errors.Is(errMap(err), domain.ErrNotFound) {
			var exists bool
			lookupErr := s.pool.QueryRow(ctx,
				`SELECT TRUE FROM sessions WHERE token_hash = $1`, h,
			).Scan(&exists)
			if lookupErr == nil && exists {
				return domain.Session{}, fmt.Errorf("session store: get: %w", domain.ErrTokenExpired)
			}
			return domain.Session{}, fmt.Errorf("session store: get: %w", domain.ErrNotFound)
		}
		return domain.Session{}, fmt.Errorf("session store: get: %w", errMap(err))
	}
	return out, nil
}

// GetSession is the alias matching internal/auth.SessionStore.
// Note: this version does not bump last_used_at; auth's middleware handles
// that explicitly via TouchSession.
func (s *SessionStore) GetSession(ctx context.Context, token string) (domain.Session, error) {
	const q = `
SELECT user_id, created_at, expires_at, last_used_at, client,
       auth_method, root_auth_method, COALESCE(parent_ref, ''), root_expires_at
  FROM sessions
 WHERE token_hash = $1`
	out := domain.Session{Token: token}
	err := s.pool.QueryRow(ctx, q, hashSessionToken(token)).Scan(
		&out.UserID, &out.CreatedAt, &out.ExpiresAt, &out.LastUsedAt, &out.Client,
		&out.AuthMethod, &out.RootAuthMethod, &out.ParentRef, &out.RootExpiresAt,
	)
	if err != nil {
		if errors.Is(errMap(err), domain.ErrNotFound) {
			return domain.Session{}, fmt.Errorf("session store: get: %w", domain.ErrNotFound)
		}
		return domain.Session{}, fmt.Errorf("session store: get: %w", errMap(err))
	}
	return out, nil
}

// TouchSession bumps last_used_at and expires_at for the supplied token.
func (s *SessionStore) TouchSession(ctx context.Context, token string, lastUsedAt, expiresAt time.Time) error {
	const q = `
UPDATE sessions
   SET last_used_at = $2, expires_at = $3
 WHERE token_hash = $1`
	tag, err := s.pool.Exec(ctx, q, hashSessionToken(token), lastUsedAt, expiresAt)
	if err != nil {
		return fmt.Errorf("session store: touch: %w", errMap(err))
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("session store: touch: %w", domain.ErrNotFound)
	}
	return nil
}

func (s *SessionStore) Delete(ctx context.Context, token string) error {
	const q = `DELETE FROM sessions WHERE token_hash = $1`
	tag, err := s.pool.Exec(ctx, q, hashSessionToken(token))
	if err != nil {
		return fmt.Errorf("session store: delete: %w", errMap(err))
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("session store: delete: %w", domain.ErrNotFound)
	}
	return nil
}

// DeleteSession is the alias matching internal/auth.SessionStore. Idempotent.
func (s *SessionStore) DeleteSession(ctx context.Context, token string) error {
	const q = `DELETE FROM sessions WHERE token_hash = $1`
	if _, err := s.pool.Exec(ctx, q, hashSessionToken(token)); err != nil {
		return fmt.Errorf("session store: delete: %w", errMap(err))
	}
	return nil
}

func (s *SessionStore) DeleteAllForUser(ctx context.Context, userID uuid.UUID) error {
	const q = `DELETE FROM sessions WHERE user_id = $1`
	if _, err := s.pool.Exec(ctx, q, userID); err != nil {
		return fmt.Errorf("session store: delete all for user: %w", errMap(err))
	}
	return nil
}

// DeleteSessionsForUser is the alias matching internal/auth.SessionStore.
// Returns count of deleted rows.
//
// The user's admin-panel sessions (admin_tokens kind 'session') end too:
// a password change signs the account out of the panel as well.
func (s *SessionStore) DeleteSessionsForUser(ctx context.Context, userID uuid.UUID) (int, error) {
	var n int
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, userID)
		if err != nil {
			return err
		}
		n = int(tag.RowsAffected())
		return revokeAdminSessionsTx(ctx, tx, userID)
	})
	if err != nil {
		return 0, fmt.Errorf("session store: delete for user: %w", errMap(err))
	}
	return n, nil
}

// PurgeExpired deletes sessions past their expiry.
func (s *SessionStore) PurgeExpired(ctx context.Context) (int64, error) {
	const q = `DELETE FROM sessions WHERE expires_at <= NOW()`
	tag, err := s.pool.Exec(ctx, q)
	if err != nil {
		return 0, fmt.Errorf("session store: purge: %w", errMap(err))
	}
	return tag.RowsAffected(), nil
}

// DeleteSessionsByRoot ends every session whose root_auth_method is
// method (a provider being disabled or deleted, docs/SPEC-ENTERPRISE.md
// §9.8, T28) and returns the users whose sessions ended.
func (s *SessionStore) DeleteSessionsByRoot(ctx context.Context, method string) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `DELETE FROM sessions WHERE root_auth_method = $1 RETURNING user_id`, method)
	if err != nil {
		return nil, fmt.Errorf("session store: delete by root: %w", errMap(err))
	}
	defer rows.Close()
	seen := map[uuid.UUID]bool{}
	var out []uuid.UUID
	for rows.Next() {
		var u uuid.UUID
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		if !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	return out, rows.Err()
}
