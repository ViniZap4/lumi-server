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
	pool db
}

func NewSessionStore(pool *pgxpool.Pool) *SessionStore {
	return &SessionStore{pool: db{pool}}
}

// Create / CreateSession (alias) inserts a new session row.
func (s *SessionStore) Create(ctx context.Context, sess domain.Session) error {
	const q = `
INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_used_at, client,
                      auth_method, root_auth_method, parent_ref, root_expires_at, restricted, root_authenticated_at,
                      exchange_client_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, ''), $10, NULLIF($11, ''), $12, $13)`
	_, err := s.pool.Exec(ctx, q,
		hashSessionToken(sess.Token), sess.UserID, sess.CreatedAt, sess.ExpiresAt, sess.LastUsedAt, sess.ClientOf(),
		sess.AuthMethodOf(), sess.RootAuthMethodOf(), sess.ParentRef, sess.RootExpiresAt,
		sess.Restricted, sess.RootAuthenticatedAt, sess.ExchangeClientID,
	)
	if err != nil {
		return fmt.Errorf("session store: create: %w", errMap(err))
	}
	return nil
}

// CreateExchangeSession inserts a token-exchange session only while its
// client is enabled, its jwks still holds kid and its provider is
// enabled (docs/SPEC-ENTERPRISE.md §9.12.9). The client and provider
// rows are locked FOR SHARE: a concurrent disable or key change waits
// for this insert and then ends the session, or wins and this insert
// sees it (domain.ErrExchangeRevoked).
func (s *SessionStore) CreateExchangeSession(ctx context.Context, sess domain.Session, kid string) error {
	if sess.ExchangeClientID == nil {
		return domain.ErrExchangeRevoked
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var ok bool
		err := tx.QueryRow(ctx, `
SELECT TRUE FROM exchange_clients c JOIN identity_providers p ON p.id = c.provider_id
 WHERE c.id = $1 AND c.enabled AND p.enabled
   AND c.jwks->'keys' @> jsonb_build_array(jsonb_build_object('kid', $2::text))
   FOR SHARE OF c, p`, *sess.ExchangeClientID, kid).Scan(&ok)
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.ErrExchangeRevoked
		}
		if err != nil {
			return errMap(err)
		}
		_, err = tx.Exec(ctx, `
INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_used_at, client,
                      auth_method, root_auth_method, parent_ref, root_expires_at, restricted, root_authenticated_at,
                      exchange_client_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL, $9, NULL, NULL, $10)`,
			hashSessionToken(sess.Token), sess.UserID, sess.CreatedAt, sess.ExpiresAt, sess.LastUsedAt, sess.ClientOf(),
			sess.AuthMethodOf(), sess.RootAuthMethodOf(), sess.RootExpiresAt, sess.ExchangeClientID)
		return errMap(err)
	})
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
RETURNING user_id, created_at, expires_at, last_used_at, client, COALESCE(restricted, ''), step_up_at, root_authenticated_at`

	h := hashSessionToken(token)
	out := domain.Session{Token: token}
	err := s.pool.QueryRow(ctx, q, h).Scan(
		&out.UserID, &out.CreatedAt, &out.ExpiresAt, &out.LastUsedAt, &out.Client, &out.Restricted, &out.StepUpAt,
		&out.RootAuthenticatedAt,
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
       auth_method, root_auth_method, COALESCE(parent_ref, ''), root_expires_at,
       COALESCE(restricted, ''), step_up_at, root_authenticated_at, exchange_client_id
  FROM sessions
 WHERE token_hash = $1`
	out := domain.Session{Token: token}
	err := s.pool.QueryRow(ctx, q, hashSessionToken(token)).Scan(
		&out.UserID, &out.CreatedAt, &out.ExpiresAt, &out.LastUsedAt, &out.Client,
		&out.AuthMethod, &out.RootAuthMethod, &out.ParentRef, &out.RootExpiresAt,
		&out.Restricted, &out.StepUpAt, &out.RootAuthenticatedAt, &out.ExchangeClientID,
	)
	if err != nil {
		if errors.Is(errMap(err), domain.ErrNotFound) {
			return domain.Session{}, fmt.Errorf("session store: get: %w", domain.ErrNotFound)
		}
		return domain.Session{}, fmt.Errorf("session store: get: %w", errMap(err))
	}
	return out, nil
}

// TouchSession bumps last_used_at and expires_at for the supplied token
// if domain.Session.TouchDue holds for the row as it is now: of many
// requests at once, in any number of servers, one writes. The others skip
// the row it holds, so they neither wait for its commit nor write a row
// lock of their own.
func (s *SessionStore) TouchSession(ctx context.Context, token string, lastUsedAt, expiresAt time.Time) error {
	const q = `
WITH due AS (
  SELECT token_hash FROM sessions
   WHERE token_hash = $1
     AND (last_used_at <= $2::timestamptz - $4::interval OR expires_at < $3::timestamptz - $4::interval)
     FOR UPDATE SKIP LOCKED
)
UPDATE sessions s
   SET last_used_at = $2, expires_at = $3
  FROM due WHERE s.token_hash = due.token_hash`
	if _, err := s.pool.Exec(ctx, q, hashSessionToken(token), lastUsedAt, expiresAt, domain.SessionTouchInterval); err != nil {
		return fmt.Errorf("session store: touch: %w", errMap(err))
	}
	return nil
}

// MarkStepUp records a step-up on the session (docs/SPEC-ENTERPRISE.md
// §13.4). An enrolment-only session cannot be stepped up.
func (s *SessionStore) MarkStepUp(ctx context.Context, token string, at time.Time) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE sessions SET step_up_at = $2 WHERE token_hash = $1 AND restricted IS NULL AND expires_at > NOW()`,
		hashSessionToken(token), at)
	if err != nil {
		return fmt.Errorf("session store: mark step-up: %w", errMap(err))
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("session store: mark step-up: %w", domain.ErrNotFound)
	}
	return nil
}

// ClearRestriction lifts an enrolment-only restriction once the session's
// user has a confirmed factor (§13.3).
func (s *SessionStore) ClearRestriction(ctx context.Context, token string) error {
	_, err := s.pool.Exec(ctx, `UPDATE sessions SET restricted = NULL WHERE token_hash = $1`, hashSessionToken(token))
	if err != nil {
		return fmt.Errorf("session store: clear restriction: %w", errMap(err))
	}
	return nil
}

// DeleteRestrictedSessions ends the user's other enrolment-only sessions
// once a first factor is confirmed: they were opened with the password
// alone and must not inherit the new factor (§13.3).
func (s *SessionStore) DeleteRestrictedSessions(ctx context.Context, userID uuid.UUID, exceptToken string) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1 AND restricted IS NOT NULL AND token_hash <> $2`,
		userID, hashSessionToken(exceptToken))
	if err != nil {
		return 0, fmt.Errorf("session store: delete restricted: %w", errMap(err))
	}
	return int(tag.RowsAffected()), nil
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
