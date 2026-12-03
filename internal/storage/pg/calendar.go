package pg

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// CalendarStore persists the dates layer (docs/SPEC-DATES.md; migration
// 0017): `lpc_` calendar tokens and vaults.book_settings.
type CalendarStore struct {
	pool *pgxpool.Pool
}

func NewCalendarStore(pool *pgxpool.Pool) *CalendarStore { return &CalendarStore{pool: pool} }

const calendarTokenCols = `id, user_id, token_hash, prefix, name, books, created_at, last_used_at, revoked_at`

func scanCalendarToken(row pgx.Row) (domain.CalendarToken, error) {
	var t domain.CalendarToken
	err := row.Scan(&t.ID, &t.UserID, &t.TokenHash, &t.Prefix, &t.Name, &t.Books, &t.CreatedAt, &t.LastUsedAt, &t.RevokedAt)
	return t, err
}

// CreateCalendarToken inserts a token when the user holds fewer than max
// active ones (serialised per user). Over the cap → domain.ErrConflict.
func (s *CalendarStore) CreateCalendarToken(ctx context.Context, t domain.CalendarToken, max int) error {
	if t.Books == nil {
		t.Books = []uuid.UUID{}
	}
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('calendar_tokens:' || $1::text))`, t.UserID); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM calendar_tokens WHERE user_id = $1 AND revoked_at IS NULL`, t.UserID).Scan(&n); err != nil {
			return err
		}
		if n >= max {
			return fmt.Errorf("calendar store: %w: too many calendar tokens", domain.ErrConflict)
		}
		_, err := tx.Exec(ctx, `
INSERT INTO calendar_tokens (id, user_id, token_hash, prefix, name, books, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)`, t.ID, t.UserID, t.TokenHash, t.Prefix, t.Name, t.Books, t.CreatedAt)
		if err != nil {
			return fmt.Errorf("calendar store: create: %w", errMap(err))
		}
		return nil
	})
}

// CalendarTokenByHash returns the token with this hash (revoked included).
func (s *CalendarStore) CalendarTokenByHash(ctx context.Context, hash string) (domain.CalendarToken, error) {
	t, err := scanCalendarToken(s.pool.QueryRow(ctx, `SELECT `+calendarTokenCols+` FROM calendar_tokens WHERE token_hash = $1`, hash))
	if err != nil {
		return domain.CalendarToken{}, fmt.Errorf("calendar store: by hash: %w", errMap(err))
	}
	return t, nil
}

// ListCalendarTokens returns the user's tokens, newest first.
func (s *CalendarStore) ListCalendarTokens(ctx context.Context, userID uuid.UUID) ([]domain.CalendarToken, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+calendarTokenCols+` FROM calendar_tokens WHERE user_id = $1 ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("calendar store: list: %w", errMap(err))
	}
	defer rows.Close()
	out := []domain.CalendarToken{}
	for rows.Next() {
		t, err := scanCalendarToken(rows)
		if err != nil {
			return nil, fmt.Errorf("calendar store: scan: %w", errMap(err))
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeCalendarToken revokes the user's token (idempotent). Someone
// else's or unknown → ErrNotFound.
func (s *CalendarStore) RevokeCalendarToken(ctx context.Context, userID, id uuid.UUID, now time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE calendar_tokens SET revoked_at = COALESCE(revoked_at, $3) WHERE id = $1 AND user_id = $2`, id, userID, now)
	if err != nil {
		return fmt.Errorf("calendar store: revoke: %w", errMap(err))
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("calendar store: revoke: %w", domain.ErrNotFound)
	}
	return nil
}

// TouchCalendarToken updates last_used_at at most once a minute.
func (s *CalendarStore) TouchCalendarToken(ctx context.Context, id uuid.UUID, now time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE calendar_tokens SET last_used_at = $2 WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < $3)`,
		id, now, now.Add(-time.Minute))
	return errMap(err)
}

// BookSettings reads vaults.book_settings ('{}' → zero value).
func (s *CalendarStore) BookSettings(ctx context.Context, vaultID uuid.UUID) (domain.BookSettings, error) {
	var raw []byte
	if err := s.pool.QueryRow(ctx, `SELECT book_settings FROM vaults WHERE id = $1`, vaultID).Scan(&raw); err != nil {
		return domain.BookSettings{}, fmt.Errorf("calendar store: book settings: %w", errMap(err))
	}
	var b domain.BookSettings
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &b); err != nil {
			return domain.BookSettings{}, nil // a hand-edited bad value reads as defaults
		}
	}
	return b, nil
}

// SetBookSettings writes vaults.book_settings.
func (s *CalendarStore) SetBookSettings(ctx context.Context, vaultID uuid.UUID, b domain.BookSettings) error {
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `UPDATE vaults SET book_settings = $2 WHERE id = $1`, vaultID, raw)
	if err != nil {
		return fmt.Errorf("calendar store: set book settings: %w", errMap(err))
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("calendar store: set book settings: %w", domain.ErrNotFound)
	}
	return nil
}
