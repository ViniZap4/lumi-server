package pg

// Token exchange persistence (docs/SPEC-ENTERPRISE.md §9.12): exchange
// clients, the shared replay store, stable subjects and the exchange
// sessions' revocation.

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/sso"
)

const exchangeClientCols = `id, slug, provider_id, display_name, allowed_azp, required_scope, jwks,
  session_ttl_seconds, max_token_age_seconds, mfa_acr_values, rate_per_minute, enabled, created_by, created_at, updated_at`

func scanExchangeClient(row pgx.Row) (sso.ExchangeClientRow, error) {
	var r sso.ExchangeClientRow
	err := row.Scan(&r.ID, &r.Slug, &r.ProviderID, &r.DisplayName, &r.AllowedAZP, &r.RequiredScope, &r.JWKS,
		&r.SessionTTLSeconds, &r.MaxTokenAgeSeconds, &r.MFAAcrValues, &r.RatePerMinute, &r.Enabled, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt)
	return r, errMap(err)
}

func (s *SSOStore) ListExchangeClients(ctx context.Context, provider uuid.UUID) ([]sso.ExchangeClientRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+exchangeClientCols+` FROM exchange_clients WHERE provider_id = $1 ORDER BY slug`, provider)
	if err != nil {
		return nil, errMap(err)
	}
	defer rows.Close()
	out := []sso.ExchangeClientRow{}
	for rows.Next() {
		r, err := scanExchangeClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SSOStore) GetExchangeClient(ctx context.Context, id uuid.UUID) (sso.ExchangeClientRow, error) {
	return scanExchangeClient(s.pool.QueryRow(ctx, `SELECT `+exchangeClientCols+` FROM exchange_clients WHERE id = $1`, id))
}

func (s *SSOStore) GetExchangeClientBySlug(ctx context.Context, slug string) (sso.ExchangeClientRow, error) {
	return scanExchangeClient(s.pool.QueryRow(ctx, `SELECT `+exchangeClientCols+` FROM exchange_clients WHERE slug = $1`, slug))
}

func (s *SSOStore) CountEnabledExchangeClients(ctx context.Context) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `
SELECT count(*) FROM exchange_clients c JOIN identity_providers p ON p.id = c.provider_id
 WHERE c.enabled AND p.enabled AND p.kind = 'oidc'`).Scan(&n)
	return n, errMap(err)
}

func (s *SSOStore) CreateExchangeClient(ctx context.Context, r sso.ExchangeClientRow) (sso.ExchangeClientRow, error) {
	return scanExchangeClient(s.pool.QueryRow(ctx, `
INSERT INTO exchange_clients (slug, provider_id, display_name, allowed_azp, required_scope, jwks,
  session_ttl_seconds, max_token_age_seconds, mfa_acr_values, rate_per_minute, enabled, created_by)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
RETURNING `+exchangeClientCols,
		r.Slug, r.ProviderID, r.DisplayName, r.AllowedAZP, r.RequiredScope, r.JWKS,
		r.SessionTTLSeconds, r.MaxTokenAgeSeconds, r.MFAAcrValues, r.RatePerMinute, r.Enabled, r.CreatedBy))
}

func (s *SSOStore) UpdateExchangeClient(ctx context.Context, r sso.ExchangeClientRow) error {
	tag, err := s.pool.Exec(ctx, `
UPDATE exchange_clients SET display_name = $2, allowed_azp = $3, required_scope = $4, jwks = $5,
  session_ttl_seconds = $6, max_token_age_seconds = $7, mfa_acr_values = $8, rate_per_minute = $9,
  enabled = $10, updated_at = NOW()
 WHERE id = $1`, r.ID, r.DisplayName, r.AllowedAZP, r.RequiredScope, r.JWKS,
		r.SessionTTLSeconds, r.MaxTokenAgeSeconds, r.MFAAcrValues, r.RatePerMinute, r.Enabled)
	if err != nil {
		return errMap(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// DeleteExchangeClient removes a client; its sessions go with it
// (sessions.exchange_client_id ON DELETE CASCADE) and are returned so
// live streams can close.
func (s *SSOStore) DeleteExchangeClient(ctx context.Context, id uuid.UUID) ([]sso.EndedSession, error) {
	var out []sso.EndedSession
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		out, err = collectEnded(tx.Query(ctx, `DELETE FROM sessions WHERE exchange_client_id = $1 RETURNING user_id, token_hash`, id))
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM exchange_clients WHERE id = $1`, id)
		if err != nil {
			return errMap(err)
		}
		if tag.RowsAffected() == 0 {
			return domain.ErrNotFound
		}
		return nil
	})
	return out, err
}

// AZPInUse reports whether another client of the provider lists one of
// azp (§9.12.2: one subject token belongs to one client only).
func (s *SSOStore) AZPInUse(ctx context.Context, provider, except uuid.UUID, azp []string) (bool, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM exchange_clients WHERE provider_id = $1 AND id <> $2 AND allowed_azp && $3`,
		provider, except, azp).Scan(&n)
	return n > 0, errMap(err)
}

// InsertReplay stores a single-use key; fresh is false when a live row
// already holds it (a replay). An expired row is taken over.
func (s *SSOStore) InsertReplay(ctx context.Context, keyHash []byte, kind string, client *uuid.UUID, expires time.Time) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `
INSERT INTO exchange_replay (key_hash, kind, client_id, expires_at) VALUES ($1, $2, $3, $4)
ON CONFLICT (key_hash) DO UPDATE SET kind = EXCLUDED.kind, client_id = EXCLUDED.client_id, expires_at = EXCLUDED.expires_at
 WHERE exchange_replay.expires_at <= NOW()
RETURNING TRUE`, keyHash, kind, client, expires).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return ok, errMap(err)
}

func (s *SSOStore) SweepReplay(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM exchange_replay WHERE expires_at <= NOW()`)
	if err != nil {
		return 0, errMap(err)
	}
	return tag.RowsAffected(), nil
}

func (s *SSOStore) FindIdentityByStableSubject(ctx context.Context, provider uuid.UUID, stable string) (sso.IdentityRow, error) {
	return scanIdentity(s.pool.QueryRow(ctx, `SELECT `+identityCols+` FROM external_identities WHERE provider_id = $1 AND stable_subject = $2`, provider, stable))
}

// SetStableSubject records the stable subject of an identity that has
// none (it is immutable once set); ErrConflict when another identity of
// the provider holds it.
func (s *SSOStore) SetStableSubject(ctx context.Context, id uuid.UUID, stable string) error {
	_, err := s.pool.Exec(ctx, `UPDATE external_identities SET stable_subject = $2 WHERE id = $1 AND stable_subject IS NULL`, id, stable)
	return errMap(err)
}

func collectEnded(rows pgx.Rows, err error) ([]sso.EndedSession, error) {
	if err != nil {
		return nil, errMap(err)
	}
	defer rows.Close()
	var out []sso.EndedSession
	for rows.Next() {
		var e sso.EndedSession
		if err := rows.Scan(&e.UserID, &e.Key); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// EndExchangeSessions ends exchange sessions matching every non-nil
// filter field (client, provider of the client, user).
func (s *SSOStore) EndExchangeSessions(ctx context.Context, f sso.ExchangeSessionFilter) ([]sso.EndedSession, error) {
	return collectEnded(s.pool.Query(ctx, `
DELETE FROM sessions s
 WHERE s.exchange_client_id IS NOT NULL
   AND ($1::uuid IS NULL OR s.exchange_client_id = $1)
   AND ($2::uuid IS NULL OR s.exchange_client_id IN (SELECT id FROM exchange_clients WHERE provider_id = $2))
   AND ($3::uuid IS NULL OR s.user_id = $3)
RETURNING s.user_id, s.token_hash`, f.Client, f.Provider, f.User))
}

// TrimExchangeSessions keeps the newest keep live sessions of (client,
// user) and ends the rest (§9.12.5: at most 20).
func (s *SSOStore) TrimExchangeSessions(ctx context.Context, client, user uuid.UUID, keep int) ([]sso.EndedSession, error) {
	return collectEnded(s.pool.Query(ctx, `
DELETE FROM sessions WHERE token_hash IN (
  SELECT token_hash FROM sessions WHERE exchange_client_id = $1 AND user_id = $2
   ORDER BY created_at DESC OFFSET $3)
RETURNING user_id, token_hash`, client, user, keep))
}

// ExchangeUsage lists the exchange clients that used the account
// (data-subject export, §16.3).
func (s *SSOStore) ExchangeUsage(ctx context.Context, user uuid.UUID) ([]sso.ExchangeUse, error) {
	rows, err := s.pool.Query(ctx, `
SELECT c.slug, c.display_name, max(s.last_used_at) FROM sessions s JOIN exchange_clients c ON c.id = s.exchange_client_id
 WHERE s.user_id = $1 GROUP BY c.slug, c.display_name ORDER BY c.slug`, user)
	if err != nil {
		return nil, errMap(err)
	}
	defer rows.Close()
	out := []sso.ExchangeUse{}
	for rows.Next() {
		var u sso.ExchangeUse
		if err := rows.Scan(&u.Slug, &u.DisplayName, &u.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// DeleteProviderEndingExchange deletes a provider with its exchange
// sessions in one transaction. The provider row is locked first, so an
// exchange insert holding it FOR SHARE commits before the sessions are
// collected (nothing is removed silently by the cascade).
func (s *SSOStore) DeleteProviderEndingExchange(ctx context.Context, id uuid.UUID) ([]sso.EndedSession, error) {
	var out []sso.EndedSession
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM identity_providers WHERE id = $1 FOR UPDATE`, id).Scan(&one); err != nil {
			return errMap(err)
		}
		var err error
		out, err = collectEnded(tx.Query(ctx, `
DELETE FROM sessions WHERE exchange_client_id IN (SELECT id FROM exchange_clients WHERE provider_id = $1)
RETURNING user_id, token_hash`, id))
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM identity_providers WHERE id = $1`, id)
		return errMap(err)
	})
	return out, err
}
