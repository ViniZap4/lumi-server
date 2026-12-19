package pg

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// TrustStore persists org trusts in peer servers (trusted_servers,
// docs/SPEC-ENTERPRISE.md §14.2, migration 0028).
type TrustStore struct {
	pool *pgxpool.Pool
}

func NewTrustStore(pool *pgxpool.Pool) *TrustStore { return &TrustStore{pool: pool} }

const trustSelect = `
SELECT id, url, public_key, org_name, trust_level, ceiling, allowed_subjects, expires_at, expired_at,
       approved_by, approved_at, previous_key, previous_key_until, pending_key, pending_key_at,
       rotated_at, revoked_at, updated_at, retired_keys, file_quota_mb
  FROM trusted_servers`

func scanTrust(scan func(dest ...any) error) (domain.TrustedServer, error) {
	var t domain.TrustedServer
	var ceiling, allowed []string
	err := scan(&t.ID, &t.URL, &t.PublicKey, &t.OrgName, &t.TrustLevel, &ceiling, &allowed, &t.ExpiresAt, &t.ExpiredAt,
		&t.ApprovedBy, &t.ApprovedAt, &t.PreviousKey, &t.PreviousKeyUntil, &t.PendingKey, &t.PendingKeyAt,
		&t.RotatedAt, &t.RevokedAt, &t.UpdatedAt, &t.RetiredKeys, &t.FileQuotaMB)
	if err != nil {
		return t, err
	}
	if ceiling != nil {
		t.Ceiling = make(domain.CapabilitySet, len(ceiling))
		for i, c := range ceiling {
			t.Ceiling[i] = domain.Capability(c)
		}
	}
	t.AllowedSubjects = allowed
	return t, nil
}

func capsOrNil(c domain.CapabilitySet) any {
	if c == nil {
		return nil
	}
	out := make([]string, len(c))
	for i, x := range c {
		out[i] = string(x)
	}
	return out
}

func strsOrNil(s []string) any {
	if s == nil {
		return nil
	}
	return s
}

// ListTrusted lists every trust, live ones first, then by approval.
func (s *TrustStore) ListTrusted(ctx context.Context) ([]domain.TrustedServer, error) {
	rows, err := s.pool.Query(ctx, trustSelect+` ORDER BY (revoked_at IS NULL) DESC, approved_at, id`)
	if err != nil {
		return nil, fmt.Errorf("trust store: list: %w", errMap(err))
	}
	defer rows.Close()
	var out []domain.TrustedServer
	for rows.Next() {
		t, err := scanTrust(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// GetTrusted returns one trust by id (revoked ones included).
func (s *TrustStore) GetTrusted(ctx context.Context, id uuid.UUID) (domain.TrustedServer, error) {
	t, err := scanTrust(s.pool.QueryRow(ctx, trustSelect+` WHERE id = $1`, id).Scan)
	if err != nil {
		return t, fmt.Errorf("trust store: get: %w", errMap(err))
	}
	return t, nil
}

// TrustByURL returns the unrevoked trust of a url (expired ones
// included), domain.ErrNotFound when none.
func (s *TrustStore) TrustByURL(ctx context.Context, url string) (domain.TrustedServer, error) {
	t, err := scanTrust(s.pool.QueryRow(ctx, trustSelect+` WHERE url = $1 AND revoked_at IS NULL`, url).Scan)
	if err != nil {
		return t, fmt.Errorf("trust store: by url: %w", errMap(err))
	}
	return t, nil
}

// InsertTrusted stores a new trust; a live trust for the url answers
// domain.ErrTrustExists.
func (s *TrustStore) InsertTrusted(ctx context.Context, t domain.TrustedServer) error {
	_, err := s.pool.Exec(ctx, `
INSERT INTO trusted_servers (id, url, public_key, org_name, trust_level, ceiling, allowed_subjects, expires_at,
                             approved_by, approved_at, updated_at, file_quota_mb)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10, $11)`,
		t.ID, t.URL, t.PublicKey, t.OrgName, t.TrustLevel, capsOrNil(t.Ceiling), strsOrNil(t.AllowedSubjects),
		t.ExpiresAt, t.ApprovedBy, t.ApprovedAt, t.FileQuotaMB)
	if err != nil {
		if errors.Is(errMap(err), domain.ErrConflict) {
			return domain.ErrTrustExists
		}
		return fmt.Errorf("trust store: insert: %w", errMap(err))
	}
	return nil
}

// UpdateTrusted writes every mutable column of a trust.
func (s *TrustStore) UpdateTrusted(ctx context.Context, t domain.TrustedServer) error {
	tag, err := s.pool.Exec(ctx, `
UPDATE trusted_servers
   SET public_key = $2, org_name = $3, trust_level = $4, ceiling = $5, allowed_subjects = $6,
       expires_at = $7, expired_at = $8, previous_key = $9, previous_key_until = $10,
       pending_key = $11, pending_key_at = $12, rotated_at = $13, revoked_at = $14, updated_at = $15,
       retired_keys = $16, file_quota_mb = $17
 WHERE id = $1`,
		t.ID, t.PublicKey, t.OrgName, t.TrustLevel, capsOrNil(t.Ceiling), strsOrNil(t.AllowedSubjects),
		t.ExpiresAt, t.ExpiredAt, t.PreviousKey, t.PreviousKeyUntil, t.PendingKey, t.PendingKeyAt,
		t.RotatedAt, t.RevokedAt, time.Now().UTC(), retiredOrEmpty(t.RetiredKeys), t.FileQuotaMB)
	if err != nil {
		return fmt.Errorf("trust store: update: %w", errMap(err))
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// RepinLinks sets the pinned key of every link with a peer that still
// holds oldKey (a rotation signed by oldKey, or an admin re-pin).
func (s *FederationStore) RepinLinks(ctx context.Context, peerURL string, oldKey, newKey []byte) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
UPDATE vault_federations SET peer_pubkey = $3
 WHERE peer_url = $1 AND ($2::bytea IS NULL OR peer_pubkey = $2)`, peerURL, oldKey, newKey)
	if err != nil {
		return 0, fmt.Errorf("federation store: repin: %w", errMap(err))
	}
	return tag.RowsAffected(), nil
}

// SetServerKey replaces this server's keypair (own key rotation).
func (s *ServerKeyStore) SetServerKey(ctx context.Context, pub, priv []byte) error {
	tag, err := s.pool.Exec(ctx, `UPDATE server_keys SET public_key = $1, private_key = $2 WHERE id = 1`, pub, priv)
	if err != nil {
		return fmt.Errorf("server key store: set: %w", errMap(err))
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func retiredOrEmpty(k [][]byte) [][]byte {
	if k == nil {
		return [][]byte{}
	}
	return k
}
