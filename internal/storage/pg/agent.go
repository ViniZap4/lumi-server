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

// AgentStore persists the AI layer (docs/SPEC-AI.md; migrations 0014,
// 0015): agent tokens, runs, confirmations, book ai_policy and the
// consent ledger. Everything is erased with the user (FK cascade).
type AgentStore struct {
	pool *pgxpool.Pool
}

func NewAgentStore(pool *pgxpool.Pool) *AgentStore { return &AgentStore{pool: pool} }

// ---- tokens -----------------------------------------------------------------

const agentTokenCols = `id, user_id, token_hash, prefix, name, runtime, provider, all_books, books, scope, created_at, expires_at, last_used_at, revoked_at`

func scanAgentToken(row pgx.Row) (domain.AgentToken, error) {
	var t domain.AgentToken
	err := row.Scan(&t.ID, &t.UserID, &t.TokenHash, &t.Prefix, &t.Name, &t.Runtime, &t.Provider,
		&t.AllBooks, &t.Books, &t.Scope, &t.CreatedAt, &t.ExpiresAt, &t.LastUsedAt, &t.RevokedAt)
	return t, err
}

// CreateAgentToken inserts a token when the user holds fewer than max
// active ones (one transaction, so two concurrent mints cannot pass the
// cap together). Over the cap → domain.ErrConflict.
func (s *AgentStore) CreateAgentToken(ctx context.Context, t domain.AgentToken, max int) error {
	if t.Books == nil {
		t.Books = []uuid.UUID{}
	}
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		// Serialise mints per user.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('agent_tokens:' || $1::text))`, t.UserID); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM agent_tokens WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2`,
			t.UserID, t.CreatedAt).Scan(&n); err != nil {
			return err
		}
		if n >= max {
			return fmt.Errorf("agent store: %w: too many active agent tokens", domain.ErrConflict)
		}
		_, err := tx.Exec(ctx, `
INSERT INTO agent_tokens (id, user_id, token_hash, prefix, name, runtime, provider, all_books, books, scope, created_at, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			t.ID, t.UserID, t.TokenHash, t.Prefix, t.Name, t.Runtime, t.Provider, t.AllBooks, t.Books, t.Scope, t.CreatedAt, t.ExpiresAt)
		if err != nil {
			return fmt.Errorf("agent store: create token: %w", errMap(err))
		}
		return nil
	})
}

// AgentTokenByHash returns the token with this hash (revoked and expired
// ones included; the caller decides).
func (s *AgentStore) AgentTokenByHash(ctx context.Context, hash string) (domain.AgentToken, error) {
	t, err := scanAgentToken(s.pool.QueryRow(ctx, `SELECT `+agentTokenCols+` FROM agent_tokens WHERE token_hash = $1`, hash))
	if err != nil {
		return domain.AgentToken{}, fmt.Errorf("agent store: token by hash: %w", errMap(err))
	}
	return t, nil
}

// ListAgentTokens returns the user's tokens, newest first.
func (s *AgentStore) ListAgentTokens(ctx context.Context, userID uuid.UUID) ([]domain.AgentToken, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+agentTokenCols+` FROM agent_tokens WHERE user_id = $1 ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("agent store: list tokens: %w", errMap(err))
	}
	defer rows.Close()
	out := []domain.AgentToken{}
	for rows.Next() {
		t, err := scanAgentToken(rows)
		if err != nil {
			return nil, fmt.Errorf("agent store: scan token: %w", errMap(err))
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeAgentToken revokes the user's token (idempotent on an already
// revoked one). Someone else's or unknown → ErrNotFound.
func (s *AgentStore) RevokeAgentToken(ctx context.Context, userID, id uuid.UUID, now time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE agent_tokens SET revoked_at = COALESCE(revoked_at, $3) WHERE id = $1 AND user_id = $2`, id, userID, now)
	if err != nil {
		return fmt.Errorf("agent store: revoke: %w", errMap(err))
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("agent store: revoke: %w", domain.ErrNotFound)
	}
	return nil
}

// TouchAgentToken updates last_used_at at most once a minute.
func (s *AgentStore) TouchAgentToken(ctx context.Context, id uuid.UUID, now time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE agent_tokens SET last_used_at = $2 WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < $3)`,
		id, now, now.Add(-time.Minute))
	return errMap(err)
}

// ---- runs -------------------------------------------------------------------

// UpsertAgentRun records that the run was seen and returns it. A run
// idle for longer than domain.AgentRunTTL starts over (its taint is
// dropped with it: the purge would have removed it).
func (s *AgentStore) UpsertAgentRun(ctx context.Context, tokenID uuid.UUID, runID string, now time.Time) (domain.AgentRun, error) {
	r := domain.AgentRun{TokenID: tokenID, RunID: runID}
	var reason *string
	err := s.pool.QueryRow(ctx, `
INSERT INTO agent_runs (token_id, run_id, created_at, last_seen_at) VALUES ($1, $2, $3, $3)
ON CONFLICT (token_id, run_id) DO UPDATE SET
  last_seen_at = EXCLUDED.last_seen_at,
  created_at   = CASE WHEN agent_runs.last_seen_at <= $4 THEN EXCLUDED.created_at ELSE agent_runs.created_at END,
  tainted_at   = CASE WHEN agent_runs.last_seen_at <= $4 THEN NULL ELSE agent_runs.tainted_at END,
  taint_reason = CASE WHEN agent_runs.last_seen_at <= $4 THEN NULL ELSE agent_runs.taint_reason END
RETURNING created_at, last_seen_at, tainted_at, taint_reason`,
		tokenID, runID, now, now.Add(-domain.AgentRunTTL)).Scan(&r.CreatedAt, &r.LastSeenAt, &r.TaintedAt, &reason)
	if err != nil {
		return domain.AgentRun{}, fmt.Errorf("agent store: upsert run: %w", errMap(err))
	}
	if reason != nil {
		r.TaintReason = *reason
	}
	return r, nil
}

// TaintAgentRun marks the run tainted (the first reason sticks).
func (s *AgentStore) TaintAgentRun(ctx context.Context, tokenID uuid.UUID, runID, reason string, now time.Time) error {
	_, err := s.pool.Exec(ctx, `
INSERT INTO agent_runs (token_id, run_id, created_at, last_seen_at, tainted_at, taint_reason) VALUES ($1, $2, $3, $3, $3, $4)
ON CONFLICT (token_id, run_id) DO UPDATE SET
  tainted_at = COALESCE(agent_runs.tainted_at, EXCLUDED.tainted_at),
  taint_reason = COALESCE(agent_runs.taint_reason, EXCLUDED.taint_reason)`, tokenID, runID, now, reason)
	if err != nil {
		return fmt.Errorf("agent store: taint run: %w", errMap(err))
	}
	return nil
}

// ---- book policy ------------------------------------------------------------

// AIPolicyRecord is a book's stored policy and who set it.
type AIPolicyRecord struct {
	Policy        string // "" = unset
	SetBy         *uuid.UUID
	SetByUsername string
	SetAt         *time.Time
}

// GetAIPolicy returns the stored policy of the vault.
func (s *AgentStore) GetAIPolicy(ctx context.Context, vaultID uuid.UUID) (AIPolicyRecord, error) {
	var r AIPolicyRecord
	var policy, uname *string
	err := s.pool.QueryRow(ctx, `
SELECT v.ai_policy, v.ai_policy_set_by, u.username, v.ai_policy_set_at
  FROM vaults v LEFT JOIN users u ON u.id = v.ai_policy_set_by
 WHERE v.id = $1`, vaultID).Scan(&policy, &r.SetBy, &uname, &r.SetAt)
	if err != nil {
		return AIPolicyRecord{}, fmt.Errorf("agent store: get ai_policy: %w", errMap(err))
	}
	if policy != nil {
		r.Policy = *policy
	}
	if uname != nil {
		r.SetByUsername = *uname
	}
	return r, nil
}

// SetAIPolicy stores the vault's policy ("" clears it back to the default).
func (s *AgentStore) SetAIPolicy(ctx context.Context, vaultID uuid.UUID, policy string, by uuid.UUID, now time.Time) error {
	var p any
	if policy != "" {
		p = policy
	}
	tag, err := s.pool.Exec(ctx, `UPDATE vaults SET ai_policy = $2, ai_policy_set_by = $3, ai_policy_set_at = $4 WHERE id = $1`, vaultID, p, by, now)
	if err != nil {
		return fmt.Errorf("agent store: set ai_policy: %w", errMap(err))
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("agent store: set ai_policy: %w", domain.ErrNotFound)
	}
	return nil
}

// IsSharedBook reports whether the vault is shared (SPEC-AI §4.1): more
// than one member, a federated member, or an active federation link
// (home or follower; mirrors are followers).
func (s *AgentStore) IsSharedBook(ctx context.Context, vaultID uuid.UUID) (bool, error) {
	var shared bool
	err := s.pool.QueryRow(ctx, `
SELECT (SELECT count(*) FROM vault_members WHERE vault_id = $1) > 1
    OR EXISTS (SELECT 1 FROM federated_vault_members WHERE vault_id = $1)
    OR EXISTS (SELECT 1 FROM vault_federations WHERE vault_id = $1 AND status = 'active')`, vaultID).Scan(&shared)
	if err != nil {
		return false, fmt.Errorf("agent store: shared: %w", errMap(err))
	}
	return shared, nil
}

// ---- consents ---------------------------------------------------------------

const aiConsentCols = `id, user_id, provider, vault_id, scope, created_at, updated_at, expires_at`

func scanAIConsent(row pgx.Row) (domain.AIConsent, error) {
	var c domain.AIConsent
	err := row.Scan(&c.ID, &c.UserID, &c.Provider, &c.VaultID, &c.Scope, &c.CreatedAt, &c.UpdatedAt, &c.ExpiresAt)
	return c, err
}

// ListAIConsents returns the user's consent rows.
func (s *AgentStore) ListAIConsents(ctx context.Context, userID uuid.UUID) ([]domain.AIConsent, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+aiConsentCols+` FROM ai_consents WHERE user_id = $1 ORDER BY provider, vault_id NULLS FIRST`, userID)
	if err != nil {
		return nil, fmt.Errorf("agent store: list consents: %w", errMap(err))
	}
	defer rows.Close()
	out := []domain.AIConsent{}
	for rows.Next() {
		c, err := scanAIConsent(rows)
		if err != nil {
			return nil, fmt.Errorf("agent store: scan consent: %w", errMap(err))
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpsertAIConsent records the user's decision for (provider, vault).
func (s *AgentStore) UpsertAIConsent(ctx context.Context, c domain.AIConsent) (domain.AIConsent, error) {
	out, err := scanAIConsent(s.pool.QueryRow(ctx, `
INSERT INTO ai_consents (id, user_id, provider, vault_id, scope, created_at, updated_at, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $6, $7)
ON CONFLICT (user_id, provider, vault_id) DO UPDATE SET
  scope = EXCLUDED.scope, updated_at = EXCLUDED.updated_at, expires_at = EXCLUDED.expires_at
RETURNING `+aiConsentCols, c.ID, c.UserID, c.Provider, c.VaultID, c.Scope, c.CreatedAt, c.ExpiresAt))
	if err != nil {
		return domain.AIConsent{}, fmt.Errorf("agent store: upsert consent: %w", errMap(err))
	}
	return out, nil
}

// DeleteAIConsent deletes one of the user's rows.
func (s *AgentStore) DeleteAIConsent(ctx context.Context, userID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM ai_consents WHERE id = $1 AND user_id = $2`, id, userID)
	if err != nil {
		return fmt.Errorf("agent store: delete consent: %w", errMap(err))
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("agent store: delete consent: %w", domain.ErrNotFound)
	}
	return nil
}

// EraseAIConsents deletes every row of the user (LGPD).
func (s *AgentStore) EraseAIConsents(ctx context.Context, userID uuid.UUID) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM ai_consents WHERE user_id = $1`, userID)
	if err != nil {
		return 0, fmt.Errorf("agent store: erase consents: %w", errMap(err))
	}
	return tag.RowsAffected(), nil
}

// ---- confirmations ----------------------------------------------------------

const aiConfirmCols = `id, secret_hash, token_id, user_id, vault_id, run_id, request_sha256, reasons, summary, status, created_at, expires_at, decided_at, decided_by_client, used_at`

func scanAIConfirmation(row pgx.Row) (domain.AIConfirmation, error) {
	var c domain.AIConfirmation
	var summary []byte
	var client *string
	err := row.Scan(&c.ID, &c.SecretHash, &c.TokenID, &c.UserID, &c.VaultID, &c.RunID, &c.RequestSHA256, &c.Reasons,
		&summary, &c.Status, &c.CreatedAt, &c.ExpiresAt, &c.DecidedAt, &client, &c.UsedAt)
	c.Summary = summary
	if client != nil {
		c.DecidedByClient = *client
	}
	return c, err
}

// InsertAIConfirmation stores a pending confirmation.
func (s *AgentStore) InsertAIConfirmation(ctx context.Context, c domain.AIConfirmation) error {
	_, err := s.pool.Exec(ctx, `
INSERT INTO ai_confirmations (id, secret_hash, token_id, user_id, vault_id, run_id, request_sha256, reasons, summary, status, created_at, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'pending', $10, $11)`,
		c.ID, c.SecretHash, c.TokenID, c.UserID, c.VaultID, c.RunID, c.RequestSHA256, c.Reasons, []byte(c.Summary), c.CreatedAt, c.ExpiresAt)
	if err != nil {
		return fmt.Errorf("agent store: insert confirmation: %w", errMap(err))
	}
	return nil
}

// GetAIConfirmation returns one confirmation.
func (s *AgentStore) GetAIConfirmation(ctx context.Context, id string) (domain.AIConfirmation, error) {
	c, err := scanAIConfirmation(s.pool.QueryRow(ctx, `SELECT `+aiConfirmCols+` FROM ai_confirmations WHERE id = $1`, id))
	if err != nil {
		return domain.AIConfirmation{}, fmt.Errorf("agent store: get confirmation: %w", errMap(err))
	}
	return c, nil
}

// ListPendingAIConfirmations returns the user's undecided, unexpired ones.
func (s *AgentStore) ListPendingAIConfirmations(ctx context.Context, userID uuid.UUID, now time.Time) ([]domain.AIConfirmation, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+aiConfirmCols+` FROM ai_confirmations
WHERE user_id = $1 AND status = 'pending' AND expires_at > $2 ORDER BY created_at`, userID, now)
	if err != nil {
		return nil, fmt.Errorf("agent store: list confirmations: %w", errMap(err))
	}
	defer rows.Close()
	out := []domain.AIConfirmation{}
	for rows.Next() {
		c, err := scanAIConfirmation(rows)
		if err != nil {
			return nil, fmt.Errorf("agent store: scan confirmation: %w", errMap(err))
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DecideAIConfirmation approves or denies the user's pending, unexpired
// confirmation. Anything else → ErrNotFound (decided, expired, someone
// else's).
func (s *AgentStore) DecideAIConfirmation(ctx context.Context, userID uuid.UUID, id, status, client string, now time.Time) (domain.AIConfirmation, error) {
	c, err := scanAIConfirmation(s.pool.QueryRow(ctx, `
UPDATE ai_confirmations SET status = $3, decided_at = $5, decided_by_client = $4
 WHERE id = $1 AND user_id = $2 AND status = 'pending' AND expires_at > $5 AND used_at IS NULL
RETURNING `+aiConfirmCols, id, userID, status, client, now))
	if err != nil {
		return domain.AIConfirmation{}, fmt.Errorf("agent store: decide confirmation: %w", errMap(err))
	}
	return c, nil
}

// RedeemAIConfirmation atomically consumes an approved confirmation bound
// to (secret, token, request hash) that has not expired. ok = false when
// it cannot be redeemed; c is then the row the secret names (if any) so
// the caller can tell pending/denied/expired/used apart.
func (s *AgentStore) RedeemAIConfirmation(ctx context.Context, secretHash string, tokenID uuid.UUID, requestSHA string, now time.Time) (domain.AIConfirmation, bool, error) {
	c, err := scanAIConfirmation(s.pool.QueryRow(ctx, `
UPDATE ai_confirmations SET used_at = $4
 WHERE secret_hash = $1 AND token_id = $2 AND request_sha256 = $3
   AND status = 'approved' AND used_at IS NULL AND expires_at > $4
RETURNING `+aiConfirmCols, secretHash, tokenID, requestSHA, now))
	if err == nil {
		return c, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return domain.AIConfirmation{}, false, fmt.Errorf("agent store: redeem: %w", errMap(err))
	}
	c, err = scanAIConfirmation(s.pool.QueryRow(ctx, `SELECT `+aiConfirmCols+` FROM ai_confirmations WHERE secret_hash = $1 AND token_id = $2`, secretHash, tokenID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.AIConfirmation{}, false, nil
		}
		return domain.AIConfirmation{}, false, fmt.Errorf("agent store: redeem lookup: %w", errMap(err))
	}
	return c, false, nil
}

// ---- retention --------------------------------------------------------------

// PurgeAgent drops idle runs, old confirmations and tokens expired or
// revoked for longer than the retention.
func (s *AgentStore) PurgeAgent(ctx context.Context, now time.Time) (int64, error) {
	var total int64
	for _, q := range []struct {
		sql string
		arg time.Time
	}{
		{`DELETE FROM agent_runs WHERE last_seen_at <= $1`, now.Add(-domain.AgentRunTTL)},
		{`DELETE FROM ai_confirmations WHERE created_at <= $1`, now.Add(-domain.AIConfirmationRetain)},
		{`DELETE FROM agent_tokens WHERE COALESCE(revoked_at, expires_at) <= $1`, now.Add(-domain.AgentTokenRetainRevoke)},
		{`DELETE FROM ai_consents WHERE scope = 'once' AND expires_at <= $1`, now},
	} {
		tag, err := s.pool.Exec(ctx, q.sql, q.arg)
		if err != nil {
			return total, fmt.Errorf("agent store: purge: %w", errMap(err))
		}
		total += tag.RowsAffected()
	}
	return total, nil
}
