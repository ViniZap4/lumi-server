package pg

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// OpsStore persists the operations executor's idempotency records
// (op_requests) and changesets (migration 0013, docs/SPEC-OPS.md §10.4,
// §12). Both are erased with the user and the vault (FK cascade) and, by
// NoteStore.Delete, with any note they touched.
type OpsStore struct {
	pool db
}

func NewOpsStore(pool *pgxpool.Pool) *OpsStore { return &OpsStore{pool: db{pool}} }

// ReserveOpRequest claims (user, key) for a running request. When the key
// is free (or its record expired, or a previous run was abandoned while
// still pending for longer than staleAfter) it inserts a pending row and
// returns reserved = true. Otherwise it returns the existing record.
func (s *OpsStore) ReserveOpRequest(ctx context.Context, r domain.OpRequest, staleAfter time.Duration) (domain.OpRequest, bool, error) {
	var out domain.OpRequest
	reserved := false
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		const ins = `
INSERT INTO op_requests (user_id, idempotency_key, vault_id, request_sha256, status, created_at, expires_at)
VALUES ($1, $2, $3, $4, 0, $5, $6)
ON CONFLICT (user_id, idempotency_key) DO UPDATE
   SET vault_id = EXCLUDED.vault_id, request_sha256 = EXCLUDED.request_sha256, status = 0,
       response = NULL, note_ids = '{}', created_at = EXCLUDED.created_at, expires_at = EXCLUDED.expires_at
 WHERE op_requests.expires_at <= $5
    OR (op_requests.status = 0 AND op_requests.created_at <= $7)
RETURNING TRUE`
		var ok bool
		err := tx.QueryRow(ctx, ins, r.UserID, r.IdempotencyKey, r.VaultID, r.RequestSHA256,
			r.CreatedAt, r.ExpiresAt, r.CreatedAt.Add(-staleAfter)).Scan(&ok)
		if err == nil {
			reserved = true
			out = r
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var resp []byte
		err = tx.QueryRow(ctx, `
SELECT vault_id, request_sha256, status, response, note_ids, created_at, expires_at
  FROM op_requests WHERE user_id = $1 AND idempotency_key = $2`, r.UserID, r.IdempotencyKey).Scan(
			&out.VaultID, &out.RequestSHA256, &out.Status, &resp, &out.NoteIDs, &out.CreatedAt, &out.ExpiresAt)
		out.UserID, out.IdempotencyKey, out.Response = r.UserID, r.IdempotencyKey, resp
		return err
	})
	if err != nil {
		return domain.OpRequest{}, false, fmt.Errorf("ops store: reserve: %w", errMap(err))
	}
	return out, reserved, nil
}

// FinishOpRequest stores the response of a reserved request.
func (s *OpsStore) FinishOpRequest(ctx context.Context, userID uuid.UUID, key string, status int, response json.RawMessage, noteIDs []string) error {
	if noteIDs == nil {
		noteIDs = []string{}
	}
	_, err := s.pool.Exec(ctx, `
UPDATE op_requests SET status = $3, response = $4, note_ids = $5
 WHERE user_id = $1 AND idempotency_key = $2`, userID, key, status, []byte(response), noteIDs)
	if err != nil {
		return fmt.Errorf("ops store: finish: %w", errMap(err))
	}
	return nil
}

// ReleaseOpRequest drops a pending reservation (the request failed before
// applying anything), so a retry can run.
func (s *OpsStore) ReleaseOpRequest(ctx context.Context, userID uuid.UUID, key string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM op_requests WHERE user_id = $1 AND idempotency_key = $2 AND status = 0`, userID, key)
	if err != nil {
		return fmt.Errorf("ops store: release: %w", errMap(err))
	}
	return nil
}

// InsertChangeset stores a changeset.
func (s *OpsStore) InsertChangeset(ctx context.Context, c domain.Changeset) error {
	if c.NoteIDs == nil {
		c.NoteIDs = []string{}
	}
	var reverts any
	if c.Reverts != "" {
		reverts = c.Reverts
	}
	var runID any
	if c.RunID != "" {
		runID = c.RunID
	}
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
INSERT INTO changesets (id, user_id, vault_id, origin, note_ids, ops, inverse, reverts, created_at, expires_at, agent_token_id, run_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			c.ID, c.UserID, c.VaultID, c.Origin, c.NoteIDs, []byte(c.Ops), []byte(c.Inverse), reverts, c.CreatedAt, c.ExpiresAt, c.AgentTokenID, runID); err != nil {
			return err
		}
		return changesetEventTx(ctx, tx, c)
	})
	if err != nil {
		return fmt.Errorf("ops store: insert changeset: %w", errMap(err))
	}
	return nil
}

// GetChangeset returns an unexpired changeset (ErrNotFound otherwise).
func (s *OpsStore) GetChangeset(ctx context.Context, id string) (domain.Changeset, error) {
	var c domain.Changeset
	var ops, inv []byte
	var reverts, revertedBy, runID *string
	err := s.pool.QueryRow(ctx, `
SELECT id, user_id, vault_id, origin, note_ids, ops, inverse, reverts, reverted_by, created_at, expires_at, agent_token_id, run_id
  FROM changesets WHERE id = $1 AND expires_at > NOW()`, id).Scan(
		&c.ID, &c.UserID, &c.VaultID, &c.Origin, &c.NoteIDs, &ops, &inv, &reverts, &revertedBy, &c.CreatedAt, &c.ExpiresAt, &c.AgentTokenID, &runID)
	if err != nil {
		return domain.Changeset{}, fmt.Errorf("ops store: get changeset: %w", errMap(err))
	}
	c.Ops, c.Inverse = ops, inv
	if reverts != nil {
		c.Reverts = *reverts
	}
	if revertedBy != nil {
		c.RevertedBy = *revertedBy
	}
	if runID != nil {
		c.RunID = *runID
	}
	return c, nil
}

// ClaimRevert marks id as reverted by by, only when nobody reverted it
// yet. by = "" clears a claim (a revert that applied nothing).
func (s *OpsStore) ClaimRevert(ctx context.Context, id, by string) (bool, error) {
	var tag interface{ RowsAffected() int64 }
	var err error
	if by == "" {
		tag, err = s.pool.Exec(ctx, `UPDATE changesets SET reverted_by = NULL WHERE id = $1`, id)
	} else {
		tag, err = s.pool.Exec(ctx, `UPDATE changesets SET reverted_by = $2 WHERE id = $1 AND reverted_by IS NULL`, id, by)
	}
	if err != nil {
		return false, fmt.Errorf("ops store: claim revert: %w", errMap(err))
	}
	return tag.RowsAffected() == 1, nil
}

// PurgeExpiredOps deletes expired changesets and idempotency records.
func (s *OpsStore) PurgeExpiredOps(ctx context.Context, now time.Time) (int64, error) {
	var n int64
	for _, q := range []string{
		`DELETE FROM changesets WHERE expires_at <= $1`,
		`DELETE FROM op_requests WHERE expires_at <= $1`,
	} {
		tag, err := s.pool.Exec(ctx, q, now)
		if err != nil {
			return n, fmt.Errorf("ops store: purge: %w", errMap(err))
		}
		n += tag.RowsAffected()
	}
	return n, nil
}

// eraseNoteOpsTx deletes every changeset and idempotency record that
// touched a note (LGPD: the stored inverse holds removed note text).
func eraseNoteOpsTx(ctx context.Context, tx pgx.Tx, vaultID uuid.UUID, noteID string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM changesets WHERE vault_id = $1 AND note_ids @> ARRAY[$2]::text[]`, vaultID, noteID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM op_requests WHERE vault_id = $1 AND note_ids @> ARRAY[$2]::text[]`, vaultID, noteID)
	return err
}

// renameNoteOpsTx puts newID in the place of oldID in the changesets and the
// idempotency records of a book: only where a note is named (note_id, and id in
// an answer), never in a path or a text that happens to be the same. The note
// of an op in an answer is what the caller wrote, and stays: as a path it still
// finds the note.
func renameNoteOpsTx(ctx context.Context, tx pgx.Tx, vaultID uuid.UUID, oldID, newID string) error {
	list := func(column string) string {
		return `(SELECT COALESCE(jsonb_agg(CASE WHEN e.v ->> 'note_id' = $2 THEN jsonb_set(e.v, '{note_id}', to_jsonb($3::text)) ELSE e.v END ORDER BY e.i), '[]'::jsonb)
          FROM jsonb_array_elements(` + column + `) WITH ORDINALITY AS e(v, i))`
	}
	if _, err := tx.Exec(ctx, `
UPDATE changesets SET
  note_ids = array_replace(note_ids, $2::text, $3::text),
  ops      = CASE WHEN jsonb_typeof(ops) = 'array' THEN `+list(`ops`)+` ELSE ops END,
  inverse  = CASE WHEN jsonb_typeof(inverse -> 'entries') = 'array'
                  THEN jsonb_set(inverse, '{entries}', `+list(`inverse -> 'entries'`)+`) ELSE inverse END
 WHERE vault_id = $1 AND note_ids @> ARRAY[$2]::text[]`, vaultID, oldID, newID); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `
SELECT user_id, idempotency_key, response FROM op_requests
 WHERE vault_id = $1 AND note_ids @> ARRAY[$2]::text[] FOR UPDATE`, vaultID, oldID)
	if err != nil {
		return err
	}
	type request struct {
		user     uuid.UUID
		key      string
		response []byte
	}
	requests, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (r request, err error) {
		err = row.Scan(&r.user, &r.key, &r.response)
		return r, err
	})
	if err != nil {
		return err
	}
	for _, r := range requests {
		answer, err := renameNoteInAnswer(r.response, oldID, newID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
UPDATE op_requests SET response = $3, note_ids = array_replace(note_ids, $4::text, $5::text)
 WHERE user_id = $1 AND idempotency_key = $2`, r.user, r.key, answer, oldID, newID); err != nil {
			return err
		}
	}
	return nil
}

// renameNoteInAnswer replaces the fields id and note_id that are oldID. A nil
// answer (a request still running) stays nil.
func renameNoteInAnswer(raw []byte, oldID, newID string) ([]byte, error) {
	if raw == nil {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // 53 bits are not enough for every number of an answer
	var answer any
	if err := dec.Decode(&answer); err != nil {
		return nil, err
	}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, x := range v {
				walk(x)
			}
		case map[string]any:
			for k, x := range v {
				if x == any(oldID) && (k == "id" || k == "note_id") {
					v[k] = newID
					continue
				}
				walk(x)
			}
		}
	}
	walk(answer)
	return json.Marshal(answer)
}

// RunNoteIDs lists the distinct notes an agent run has already written
// (changesets of the token's run; SPEC-PROJECTS-V2 §7 bulk confirmation).
func (s *OpsStore) RunNoteIDs(ctx context.Context, tokenID uuid.UUID, runID string) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
SELECT DISTINCT n FROM changesets, unnest(note_ids) AS n
 WHERE agent_token_id = $1 AND run_id = $2 AND expires_at > NOW()`, tokenID, runID)
	if err != nil {
		return nil, fmt.Errorf("ops store: run notes: %w", errMap(err))
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("ops store: run notes: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// changesetEventTx logs changeset.applied (or .reverted for a revert's
// changeset) with the op names and note ids, plus each note's path for
// the delivery filter (SPEC-EVENTS §2.3, §9): the current row, else the
// last tombstone's path; a note with neither is never delivered.
func changesetEventTx(ctx context.Context, tx pgx.Tx, c domain.Changeset) error {
	if on, err := eventsEnabledTx(ctx, tx, c.VaultID); err != nil || !on {
		return err
	}
	var calls []struct {
		Op string `json:"op"`
	}
	_ = json.Unmarshal(c.Ops, &calls)
	seen := map[string]bool{}
	var names []string
	for _, o := range calls {
		if o.Op != "" && !seen[o.Op] {
			seen[o.Op] = true
			names = append(names, o.Op)
		}
	}
	paths := make([]string, len(c.NoteIDs))
	for i, id := range c.NoteIDs {
		err := tx.QueryRow(ctx, `
SELECT COALESCE((SELECT path FROM notes WHERE vault_id = $1 AND id = $2),
                (SELECT old_path FROM note_tombstones WHERE vault_id = $1 AND note_id = $2 ORDER BY seq DESC LIMIT 1), '')`,
			c.VaultID, id).Scan(&paths[i])
		if err != nil {
			return err
		}
	}
	typ := domain.EventChangesetApplied
	if c.Reverts != "" {
		typ = domain.EventChangesetReverted
	}
	user := c.UserID
	return logEventTx(ctx, tx, domain.BookEvent{VaultID: c.VaultID, Type: typ, ChangesetID: c.ID, ActorID: &user,
		Origin: c.Origin, Ops: names, NoteIDs: append([]string(nil), c.NoteIDs...), NotePaths: paths})
}
