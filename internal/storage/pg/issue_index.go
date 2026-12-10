package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// IssueIndexStore persists the issue index (migration 0018): the rows of
// notes of an indexed kind and the vault seq the index is current to.
type IssueIndexStore struct {
	pool *pgxpool.Pool
}

func NewIssueIndexStore(pool *pgxpool.Pool) *IssueIndexStore { return &IssueIndexStore{pool: pool} }

// LoadIssueIndex returns a book's persisted rows and watermark. ok is
// false when nothing usable is stored (no state, or another schema).
func (s *IssueIndexStore) LoadIssueIndex(ctx context.Context, vaultID uuid.UUID) (rows []domain.IssueIndexRow, watermark int64, ok bool, err error) {
	var schema int
	err = s.pool.QueryRow(ctx, `SELECT watermark, schema FROM issue_index_state WHERE vault_id = $1`, vaultID).Scan(&watermark, &schema)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, false, nil
	}
	if err != nil {
		return nil, 0, false, fmt.Errorf("issue index: state: %w", errMap(err))
	}
	if schema != domain.IssueIndexStoreSchema {
		return nil, 0, false, nil
	}
	rs, err := s.pool.Query(ctx, `SELECT note_id, path, kind, change_seq, meta, tasks FROM issue_index_rows WHERE vault_id = $1`, vaultID)
	if err != nil {
		return nil, 0, false, fmt.Errorf("issue index: rows: %w", errMap(err))
	}
	defer rs.Close()
	for rs.Next() {
		var r domain.IssueIndexRow
		var meta, tasks []byte
		if err := rs.Scan(&r.NoteID, &r.Path, &r.Kind, &r.ChangeSeq, &meta, &tasks); err != nil {
			return nil, 0, false, fmt.Errorf("issue index: scan: %w", err)
		}
		if err := json.Unmarshal(meta, &r.Meta); err != nil {
			continue // a damaged row is re-read from its file
		}
		if len(tasks) > 0 {
			var t domain.IssueTasks
			if err := json.Unmarshal(tasks, &t); err != nil {
				continue
			}
			r.Tasks = &t
		}
		rows = append(rows, r)
	}
	if err := rs.Err(); err != nil {
		return nil, 0, false, fmt.Errorf("issue index: rows: %w", errMap(err))
	}
	return rows, watermark, true, nil
}

// SaveIssueIndex applies one delta in a transaction: upserts and removals
// of rows, and the new watermark.
func (s *IssueIndexStore) SaveIssueIndex(ctx context.Context, vaultID uuid.UUID, upsert []domain.IssueIndexRow, remove []string, watermark int64) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
INSERT INTO issue_index_state (vault_id, watermark, schema) VALUES ($1, $2, $3)
ON CONFLICT (vault_id) DO UPDATE SET watermark = EXCLUDED.watermark, schema = EXCLUDED.schema`,
			vaultID, watermark, domain.IssueIndexStoreSchema); err != nil {
			return fmt.Errorf("issue index: state: %w", errMap(err))
		}
		if len(remove) > 0 {
			if _, err := tx.Exec(ctx, `DELETE FROM issue_index_rows WHERE vault_id = $1 AND note_id = ANY($2)`, vaultID, remove); err != nil {
				return fmt.Errorf("issue index: remove: %w", errMap(err))
			}
		}
		if len(upsert) == 0 {
			return nil
		}
		b := &pgx.Batch{}
		for _, r := range upsert {
			meta, err := json.Marshal(r.Meta)
			if err != nil {
				return fmt.Errorf("issue index: meta: %w", err)
			}
			var tasks []byte
			if r.Tasks != nil {
				if tasks, err = json.Marshal(r.Tasks); err != nil {
					return fmt.Errorf("issue index: tasks: %w", err)
				}
			}
			b.Queue(`
INSERT INTO issue_index_rows (vault_id, note_id, path, kind, change_seq, meta, tasks) VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (vault_id, note_id) DO UPDATE SET path = EXCLUDED.path, kind = EXCLUDED.kind,
  change_seq = EXCLUDED.change_seq, meta = EXCLUDED.meta, tasks = EXCLUDED.tasks`,
				vaultID, r.NoteID, r.Path, r.Kind, r.ChangeSeq, meta, tasks)
		}
		br := tx.SendBatch(ctx, b)
		for range upsert {
			if _, err := br.Exec(); err != nil {
				_ = br.Close()
				return fmt.Errorf("issue index: upsert: %w", errMap(err))
			}
		}
		return br.Close()
	})
}

// ResetIssueIndex drops a book's persisted rows and state (a rebuild).
func (s *IssueIndexStore) ResetIssueIndex(ctx context.Context, vaultID uuid.UUID) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM issue_index_rows WHERE vault_id = $1`, vaultID); err != nil {
			return fmt.Errorf("issue index: reset: %w", errMap(err))
		}
		if _, err := tx.Exec(ctx, `DELETE FROM issue_index_state WHERE vault_id = $1`, vaultID); err != nil {
			return fmt.Errorf("issue index: reset: %w", errMap(err))
		}
		return nil
	})
}
