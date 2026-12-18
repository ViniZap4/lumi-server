package pg

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// RecordFile logs an attachment write (put or delete) at a new vault seq
// (migration 0016, SPEC.md "Files"). It bumps vault_heads.seq under the
// same head lock as note writes and overwrites the path's row, so GET
// /changes serves the latest change of each path once. Returns the seq.
func (s *NoteStore) RecordFile(ctx context.Context, vaultID uuid.UUID, ch domain.FileChange) (int64, error) {
	if ch.Op != domain.FileOpPut && ch.Op != domain.FileOpDelete {
		return 0, fmt.Errorf("%w: file op %q", domain.ErrValidation, ch.Op)
	}
	if ch.Op == domain.FileOpDelete {
		ch.SHA256, ch.Size = "", 0
	}
	const q = `
INSERT INTO vault_files (vault_id, path, op, sha256, size, change_seq, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, NOW())
ON CONFLICT (vault_id, path) DO UPDATE
   SET op = EXCLUDED.op, sha256 = EXCLUDED.sha256, size = EXCLUDED.size,
       change_seq = EXCLUDED.change_seq, updated_at = NOW()`
	var seq int64
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		if seq, err = bumpHead(ctx, tx, vaultID); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, q, vaultID, ch.Path, ch.Op, ch.SHA256, ch.Size, seq); err != nil {
			return err
		}
		ev := domain.BookEvent{VaultID: vaultID, Type: domain.EventFileDeleted, PathAt: ch.Path}
		if ch.Op == domain.FileOpPut {
			size := ch.Size
			ev.Type, ev.Size = domain.EventFilePut, &size
		}
		return logEventTx(ctx, tx, ev)
	})
	if err != nil {
		return 0, fmt.Errorf("note store: record file: %w", errMap(err))
	}
	return seq, nil
}

func collectFileChanges(rows pgx.Rows) ([]domain.FileChange, error) {
	defer rows.Close()
	var out []domain.FileChange
	for rows.Next() {
		var f domain.FileChange
		if err := rows.Scan(&f.Path, &f.Op, &f.SHA256, &f.Size, &f.Seq); err != nil {
			return nil, fmt.Errorf("note store: file change scan: %w", err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("note store: file change rows: %w", err)
	}
	return out, nil
}
