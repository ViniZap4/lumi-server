package pg

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/federation"
)

// FederationFileStore persists attachments in federation
// (docs/SPEC-ENTERPRISE.md §14.8.10, migration 0030): the per-link file
// rows and the reference index of home's notes.
type FederationFileStore struct {
	pool *pgxpool.Pool
}

func NewFederationFileStore(pool *pgxpool.Pool) *FederationFileStore {
	return &FederationFileStore{pool: pool}
}

var _ federation.FileLinkStore = (*FederationFileStore)(nil)

func nullCause(c string) any {
	if c == "" {
		return nil
	}
	return c
}

// FileLinks lists one direction of a link's rows.
func (s *FederationFileStore) FileLinks(ctx context.Context, fedID uuid.UUID, dir string) ([]federation.FileLink, error) {
	rows, err := s.pool.Query(ctx, `
SELECT path, sha256, size, state, COALESCE(cause, ''), COALESCE(local_path, ''), updated_at
  FROM federation_file_links WHERE federation_id = $1 AND direction = $2`, fedID, dir)
	if err != nil {
		return nil, fmt.Errorf("federation files: list: %w", errMap(err))
	}
	defer rows.Close()
	var out []federation.FileLink
	for rows.Next() {
		var r federation.FileLink
		var sha string
		if err := rows.Scan(&r.Path, &sha, &r.Size, &r.State, &r.Cause, &r.Local, &r.UpdatedAt); err != nil {
			return nil, fmt.Errorf("federation files: scan: %w", err)
		}
		b, err := hex.DecodeString(sha)
		if err != nil || len(b) != len(r.Hash) {
			return nil, fmt.Errorf("federation files: bad sha256 in row")
		}
		copy(r.Hash[:], b)
		r.FederationID, r.Direction = fedID, dir
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpsertFileLinks writes rows in one batch (an opening may name 200 000).
func (s *FederationFileStore) UpsertFileLinks(ctx context.Context, rows []federation.FileLink) error {
	if len(rows) == 0 {
		return nil
	}
	const q = `
INSERT INTO federation_file_links (federation_id, direction, path, sha256, size, state, cause, local_path, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (federation_id, direction, path) DO UPDATE
   SET sha256 = EXCLUDED.sha256, size = EXCLUDED.size, state = EXCLUDED.state,
       cause = EXCLUDED.cause, local_path = EXCLUDED.local_path, updated_at = EXCLUDED.updated_at`
	const chunk = 1000
	for i := 0; i < len(rows); i += chunk {
		end := min(i+chunk, len(rows))
		b := &pgx.Batch{}
		for _, r := range rows[i:end] {
			at := r.UpdatedAt
			if at.IsZero() {
				at = time.Now().UTC()
			}
			b.Queue(q, r.FederationID, r.Direction, r.Path, r.Hash.String(), r.Size, r.State, nullCause(r.Cause), nullCause(r.Local), at)
		}
		if err := s.pool.SendBatch(ctx, b).Close(); err != nil {
			return fmt.Errorf("federation files: upsert: %w", errMap(err))
		}
	}
	return nil
}

func (s *FederationFileStore) DeleteFileLink(ctx context.Context, fedID uuid.UUID, dir, path string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM federation_file_links WHERE federation_id = $1 AND direction = $2 AND path = $3`, fedID, dir, path)
	if err != nil {
		return fmt.Errorf("federation files: delete: %w", errMap(err))
	}
	return nil
}

func (s *FederationFileStore) DeleteFileLinksFor(ctx context.Context, fedID uuid.UUID, dir string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM federation_file_links WHERE federation_id = $1 AND direction = $2`, fedID, dir)
	if err != nil {
		return fmt.Errorf("federation files: delete link: %w", errMap(err))
	}
	return nil
}

// MarkFileRemoving flips the out rows of the vault's links that hold
// path to removing (the erasure trail, §14.8.6).
func (s *FederationFileStore) MarkFileRemoving(ctx context.Context, vaultID uuid.UUID, path string, at time.Time) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `
UPDATE federation_file_links l
   SET state = 'removing', cause = NULL, updated_at = $3
  FROM vault_federations f
 WHERE f.id = l.federation_id AND f.vault_id = $1 AND l.direction = 'out' AND l.path = $2 AND l.state <> 'removing'
RETURNING l.federation_id`, vaultID, path, at)
	if err != nil {
		return nil, fmt.Errorf("federation files: mark removing: %w", errMap(err))
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// NoteRefs lists the raw link targets of every note of a book.
func (s *FederationFileStore) NoteRefs(ctx context.Context, vaultID uuid.UUID) ([]federation.NoteRef, error) {
	rows, err := s.pool.Query(ctx, `SELECT note_id, raw_target, kind, base_folder FROM note_attachment_refs WHERE vault_id = $1`, vaultID)
	if err != nil {
		return nil, fmt.Errorf("note refs: list: %w", errMap(err))
	}
	defer rows.Close()
	var out []federation.NoteRef
	for rows.Next() {
		var r federation.NoteRef
		if err := rows.Scan(&r.NoteID, &r.Target, &r.Kind, &r.BaseFolder); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

const insertRef = `
INSERT INTO note_attachment_refs (vault_id, note_id, raw_target, kind, base_folder)
SELECT $1, $2, $3, $4, $5 WHERE EXISTS (SELECT 1 FROM notes WHERE vault_id = $1 AND id = $2)
ON CONFLICT DO NOTHING`

// ReplaceNoteRefs replaces one note's targets. A note deleted meanwhile
// keeps none (the rows would cascade anyway).
func (s *FederationFileStore) ReplaceNoteRefs(ctx context.Context, vaultID uuid.UUID, noteID string, refs []federation.NoteRef) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM note_attachment_refs WHERE vault_id = $1 AND note_id = $2`, vaultID, noteID); err != nil {
			return fmt.Errorf("note refs: replace: %w", errMap(err))
		}
		return queueRefs(ctx, tx, vaultID, refs)
	})
}

// ReplaceVaultRefs rebuilds a whole book's index in one transaction.
func (s *FederationFileStore) ReplaceVaultRefs(ctx context.Context, vaultID uuid.UUID, refs []federation.NoteRef) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM note_attachment_refs WHERE vault_id = $1`, vaultID); err != nil {
			return fmt.Errorf("note refs: rebuild: %w", errMap(err))
		}
		return queueRefs(ctx, tx, vaultID, refs)
	})
}

func queueRefs(ctx context.Context, tx pgx.Tx, vaultID uuid.UUID, refs []federation.NoteRef) error {
	const chunk = 1000
	for i := 0; i < len(refs); i += chunk {
		end := min(i+chunk, len(refs))
		b := &pgx.Batch{}
		for _, r := range refs[i:end] {
			b.Queue(insertRef, vaultID, r.NoteID, r.Target, r.Kind, r.BaseFolder)
		}
		if err := tx.SendBatch(ctx, b).Close(); err != nil {
			return fmt.Errorf("note refs: insert: %w", errMap(err))
		}
	}
	return nil
}

// FileLinkStats aggregates every link's rows for health and the erasure
// SLA (§14.8.6, §14.8.9).
func (s *FederationFileStore) FileLinkStats(ctx context.Context) ([]federation.FileLinkStat, error) {
	rows, err := s.pool.Query(ctx, `
SELECT f.id, f.vault_id, f.peer_url,
       COUNT(*) FILTER (WHERE l.direction = 'out' AND l.state = 'removing'),
       MIN(l.updated_at) FILTER (WHERE l.direction = 'out' AND l.state = 'removing'),
       COUNT(*) FILTER (WHERE l.direction = 'in' AND l.state = 'pending'),
       COALESCE(SUM(l.size) FILTER (WHERE l.direction = 'in' AND l.state = 'present'), 0)
  FROM federation_file_links l
  JOIN vault_federations f ON f.id = l.federation_id
 GROUP BY f.id, f.vault_id, f.peer_url`)
	if err != nil {
		return nil, fmt.Errorf("federation files: stats: %w", errMap(err))
	}
	defer rows.Close()
	var out []federation.FileLinkStat
	for rows.Next() {
		var st federation.FileLinkStat
		if err := rows.Scan(&st.FederationID, &st.VaultID, &st.PeerURL, &st.Removing, &st.OldestRemoving, &st.PendingIn, &st.QuotaUsed); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Skips by cause.
	crow, err := s.pool.Query(ctx, `
SELECT federation_id, cause, COUNT(*) FROM federation_file_links
 WHERE direction = 'out' AND state = 'skipped' AND cause IS NOT NULL GROUP BY federation_id, cause`)
	if err != nil {
		return nil, fmt.Errorf("federation files: skipped: %w", errMap(err))
	}
	defer crow.Close()
	byID := map[uuid.UUID]int{}
	for i := range out {
		byID[out[i].FederationID] = i
	}
	for crow.Next() {
		var id uuid.UUID
		var cause string
		var n int64
		if err := crow.Scan(&id, &cause, &n); err != nil {
			return nil, err
		}
		if i, ok := byID[id]; ok {
			if out[i].SkippedOut == nil {
				out[i].SkippedOut = map[string]int64{}
			}
			out[i].SkippedOut[cause] = n
		}
	}
	return out, crow.Err()
}

// SetFiles turns a link's `files` switch on or off (§14.8.9).
func (s *FederationStore) SetFiles(ctx context.Context, id uuid.UUID, on bool) error {
	tag, err := s.pool.Exec(ctx, `UPDATE vault_federations SET files = $2 WHERE id = $1`, id, on)
	if err != nil {
		return fmt.Errorf("federation store: set files: %w", errMap(err))
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}
