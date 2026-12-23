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

// NoteStore persists note metadata. Note bodies live on the filesystem; CRDT
// state lives in note_yjs_snapshots / note_yjs_updates (Phase 2).
//
// Every write bumps the vault's change sequence (vault_heads.seq) in the
// same transaction and returns the new seq (SPEC-LIVROS §3.4). The head
// row is locked first in every write, so writers to one vault serialise
// until commit and commit order equals seq order: a reader that saw head
// H can never later find a commit with seq <= H appear.
type NoteStore struct {
	pool db
}

func NewNoteStore(pool *pgxpool.Pool) *NoteStore {
	return &NoteStore{pool: db{pool}}
}

const noteCols = `id, vault_id, path, title, created_at, updated_at, change_seq, crdt_epoch`

// bumpHeadSQL hands out the next seq for a vault. INSERT … ON CONFLICT
// covers vaults created after migration 0006 (no head row yet); either
// branch row-locks the head until the transaction ends.
const bumpHeadSQL = `
INSERT INTO vault_heads (vault_id, seq) VALUES ($1, 1)
ON CONFLICT (vault_id) DO UPDATE
   SET seq = vault_heads.seq + 1, updated_at = NOW()
RETURNING seq`

func bumpHead(ctx context.Context, tx pgx.Tx, vaultID uuid.UUID) (int64, error) {
	var seq int64
	if err := tx.QueryRow(ctx, bumpHeadSQL, vaultID).Scan(&seq); err != nil {
		return 0, fmt.Errorf("bump head: %w", errMap(err))
	}
	return seq, nil
}

// Upsert writes note metadata (create, move, rename, copy, federation
// create) and returns the vault seq stamped on the row.
//
// crdt_epoch is written on INSERT only (n.CRDTEpoch, or a fresh epoch
// when empty). An update keeps the stored epoch: metadata changes never
// start a new CRDT history; only SeedSnapshot rotates it.
func (s *NoteStore) Upsert(ctx context.Context, n domain.Note) (int64, error) {
	const q = `
INSERT INTO notes (id, vault_id, path, title, created_at, updated_at, change_seq, crdt_epoch)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (vault_id, id) DO UPDATE
   SET path       = EXCLUDED.path,
       title      = EXCLUDED.title,
       updated_at = EXCLUDED.updated_at,
       change_seq = EXCLUDED.change_seq`
	epoch := n.CRDTEpoch
	if epoch == "" {
		epoch = domain.NewCRDTEpoch()
	}
	var seq int64
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		if seq, err = bumpHead(ctx, tx, n.VaultID); err != nil {
			return err
		}
		// The event log (SPEC-EVENTS §2.1): created or moved, decided by
		// the row as it was (read only when the book logs).
		on, err := eventsEnabledTx(ctx, tx, n.VaultID)
		if err != nil {
			return err
		}
		var oldPath string
		existed := false
		if on {
			err = tx.QueryRow(ctx, `SELECT path FROM notes WHERE vault_id = $1 AND id = $2`, n.VaultID, n.ID).Scan(&oldPath)
			switch {
			case err == nil:
				existed = true
			case errors.Is(err, pgx.ErrNoRows):
			default:
				return err
			}
		}
		if _, err = tx.Exec(ctx, q, n.ID, n.VaultID, n.Path, n.Title, n.CreatedAt, n.UpdatedAt, seq, epoch); err != nil {
			return err
		}
		switch {
		case !on:
		case !existed:
			return logEventTx(ctx, tx, domain.BookEvent{VaultID: n.VaultID, Type: domain.EventNoteCreated, NoteID: n.ID,
				PathAt: n.Path, Kind: noteKindTx(ctx, tx, n.VaultID, n.ID, n.Path)})
		case oldPath != n.Path:
			return logEventTx(ctx, tx, domain.BookEvent{VaultID: n.VaultID, Type: domain.EventNoteMoved, NoteID: n.ID,
				PathAt: n.Path, OldPathAt: oldPath})
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("note store: upsert: %w", errMap(err))
	}
	return seq, nil
}

// TouchContent records a (coalesced) content edit: bumps the vault seq and
// stamps change_seq + updated_at. ErrNotFound if the note is gone (the
// bump is rolled back, so no seq is burnt).
func (s *NoteStore) TouchContent(ctx context.Context, vaultID uuid.UUID, id string, at time.Time) (int64, error) {
	const q = `UPDATE notes SET change_seq = $3, updated_at = $4 WHERE vault_id = $1 AND id = $2`
	var seq int64
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		if seq, err = bumpHead(ctx, tx, vaultID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, q, vaultID, id, seq, at)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return domain.ErrNotFound
		}
		// note.updated, coalesced per note (SPEC-EVENTS §2.1): the first
		// bump of a window logs now, the rest once at its end
		// (EventLog.FlushContent).
		if on, err := eventsEnabledTx(ctx, tx, vaultID); err != nil || !on {
			return err
		}
		if !takeContentSlot(vaultID, id) {
			return nil
		}
		var p string
		if err := tx.QueryRow(ctx, `SELECT path FROM notes WHERE vault_id = $1 AND id = $2`, vaultID, id).Scan(&p); err != nil {
			return err
		}
		return logEventTx(ctx, tx, domain.BookEvent{VaultID: vaultID, Type: domain.EventNoteUpdated, NoteID: id,
			PathAt: p, ChangeSeq: seq, Fields: []string{"body"}})
	})
	if err != nil {
		return 0, fmt.Errorf("note store: touch content: %w", errMap(err))
	}
	return seq, nil
}

func (s *NoteStore) Get(ctx context.Context, vaultID uuid.UUID, id string) (domain.Note, error) {
	q := `SELECT ` + noteCols + ` FROM notes WHERE vault_id = $1 AND id = $2`
	return s.scanOne(ctx, q, vaultID, id)
}

func (s *NoteStore) GetByPath(ctx context.Context, vaultID uuid.UUID, path string) (domain.Note, error) {
	q := `SELECT ` + noteCols + ` FROM notes WHERE vault_id = $1 AND path = $2`
	return s.scanOne(ctx, q, vaultID, path)
}

// ListForVault pages the book's notes, newest first. The id is the second
// key: notes of one date (an imported folder) have no order without it, and
// a page could repeat some and skip others.
func (s *NoteStore) ListForVault(
	ctx context.Context, vaultID uuid.UUID, limit, offset int,
) ([]domain.Note, error) {
	if offset < 0 {
		offset = 0
	}
	var limitArg any
	if limit > 0 {
		limitArg = limit
	} else {
		limitArg = nil
	}

	q := `SELECT ` + noteCols + `
  FROM notes
 WHERE vault_id = $1
 ORDER BY updated_at DESC, id
 LIMIT $2 OFFSET $3`
	rows, err := s.pool.Query(ctx, q, vaultID, limitArg, offset)
	if err != nil {
		return nil, fmt.Errorf("note store: list: %w", errMap(err))
	}
	return collectNotes(rows)
}

// Delete removes the note row and records a tombstone at the new seq.
func (s *NoteStore) Delete(ctx context.Context, vaultID uuid.UUID, id string) (int64, error) {
	return s.deleteWithReason(ctx, vaultID, id, "deleted")
}

// DeleteHidden removes a note this server lost access to (a follower
// whose link no longer carries it, docs/SPEC-ENTERPRISE.md §14.5): the
// tombstone says "hidden", so clients drop it without a conflict copy
// and the relay never sends it back as an erasure.
func (s *NoteStore) DeleteHidden(ctx context.Context, vaultID uuid.UUID, id string) (int64, error) {
	return s.deleteWithReason(ctx, vaultID, id, "hidden")
}

// LastTombstoneReason is the reason of a note id's latest tombstone, ""
// when none.
func (s *NoteStore) LastTombstoneReason(ctx context.Context, vaultID uuid.UUID, id string) (string, error) {
	var reason string
	err := s.pool.QueryRow(ctx, `
SELECT reason FROM note_tombstones WHERE vault_id = $1 AND note_id = $2
 ORDER BY seq DESC LIMIT 1`, vaultID, id).Scan(&reason)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("note store: last tombstone reason: %w", errMap(err))
	}
	return reason, nil
}

func (s *NoteStore) deleteWithReason(ctx context.Context, vaultID uuid.UUID, id, reason string) (int64, error) {
	var seq int64
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		if seq, err = bumpHead(ctx, tx, vaultID); err != nil {
			return err
		}
		// The tombstone keeps the epoch of the history it ends (G2).
		var epoch, path string
		err = tx.QueryRow(ctx,
			`DELETE FROM notes WHERE vault_id = $1 AND id = $2 RETURNING crdt_epoch, path`, vaultID, id).Scan(&epoch, &path)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return domain.ErrNotFound
			}
			return err
		}
		_, err = tx.Exec(ctx,
			`INSERT INTO note_tombstones (vault_id, note_id, seq, crdt_epoch, old_path, reason) VALUES ($1, $2, $3, $4, $5, $6)`,
			vaultID, id, seq, epoch, path, reason)
		if err != nil {
			return err
		}
		if err := noteDeletedEventTx(ctx, tx, vaultID, id, path, reason, ""); err != nil {
			return err
		}
		// Changesets and idempotency records hold removed note text:
		// they go with the note (SPEC-OPS §12, LGPD).
		return eraseNoteOpsTx(ctx, tx, vaultID, id)
	})
	if err != nil {
		return 0, fmt.Errorf("note store: delete: %w", errMap(err))
	}
	return seq, nil
}

// SetCreatedAt rewrites a note's created_at (replicated frontmatter, G1).
// The caller's following metadata write bumps the seq.
func (s *NoteStore) SetCreatedAt(ctx context.Context, vaultID uuid.UUID, id string, at time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE notes SET created_at = $3 WHERE vault_id = $1 AND id = $2`, vaultID, id, at)
	if err != nil {
		return fmt.Errorf("note store: set created_at: %w", errMap(err))
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("note store: set created_at: %w", domain.ErrNotFound)
	}
	return nil
}

// LastTombstonePath is the path a note id had when its latest tombstone
// was written; found is false when there is none (or no path).
func (s *NoteStore) LastTombstonePath(ctx context.Context, vaultID uuid.UUID, id string) (string, bool) {
	var path string
	err := s.pool.QueryRow(ctx, `
SELECT COALESCE(old_path, '') FROM note_tombstones
 WHERE vault_id = $1 AND note_id = $2
 ORDER BY seq DESC LIMIT 1`, vaultID, id).Scan(&path)
	if err != nil || path == "" {
		return "", false
	}
	return path, true
}

// LastTombstoneRekeyed is the id a note went on under when its latest
// tombstone is a re-key (docs/SPEC-ENTERPRISE.md §8.7).
func (s *NoteStore) LastTombstoneRekeyed(ctx context.Context, vaultID uuid.UUID, id string) (string, bool) {
	var newID string
	err := s.pool.QueryRow(ctx, `
SELECT COALESCE(new_id, '') FROM note_tombstones
 WHERE vault_id = $1 AND note_id = $2
 ORDER BY seq DESC LIMIT 1`, vaultID, id).Scan(&newID)
	return newID, err == nil && newID != ""
}

// retiredSQL follows the tombstones that match a condition on t to where
// their notes are. A note may have been re-keyed more than once. A hidden
// note that was given back (same id, same history) did not leave.
func retiredSQL(cond string) string {
	return `
WITH RECURSIVE gone AS (
  SELECT t.new_id, t.deleted_at FROM note_tombstones t
   WHERE t.vault_id = $1 AND ` + cond + `
     AND (t.new_id IS NOT NULL OR t.reason = 'hidden' AND NOT EXISTS (
           SELECT 1 FROM notes n WHERE n.vault_id = t.vault_id AND n.id = t.note_id AND n.crdt_epoch = t.crdt_epoch))),
went(id) AS (
  SELECT new_id FROM gone WHERE new_id IS NOT NULL
  UNION
  SELECT t.new_id FROM went w JOIN note_tombstones t ON t.vault_id = $1 AND t.note_id = w.id AND t.new_id IS NOT NULL)
SELECT ARRAY(
         SELECT COALESCE(
                  (SELECT n.path FROM notes n WHERE n.vault_id = $1 AND n.id = w.id),
                  (SELECT t.old_path FROM note_tombstones t WHERE t.vault_id = $1 AND t.note_id = w.id ORDER BY t.seq DESC LIMIT 1), '')
           FROM went w
          WHERE NOT EXISTS (SELECT 1 FROM note_tombstones t WHERE t.vault_id = $1 AND t.note_id = w.id AND t.new_id IS NOT NULL)),
       EXISTS (SELECT 1 FROM gone WHERE new_id IS NULL),
       (SELECT max(deleted_at) FROM gone)`
}

func (s *NoteStore) retired(ctx context.Context, cond string, vaultID uuid.UUID, arg string) (r domain.RetiredID, ok bool, err error) {
	var at *time.Time
	if err := s.pool.QueryRow(ctx, retiredSQL(cond), vaultID, arg).Scan(&r.Paths, &r.Hidden, &at); err != nil {
		return domain.RetiredID{}, false, fmt.Errorf("note store: retired id: %w", errMap(err))
	}
	if at == nil {
		return domain.RetiredID{}, false, nil
	}
	r.At = *at
	return r, true, nil
}

// RetiredID follows an id that left a note to where that note is; ok is false
// for any other id. It knows what the tombstones know (they are pruned).
func (s *NoteStore) RetiredID(ctx context.Context, vaultID uuid.UUID, id string) (domain.RetiredID, bool, error) {
	return s.retired(ctx, `t.note_id = $2`, vaultID, id)
}

// RetiredPath is RetiredID for the notes that were at path when their id left.
func (s *NoteStore) RetiredPath(ctx context.Context, vaultID uuid.UUID, path string) (domain.RetiredID, bool, error) {
	return s.retired(ctx, `t.old_path = $2`, vaultID, path)
}

// RetiredPaths returns those of paths that RetiredPath may know. old_path has
// no index: a batch asks once.
func (s *NoteStore) RetiredPaths(ctx context.Context, vaultID uuid.UUID, paths []string) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
SELECT DISTINCT old_path FROM note_tombstones
 WHERE vault_id = $1 AND old_path = ANY($2) AND (new_id IS NOT NULL OR reason = 'hidden')`, vaultID, paths)
	if err != nil {
		return nil, fmt.Errorf("note store: retired paths: %w", errMap(err))
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("note store: retired paths: %w", errMap(err))
	}
	return out, nil
}

// LastPath is where the note of an id is, or was when it was deleted; ok is
// false when neither is known.
func (s *NoteStore) LastPath(ctx context.Context, vaultID uuid.UUID, id string) (string, bool, error) {
	var path *string
	err := s.pool.QueryRow(ctx, `
SELECT COALESCE(
  (SELECT path FROM notes WHERE vault_id = $1 AND id = $2),
  (SELECT old_path FROM note_tombstones WHERE vault_id = $1 AND note_id = $2 ORDER BY seq DESC LIMIT 1))`,
		vaultID, id).Scan(&path)
	if err != nil {
		return "", false, fmt.Errorf("note store: last path: %w", errMap(err))
	}
	if path == nil {
		return "", false, nil
	}
	return *path, true, nil
}

// NotesByEpoch returns the live notes that have a CRDT history (id and path).
// A re-key keeps the history (§8.7), so it knows a note under its old id after
// the tombstone is gone. More than one: two servers re-keyed the note while
// the link between them was down.
func (s *NoteStore) NotesByEpoch(ctx context.Context, vaultID uuid.UUID, epoch string) ([]domain.Note, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, path FROM notes WHERE vault_id = $1 AND crdt_epoch = $2 ORDER BY id`, vaultID, epoch)
	if err != nil {
		return nil, fmt.Errorf("note store: notes by epoch: %w", errMap(err))
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.Note, error) {
		n := domain.Note{VaultID: vaultID, CRDTEpoch: epoch}
		err := row.Scan(&n.ID, &n.Path)
		return n, err
	})
	if err != nil {
		return nil, fmt.Errorf("note store: notes by epoch: %w", errMap(err))
	}
	return out, nil
}

// LastTombstone reports the most recent tombstone of a note id: the epoch
// of the CRDT history it ended ("" for tombstones older than migration
// 0010) and whether one exists at all (pruned ones are gone).
func (s *NoteStore) LastTombstone(ctx context.Context, vaultID uuid.UUID, id string) (string, bool, error) {
	var epoch string
	err := s.pool.QueryRow(ctx, `
SELECT COALESCE(crdt_epoch, '') FROM note_tombstones
 WHERE vault_id = $1 AND note_id = $2
 ORDER BY seq DESC LIMIT 1`, vaultID, id).Scan(&epoch)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("note store: last tombstone: %w", errMap(err))
	}
	return epoch, true, nil
}

// Heads returns the current seq for each vault (0 when a vault has no
// head row yet).
func (s *NoteStore) Heads(ctx context.Context, vaultIDs []uuid.UUID) (map[uuid.UUID]int64, error) {
	out := make(map[uuid.UUID]int64, len(vaultIDs))
	if len(vaultIDs) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT vault_id, seq FROM vault_heads WHERE vault_id = ANY($1)`, vaultIDs)
	if err != nil {
		return nil, fmt.Errorf("note store: heads: %w", errMap(err))
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var seq int64
		if err := rows.Scan(&id, &seq); err != nil {
			return nil, fmt.Errorf("note store: heads scan: %w", err)
		}
		out[id] = seq
	}
	return out, rows.Err()
}

// Changes returns notes and tombstones with seq in (after, head], merged
// in seq order, at most limit entries. All reads run in one REPEATABLE
// READ snapshot so head, floor, rows and tombstones agree. A cursor
// below the tombstone floor yields *domain.ResyncRequiredError (after = 0
// never does: a client with nothing needs no deletions).
func (s *NoteStore) Changes(ctx context.Context, vaultID uuid.UUID, after int64, limit int) (domain.NoteChanges, error) {
	if limit <= 0 {
		limit = 1
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return domain.NoteChanges{}, fmt.Errorf("note store: changes begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var head, floor int64
	err = tx.QueryRow(ctx, `SELECT seq, tombstone_floor FROM vault_heads WHERE vault_id = $1`, vaultID).Scan(&head, &floor)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return domain.NoteChanges{}, fmt.Errorf("note store: changes head: %w", errMap(err))
	}
	if after > 0 && after < floor {
		return domain.NoteChanges{}, &domain.ResyncRequiredError{Head: head}
	}
	out := domain.NoteChanges{Head: head}
	if after >= head {
		return out, nil
	}

	// Fetch limit+1 of each kind: the merged page needs at most limit
	// entries and one more to know whether the page was cut.
	rows, err := tx.Query(ctx, `SELECT `+noteCols+`
  FROM notes
 WHERE vault_id = $1 AND change_seq > $2 AND change_seq <= $3
 ORDER BY change_seq
 LIMIT $4`, vaultID, after, head, limit+1)
	if err != nil {
		return domain.NoteChanges{}, fmt.Errorf("note store: changes notes: %w", errMap(err))
	}
	notes, err := collectNotes(rows)
	if err != nil {
		return domain.NoteChanges{}, err
	}

	trows, err := tx.Query(ctx, `SELECT note_id, seq, reason, COALESCE(old_path, ''), COALESCE(new_id, '')
  FROM note_tombstones
 WHERE vault_id = $1 AND seq > $2 AND seq <= $3
 ORDER BY seq
 LIMIT $4`, vaultID, after, head, limit+1)
	if err != nil {
		return domain.NoteChanges{}, fmt.Errorf("note store: changes tombstones: %w", errMap(err))
	}
	defer trows.Close()
	var tombs []domain.NoteTombstone
	for trows.Next() {
		var t domain.NoteTombstone
		if err := trows.Scan(&t.ID, &t.Seq, &t.Reason, &t.OldPath, &t.NewID); err != nil {
			return domain.NoteChanges{}, fmt.Errorf("note store: changes tombstone scan: %w", err)
		}
		tombs = append(tombs, t)
	}
	if err := trows.Err(); err != nil {
		return domain.NoteChanges{}, fmt.Errorf("note store: changes tombstone rows: %w", err)
	}

	frows, err := tx.Query(ctx, `SELECT path, op, sha256, size, change_seq
  FROM vault_files
 WHERE vault_id = $1 AND change_seq > $2 AND change_seq <= $3
 ORDER BY change_seq
 LIMIT $4`, vaultID, after, head, limit+1)
	if err != nil {
		return domain.NoteChanges{}, fmt.Errorf("note store: changes files: %w", errMap(err))
	}
	files, err := collectFileChanges(frows)
	if err != nil {
		return domain.NoteChanges{}, err
	}

	out.Notes, out.Deleted, out.Files, out.More = MergeChangePage(notes, tombs, files, limit)
	return out, nil
}

// MergeChangePage merges three seq-ascending lists (notes, tombstones,
// file changes) into the first limit entries by seq and reports whether
// anything was left over. Seqs are unique within a vault (one bump per
// row/tombstone/file change), so the cut never splits equal seqs.
func MergeChangePage(notes []domain.Note, tombs []domain.NoteTombstone, files []domain.FileChange, limit int) ([]domain.Note, []domain.NoteTombstone, []domain.FileChange, bool) {
	outN := make([]domain.Note, 0, min(len(notes), limit))
	outT := make([]domain.NoteTombstone, 0, min(len(tombs), limit))
	outF := make([]domain.FileChange, 0, min(len(files), limit))
	i, j, k := 0, 0, 0
	const none = int64(1<<63 - 1)
	for len(outN)+len(outT)+len(outF) < limit && (i < len(notes) || j < len(tombs) || k < len(files)) {
		sn, st, sf := none, none, none
		if i < len(notes) {
			sn = notes[i].ChangeSeq
		}
		if j < len(tombs) {
			st = tombs[j].Seq
		}
		if k < len(files) {
			sf = files[k].Seq
		}
		switch {
		case sn <= st && sn <= sf:
			outN = append(outN, notes[i])
			i++
		case st <= sf:
			outT = append(outT, tombs[j])
			j++
		default:
			outF = append(outF, files[k])
			k++
		}
	}
	return outN, outT, outF, i < len(notes) || j < len(tombs) || k < len(files)
}

// PruneTombstones deletes tombstones older than before and raises each
// affected vault's tombstone_floor to the highest pruned seq, in one
// statement; then does the same for file delete rows (vault_files,
// migration 0016). Returns the number of tombstones removed.
func (s *NoteStore) PruneTombstones(ctx context.Context, before time.Time) (int64, error) {
	n, err := s.pruneNoteTombstones(ctx, before)
	if err != nil {
		return n, err
	}
	const fq = `
WITH pruned AS (
  DELETE FROM vault_files WHERE op = 'delete' AND updated_at < $1
  RETURNING vault_id, change_seq
), floors AS (
  SELECT vault_id, max(change_seq) AS floor, count(*) AS n FROM pruned GROUP BY vault_id
), raised AS (
  UPDATE vault_heads h
     SET tombstone_floor = GREATEST(h.tombstone_floor, f.floor)
    FROM floors f
   WHERE h.vault_id = f.vault_id
)
SELECT COALESCE(sum(n), 0)::BIGINT FROM floors`
	var fn int64
	if err := s.pool.QueryRow(ctx, fq, before).Scan(&fn); err != nil {
		return n, fmt.Errorf("note store: prune file tombstones: %w", errMap(err))
	}
	return n + fn, nil
}

func (s *NoteStore) pruneNoteTombstones(ctx context.Context, before time.Time) (int64, error) {
	const q = `
WITH pruned AS (
  DELETE FROM note_tombstones WHERE deleted_at < $1
  RETURNING vault_id, seq, note_id, deleted_at
), floors AS (
  SELECT vault_id, max(seq) AS floor, count(*) AS n FROM pruned GROUP BY vault_id
), raised AS (
  UPDATE vault_heads h
     SET tombstone_floor = GREATEST(h.tombstone_floor, f.floor)
    FROM floors f
   WHERE h.vault_id = f.vault_id
), purged AS (
  -- the note purge of docs/SPEC-EVENTS.md §10 (W4, LGPD)
  ` + purgeEventsSQL + `
)
SELECT COALESCE(sum(n), 0)::BIGINT FROM floors`
	var n int64
	if err := s.pool.QueryRow(ctx, q, before).Scan(&n); err != nil {
		return 0, fmt.Errorf("note store: prune tombstones: %w", errMap(err))
	}
	return n, nil
}

// purgeEventsSQL is the note purge of the event log, run with the
// tombstone purge (the `pruned` CTE: vault_id, note_id, deleted_at): the
// purged note's own rows are deleted, and it is cut out of the changeset
// rows that name it. Rows are deleted, never left with a NULL path: the
// visibility filter cannot place a pathless note.deleted, and a path NULL
// would let a restricted one through. Only rows up to the tombstone's
// deletion go: a later note that reused the id keeps its events.
const purgeEventsSQL = `
  DELETE FROM book_events e USING pruned p
   WHERE e.vault_id = p.vault_id AND e.created_at <= p.deleted_at AND e.note_id IS NOT NULL
     AND (e.note_id = p.note_id OR e.new_note_id = p.note_id)
  RETURNING e.vault_id
), cut AS (
  UPDATE book_events e SET note_ids = c.ids, note_paths = c.paths
    FROM (
      SELECT b.vault_id, b.seq,
             COALESCE(array_agg(u.id ORDER BY u.o) FILTER (WHERE NOT EXISTS (
               SELECT 1 FROM pruned p WHERE p.vault_id = b.vault_id AND p.note_id = u.id AND b.created_at <= p.deleted_at)), '{}') AS ids,
             COALESCE(array_agg(u.path ORDER BY u.o) FILTER (WHERE NOT EXISTS (
               SELECT 1 FROM pruned p WHERE p.vault_id = b.vault_id AND p.note_id = u.id AND b.created_at <= p.deleted_at)), '{}') AS paths
        FROM book_events b
        CROSS JOIN LATERAL unnest(b.note_ids, b.note_paths) WITH ORDINALITY AS u(id, path, o)
       WHERE b.note_id IS NULL AND EXISTS (
               SELECT 1 FROM pruned p WHERE p.vault_id = b.vault_id AND p.note_id = ANY (b.note_ids) AND b.created_at <= p.deleted_at)
       GROUP BY b.vault_id, b.seq) c
   WHERE e.vault_id = c.vault_id AND e.seq = c.seq
  RETURNING e.vault_id`

func collectNotes(rows pgx.Rows) ([]domain.Note, error) {
	defer rows.Close()
	var out []domain.Note
	for rows.Next() {
		var n domain.Note
		if err := rows.Scan(
			&n.ID, &n.VaultID, &n.Path, &n.Title, &n.CreatedAt, &n.UpdatedAt, &n.ChangeSeq, &n.CRDTEpoch,
		); err != nil {
			return nil, fmt.Errorf("note store: scan: %w", err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("note store: rows: %w", err)
	}
	return out, nil
}

func (s *NoteStore) scanOne(ctx context.Context, q string, args ...any) (domain.Note, error) {
	var n domain.Note
	err := s.pool.QueryRow(ctx, q, args...).Scan(
		&n.ID, &n.VaultID, &n.Path, &n.Title, &n.CreatedAt, &n.UpdatedAt, &n.ChangeSeq, &n.CRDTEpoch,
	)
	if err != nil {
		if errors.Is(errMap(err), domain.ErrNotFound) {
			return domain.Note{}, fmt.Errorf("note store: %w", domain.ErrNotFound)
		}
		return domain.Note{}, fmt.Errorf("note store: get: %w", errMap(err))
	}
	return n, nil
}
