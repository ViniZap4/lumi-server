package pg

import (
	"cmp"
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// FolderStore persists restricted folders (migration 0026,
// docs/SPEC-ENTERPRISE.md §8) and performs note re-keys (§8.7).
type FolderStore struct {
	pool db
}

func NewFolderStore(pool *pgxpool.Pool) *FolderStore { return &FolderStore{pool: db{pool}} }

// LoadRules reads every rule of a book with its ACL, ordered by prefix.
func (s *FolderStore) LoadRules(ctx context.Context, vaultID uuid.UUID) ([]*folders.Rule, error) {
	rows, err := s.pool.Query(ctx, `
SELECT r.id, r.prefix, r.prefix_fold, r.created_by, r.created_at,
       a.subject_kind, a.subject_id, COALESCE(a.subject_ref, ''), a.level
  FROM folder_rules r
  LEFT JOIN folder_acl a ON a.rule_id = r.id
 WHERE r.vault_id = $1
 ORDER BY r.prefix_fold, a.subject_kind, a.subject_id`, vaultID)
	if err != nil {
		return nil, fmt.Errorf("folder store: rules: %w", errMap(err))
	}
	defer rows.Close()
	byID := map[uuid.UUID]*folders.Rule{}
	var out []*folders.Rule
	for rows.Next() {
		var (
			id           uuid.UUID
			prefix, fold string
			createdBy    *uuid.UUID
			r            folders.Rule
			kind, level  *string
			subjectID    *uuid.UUID
			subjectRef   string
		)
		if err := rows.Scan(&id, &prefix, &fold, &createdBy, &r.CreatedAt, &kind, &subjectID, &subjectRef, &level); err != nil {
			return nil, fmt.Errorf("folder store: rules scan: %w", err)
		}
		rule := byID[id]
		if rule == nil {
			r.ID, r.VaultID, r.Prefix, r.PrefixFold, r.CreatedBy = id, vaultID, prefix, fold, createdBy
			rule = &r
			byID[id] = rule
			out = append(out, rule)
		}
		if kind != nil && level != nil {
			l, ok := folders.ParseLevel(*level)
			if !ok {
				continue
			}
			rule.ACL = append(rule.ACL, folders.ACL{SubjectKind: *kind, SubjectID: subjectID, SubjectRef: subjectRef, Level: l})
		}
	}
	return out, rows.Err()
}

// SaveRule creates or replaces a rule and its ACL with its audit row in
// one transaction; with w.Rekey the notes under the prefix take opaque
// ids in the same transaction (§8.7), so a crash never leaves a note
// under a rule with a title-derived id. Returns the rule id and the
// re-keys.
func (s *FolderStore) SaveRule(ctx context.Context, w folders.RuleWrite) (uuid.UUID, []folders.Rekeyed, error) {
	id := w.ID
	var rekeyed []folders.Rekeyed
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		rekeyed = nil
		// An admin token acts without a user: no actor, no created_by.
		var actor *uuid.UUID
		if w.Actor != uuid.Nil {
			actor = &w.Actor
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('lumi.actor_id', $1, true)`, actorSetting(w.Actor)); err != nil {
			return err
		}
		if err := lockRulesTx(ctx, tx, w.VaultID); err != nil {
			return err
		}
		// the rules as they were before this write: the event log decides
		// with them whether an id was visible (SPEC-EVENTS §9)
		before, err := rulesSnapshotTx(ctx, tx, w.VaultID)
		if err != nil {
			return err
		}
		if w.Check != nil {
			if err := w.Check(ctx, before); err != nil {
				return err
			}
		}
		fold := folders.Fold(w.Prefix)
		if id == uuid.Nil {
			err := tx.QueryRow(ctx, `
INSERT INTO folder_rules (vault_id, prefix, prefix_fold, created_by)
VALUES ($1, $2, $3, $4)
ON CONFLICT (vault_id, prefix_fold) DO NOTHING
RETURNING id`, w.VaultID, w.Prefix, fold, actor).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				return folders.ErrRuleExists
			}
			if err != nil {
				return err
			}
		} else {
			if w.Rebuild != nil {
				current, err := lockedACLTx(ctx, tx, w.VaultID, id)
				if err != nil {
					return err
				}
				if w.ACL, err = w.Rebuild(ctx, activeUsersOn(tx), current); err != nil {
					return err
				}
			}
			tag, err := tx.Exec(ctx, `UPDATE folder_rules SET prefix = $3, prefix_fold = $4 WHERE id = $1 AND vault_id = $2`,
				id, w.VaultID, w.Prefix, fold)
			if err != nil {
				if errors.Is(errMap(err), domain.ErrConflict) {
					return folders.ErrRuleExists
				}
				return err
			}
			if tag.RowsAffected() == 0 {
				return domain.ErrNotFound
			}
			if _, err := tx.Exec(ctx, `DELETE FROM folder_acl WHERE rule_id = $1`, id); err != nil {
				return err
			}
		}
		for _, a := range w.ACL {
			var ref *string
			if a.SubjectRef != "" {
				ref = &a.SubjectRef
			}
			if _, err := tx.Exec(ctx, `
INSERT INTO folder_acl (rule_id, subject_kind, subject_id, subject_ref, level) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT DO NOTHING`, id, a.SubjectKind, a.SubjectID, ref, a.Level.String()); err != nil {
				return err
			}
		}
		if w.Rekey {
			var err error
			if rekeyed, err = rekeyUnderTx(ctx, tx, w.VaultID, w.Prefix, before); err != nil {
				return err
			}
		}
		w.Audit.VaultID = &w.VaultID
		return insertAudit(ctx, tx, w.Audit)
	})
	if err != nil {
		var coded *domain.CodedError
		if errors.Is(err, folders.ErrRuleExists) || errors.Is(err, domain.ErrNotFound) || errors.As(err, &coded) {
			return uuid.Nil, nil, err
		}
		return uuid.Nil, nil, fmt.Errorf("folder store: save rule: %w", errMap(err))
	}
	return id, rekeyed, nil
}

// DeleteRule removes a rule (its ACL cascades) with its audit row.
func (s *FolderStore) DeleteRule(ctx context.Context, vaultID, ruleID uuid.UUID, actor uuid.UUID, audit domain.AuditEntry) error {
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('lumi.actor_id', $1, true)`, actorSetting(actor)); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM folder_rules WHERE id = $1 AND vault_id = $2`, ruleID, vaultID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return domain.ErrNotFound
		}
		audit.VaultID = &vaultID
		return insertAudit(ctx, tx, audit)
	})
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return err
		}
		return fmt.Errorf("folder store: delete rule: %w", errMap(err))
	}
	return nil
}

// lockRulesTx takes the book's rule lock for the rest of tx: rule
// creates and rule renames of one book serialise on it, so a check of
// the book's rules made after it (RuleWrite.Check: no admin rule inside
// another restricted folder, §8.2) still holds at commit (LUMI-356). It
// is taken before any note row lock, in every path that takes it.
func lockRulesTx(ctx context.Context, tx pgx.Tx, vaultID uuid.UUID) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('folder_rules:' || $1::text))`, vaultID)
	return err
}

// lockedACLTx locks a rule's row and reads its allow-list in tx.
func lockedACLTx(ctx context.Context, tx pgx.Tx, vaultID, ruleID uuid.UUID) ([]folders.ACL, error) {
	var one int
	err := tx.QueryRow(ctx, `SELECT 1 FROM folder_rules WHERE id = $1 AND vault_id = $2 FOR UPDATE`, ruleID, vaultID).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT subject_kind, subject_id, COALESCE(subject_ref, ''), level FROM folder_acl WHERE rule_id = $1`, ruleID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []folders.ACL
	for rows.Next() {
		var a folders.ACL
		var level string
		if err := rows.Scan(&a.SubjectKind, &a.SubjectID, &a.SubjectRef, &level); err != nil {
			return nil, err
		}
		l, ok := folders.ParseLevel(level)
		if !ok {
			continue
		}
		a.Level = l
		out = append(out, a)
	}
	return out, rows.Err()
}

// actorSetting is lumi.actor_id for a rule write: empty (no actor) for an
// admin token, which lumi_actor() reads as NULL.
func actorSetting(actor uuid.UUID) string {
	if actor == uuid.Nil {
		return ""
	}
	return actor.String()
}

// ActiveUsers filters user ids to those that exist and are not disabled
// (the anti lock-out of §8.2).
func (s *FolderStore) ActiveUsers(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]bool, error) {
	return activeUsers(ctx, s.pool, ids)
}

// activeUsersOn is ActiveUsers inside tx, for a callback of its write: one
// that asked the pool would hold a connection while waiting for another.
func activeUsersOn(tx pgx.Tx) folders.ActiveUsers {
	return func(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]bool, error) {
		return activeUsers(ctx, tx, ids)
	}
}

func activeUsers(ctx context.Context, q interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}, ids []uuid.UUID) (map[uuid.UUID]bool, error) {
	out := map[uuid.UUID]bool{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := q.Query(ctx, `SELECT id FROM users WHERE id = ANY($1) AND disabled_at IS NULL`, ids)
	if err != nil {
		return nil, fmt.Errorf("folder store: active users: %w", errMap(err))
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// RekeyNote moves a note to a new id in one transaction (§8.7): the row,
// its CRDT snapshot and log, comments and issue index row follow; the old
// id gets a tombstone with reason, old_path and new_id; changesets and
// idempotency records naming the old id are erased (they hold text and
// would replay under an id that no longer exists). The CRDT epoch is
// kept. oldPath is the path readers last knew the old id at (the path
// before a move; empty means the current path). Returns the new vault seq.
func (s *FolderStore) RekeyNote(ctx context.Context, vaultID uuid.UUID, oldID, newID, reason, oldPath string) (int64, error) {
	var seq int64
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := rulesSnapshotTx(ctx, tx, vaultID)
		if err != nil {
			return err
		}
		seq, err = rekeyTx(ctx, tx, vaultID, oldID, newID, reason, oldPath, before)
		return err
	})
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return 0, err
		}
		return 0, fmt.Errorf("folder store: rekey: %w", errMap(err))
	}
	return seq, nil
}

// CanvasesWithPathID returns the canvases of every book whose id has a "/"
// (notes.Service.RepairCanvasIDs).
func (s *FolderStore) CanvasesWithPathID(ctx context.Context) ([]domain.Note, error) {
	rows, err := s.pool.Query(ctx, `
SELECT vault_id, id, path, title FROM notes
 WHERE strpos(id, '/') > 0 AND path LIKE '%.canvas' ORDER BY vault_id, id`)
	if err != nil {
		return nil, fmt.Errorf("folder store: canvas ids: %w", errMap(err))
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (n domain.Note, err error) {
		err = row.Scan(&n.VaultID, &n.ID, &n.Path, &n.Title)
		return n, err
	})
	if err != nil {
		return nil, fmt.Errorf("folder store: canvas ids: %w", errMap(err))
	}
	return out, nil
}

// RekeyCanvas is RekeyNote for a canvas whose id was its path
// (notes.RepairCanvasIDs). Its text did not change and no reader loses it, so
// the undo history and the answers kept for repeated requests stay, under the
// new id. ErrNotFound: there is no note of that id, and nothing was changed.
func (s *FolderStore) RekeyCanvas(ctx context.Context, vaultID uuid.UUID, oldID, newID string) error {
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		// The head first, as every write of a note does: another start that
		// repairs the same book waits here, and then finds nothing.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM vault_heads WHERE vault_id = $1 FOR UPDATE`, vaultID); err != nil {
			return err
		}
		before, err := rulesSnapshotTx(ctx, tx, vaultID)
		if err != nil {
			return err
		}
		var path string
		if err := tx.QueryRow(ctx, `SELECT path FROM notes WHERE vault_id = $1 AND id = $2`, vaultID, oldID).Scan(&path); err != nil {
			return errMap(err)
		}
		// First: rekeyTx erases what still names the old id.
		if err := renameNoteOpsTx(ctx, tx, vaultID, oldID, newID); err != nil {
			return err
		}
		seq, err := rekeyTx(ctx, tx, vaultID, oldID, newID, "rekeyed", "", before)
		if err != nil || folders.UnderAny(before, path) {
			return err
		}
		// Who follows the events heard that the old id ended, and is never
		// told a new one: into a restricted folder it is secret. Here it is not.
		return logEventTx(ctx, tx, domain.BookEvent{VaultID: vaultID, Type: domain.EventNoteCreated, NoteID: newID,
			PathAt: path, Kind: domain.NoteKindCanvas, ChangeSeq: seq})
	})
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return domain.ErrNotFound
		}
		return fmt.Errorf("folder store: rekey canvas: %w", errMap(err))
	}
	return nil
}

// rekeyTx is RekeyNote inside a caller's transaction.
//
// before are the book's rules as they were when the transaction started:
// the logged event says whether the old id was visible then. A note whose
// old path was under a rule already (a move into a nested rule) had an
// opaque id no outsider ever saw: its event is reason rekeyed_hidden and
// is never delivered (§14 Q1); otherwise the end of the visible id is
// sent as rekeyed, opaque or not (a note that left a rule kept its id).
func rekeyTx(ctx context.Context, tx pgx.Tx, vaultID uuid.UUID, oldID, newID, reason, oldPath string, before []*folders.Rule) (int64, error) {
	seq, err := bumpHead(ctx, tx, vaultID)
	if err != nil {
		return 0, err
	}
	err = func() error {
		var path, title, epoch string
		var created, updated any
		err = tx.QueryRow(ctx, `SELECT path, title, created_at, updated_at, crdt_epoch FROM notes
 WHERE vault_id = $1 AND id = $2 FOR UPDATE`, vaultID, oldID).Scan(&path, &title, &created, &updated, &epoch)
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.ErrNotFound
		}
		if err != nil {
			return err
		}
		// Free the (vault, path) unique key, insert the new row, move the
		// dependants, drop the old row.
		if _, err := tx.Exec(ctx, `UPDATE notes SET path = $3 WHERE vault_id = $1 AND id = $2`,
			vaultID, oldID, ".lumi/rekey/"+oldID+".md"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO notes (id, vault_id, path, title, created_at, updated_at, change_seq, crdt_epoch)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, newID, vaultID, path, title, created, updated, seq, epoch); err != nil {
			return err
		}
		for _, q := range []string{
			`UPDATE note_yjs_snapshots SET note_id = $3 WHERE vault_id = $1 AND note_id = $2`,
			`UPDATE note_yjs_updates SET note_id = $3 WHERE vault_id = $1 AND note_id = $2`,
			`UPDATE note_comments SET note_id = $3 WHERE vault_id = $1 AND note_id = $2`,
			`UPDATE issue_index_rows SET note_id = $3 WHERE vault_id = $1 AND note_id = $2`,
		} {
			if _, err := tx.Exec(ctx, q, vaultID, oldID, newID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM notes WHERE vault_id = $1 AND id = $2`, vaultID, oldID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO note_tombstones (vault_id, note_id, seq, crdt_epoch, reason, old_path, new_id)
VALUES ($1, $2, $3, $4, $5, $6, $7)`, vaultID, oldID, seq, epoch, reason, cmp.Or(oldPath, path), newID); err != nil {
			return err
		}
		// The event log: the old id leaves (SPEC-EVENTS §9, a re-key is
		// never followed by its opaque new id). path_at is where the note
		// was visible; the new id is kept for the pull API's insiders.
		evReason := reason
		if folders.UnderAny(before, cmp.Or(oldPath, path)) {
			evReason = domain.ReasonRekeyedHidden
		}
		if err := logEventTx(ctx, tx, domain.BookEvent{VaultID: vaultID, Type: domain.EventNoteDeleted, NoteID: oldID,
			NewNoteID: newID, PathAt: path, OldPathAt: cmp.Or(oldPath, path), Reason: evReason}); err != nil {
			return err
		}
		return eraseNoteOpsTx(ctx, tx, vaultID, oldID)
	}()
	return seq, err
}

// rulesSnapshotTx reads the book's rules inside tx (prefixes only: the
// event log's visibility decisions need no ACL).
func rulesSnapshotTx(ctx context.Context, tx pgx.Tx, vaultID uuid.UUID) ([]*folders.Rule, error) {
	rows, err := tx.Query(ctx, `SELECT id, prefix, prefix_fold FROM folder_rules WHERE vault_id = $1`, vaultID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*folders.Rule
	for rows.Next() {
		r := &folders.Rule{VaultID: vaultID}
		if err := rows.Scan(&r.ID, &r.Prefix, &r.PrefixFold); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// rekeyFault, when set (tests), fails the i-th re-key of a rule write:
// the whole transaction, rule included, must roll back.
var rekeyFault func(i int) error

// rekeyUnderTx re-keys, inside tx, every note under prefix whose id is
// still title-derived (§8.7). Canvases keep theirs, a file name or opaque.
//
// A note under the new rule that keeps its id (already opaque, or a
// canvas) leaves the outsiders' view without a re-key: when it was
// visible before (outside every earlier rule) its end is logged as
// note.deleted {hidden}, so receivers drop it too.
func rekeyUnderTx(ctx context.Context, tx pgx.Tx, vaultID uuid.UUID, prefix string, before []*folders.Rule) ([]folders.Rekeyed, error) {
	rule := &folders.Rule{PrefixFold: folders.Fold(prefix)}
	rows, err := tx.Query(ctx, `SELECT id, path FROM notes WHERE vault_id = $1 ORDER BY path FOR UPDATE`, vaultID)
	if err != nil {
		return nil, err
	}
	type cand struct{ id, path string }
	var todo, kept []cand
	for rows.Next() {
		var c cand
		if err := rows.Scan(&c.id, &c.path); err != nil {
			rows.Close()
			return nil, err
		}
		if !rule.Matches(c.path) {
			continue
		}
		if !domain.IsCanvasPath(c.path) && !folders.IsOpaqueID(c.id) {
			todo = append(todo, c)
			continue
		}
		if !folders.UnderAny(before, c.path) {
			kept = append(kept, c)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, c := range kept {
		if err := logEventTx(ctx, tx, domain.BookEvent{VaultID: vaultID, Type: domain.EventNoteDeleted, NoteID: c.id,
			PathAt: c.path, Reason: domain.ReasonHidden}); err != nil {
			return nil, err
		}
	}
	out := make([]folders.Rekeyed, 0, len(todo))
	for i, c := range todo {
		if rekeyFault != nil {
			if err := rekeyFault(i); err != nil {
				return nil, err
			}
		}
		nid := folders.OpaqueID()
		seq, err := rekeyTx(ctx, tx, vaultID, c.id, nid, "rekeyed", "", before)
		if err != nil {
			return nil, err
		}
		out = append(out, folders.Rekeyed{OldID: c.id, NewID: nid, Path: c.path, Seq: seq})
	}
	return out, nil
}

// CountUnder counts the notes under each rule (admin API, §8.9: counts,
// never paths).
func (s *FolderStore) CountUnder(ctx context.Context, vaultID uuid.UUID, rules []*folders.Rule) ([]int, error) {
	out := make([]int, len(rules))
	if len(rules) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT path FROM notes WHERE vault_id = $1`, vaultID)
	if err != nil {
		return nil, fmt.Errorf("folder store: count: %w", errMap(err))
	}
	defer rows.Close()
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		for i, r := range rules {
			if r.Matches(p) {
				out[i]++
			}
		}
	}
	return out, rows.Err()
}

// MoveFolder moves notes and rules in one transaction (§8.8 folder
// rename, and a single move into a rule): rule prefixes change, each
// note takes its new path (and, when NewID is set, a new opaque id with
// a rekeyed tombstone whose old_path is the path before the move), and
// the audit row lands with them. Returns the head after the last change.
func (s *FolderStore) MoveFolder(ctx context.Context, vaultID, actor uuid.UUID, rules []folders.RuleMove, notes []folders.NoteMove, audit *domain.AuditEntry) (int64, error) {
	var head int64
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('lumi.actor_id', $1, true)`, actor.String()); err != nil {
			return err
		}
		if len(rules) > 0 {
			// a rule rename can make one rule the parent of another
			if err := lockRulesTx(ctx, tx, vaultID); err != nil {
				return err
			}
		}
		before, err := rulesSnapshotTx(ctx, tx, vaultID)
		if err != nil {
			return err
		}
		for _, r := range rules {
			tag, err := tx.Exec(ctx, `UPDATE folder_rules SET prefix = $3, prefix_fold = $4 WHERE id = $1 AND vault_id = $2`,
				r.ID, vaultID, r.Prefix, folders.Fold(r.Prefix))
			if err != nil {
				if errors.Is(errMap(err), domain.ErrConflict) {
					return folders.ErrRuleExists
				}
				return err
			}
			if tag.RowsAffected() == 0 {
				return domain.ErrNotFound
			}
		}
		// Free every source path first: a rename can swap paths inside
		// the moved set.
		for _, n := range notes {
			if _, err := tx.Exec(ctx, `UPDATE notes SET path = $3 WHERE vault_id = $1 AND id = $2`,
				vaultID, n.ID, ".lumi/move/"+n.ID+".md"); err != nil {
				return err
			}
		}
		for _, n := range notes {
			seq, err := bumpHead(ctx, tx, vaultID)
			if err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, `UPDATE notes SET path = $3, title = $4, updated_at = now(), change_seq = $5
 WHERE vault_id = $1 AND id = $2`, vaultID, n.ID, n.To, n.Title, seq)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return domain.ErrNotFound
			}
			if n.NewID == "" {
				// a move that re-keys logs only the re-key's note.deleted
				if err := logEventTx(ctx, tx, domain.BookEvent{VaultID: vaultID, Type: domain.EventNoteMoved, NoteID: n.ID,
					PathAt: n.To, OldPathAt: n.From}); err != nil {
					return err
				}
			}
			head = seq
			if n.NewID != "" {
				if head, err = rekeyTx(ctx, tx, vaultID, n.ID, n.NewID, "rekeyed", n.From, before); err != nil {
					return err
				}
			}
		}
		if audit != nil {
			audit.VaultID = &vaultID
			return insertAudit(ctx, tx, *audit)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, folders.ErrRuleExists) || errors.Is(err, domain.ErrNotFound) {
			return 0, err
		}
		return 0, fmt.Errorf("folder store: move folder: %w", errMap(err))
	}
	return head, nil
}

// NotePaths resolves note ids to the path that decides who may read
// about them (book audit, §8.5), in batches: the live note's path; for a
// deleted id, the tombstone's old_path; for a re-keyed id, the path of
// the note it became (up to 4 hops). Ids that resolve to nothing are
// absent from the answer (callers fail closed). Two queries per hop per
// chunk of 1000 ids.
func (s *FolderStore) NotePaths(ctx context.Context, vaultID uuid.UUID, ids []string) (map[string]string, error) {
	out := make(map[string]string, len(ids))
	const chunk = 1000
	for lo := 0; lo < len(ids); lo += chunk {
		part := ids[lo:min(lo+chunk, len(ids))]
		// origin[id] lists the requested ids an id stands for (re-key hops).
		origin := make(map[string][]string, len(part))
		for _, id := range part {
			origin[id] = append(origin[id], id)
		}
		for hop := 0; hop < 4 && len(origin) > 0; hop++ {
			want := make([]string, 0, len(origin))
			for id := range origin {
				want = append(want, id)
			}
			rows, err := s.pool.Query(ctx, `SELECT id, path FROM notes WHERE vault_id = $1 AND id = ANY($2)`, vaultID, want)
			if err != nil {
				return nil, fmt.Errorf("folder store: note paths: %w", errMap(err))
			}
			for rows.Next() {
				var id, path string
				if err := rows.Scan(&id, &path); err != nil {
					rows.Close()
					return nil, err
				}
				for _, o := range origin[id] {
					out[o] = path
				}
				delete(origin, id)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return nil, err
			}
			if len(origin) == 0 {
				break
			}
			want = want[:0]
			for id := range origin {
				want = append(want, id)
			}
			rows, err = s.pool.Query(ctx, `SELECT DISTINCT ON (note_id) note_id, reason, COALESCE(old_path, ''), COALESCE(new_id, '')
  FROM note_tombstones WHERE vault_id = $1 AND note_id = ANY($2) ORDER BY note_id, seq DESC`, vaultID, want)
			if err != nil {
				return nil, fmt.Errorf("folder store: note paths: %w", errMap(err))
			}
			next := map[string][]string{}
			for rows.Next() {
				var id, reason, old, nid string
				if err := rows.Scan(&id, &reason, &old, &nid); err != nil {
					rows.Close()
					return nil, err
				}
				switch {
				case reason == "rekeyed" && nid != "":
					next[nid] = append(next[nid], origin[id]...)
				case old != "":
					for _, o := range origin[id] {
						out[o] = old
					}
				}
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return nil, err
			}
			origin = next
		}
	}
	return out, nil
}
