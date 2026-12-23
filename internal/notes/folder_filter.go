package notes

// The restricted-folder filter at the repository seam
// (docs/SPEC-ENTERPRISE.md §8.4–§8.6). Every note lookup of the service
// (REST, ops, copies, imports, revert) goes through NoteRepo, so wrapping
// it makes a hidden note answer exactly like a missing one everywhere the
// request's view travels: the row is read (the same query whether or not
// the note exists or is hidden), its path is checked against the caller's
// View, and only then may anything touch the disk or the CRDT.
//
// A context without a view is the server itself (federation apply, the
// FS watcher, background index builds) and is not filtered.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// errHidden is what a hidden note answers: the repository's own
// not-found, so every caller maps it exactly like a missing note.
var errHidden = fmt.Errorf("note store: %w", domain.ErrNotFound)

// viewRepo filters a NoteRepo by the request's folders.View.
type viewRepo struct {
	inner NoteRepo
}

func (r viewRepo) view(ctx context.Context, vaultID uuid.UUID) *folders.View {
	return folders.ForVault(ctx, vaultID)
}

func (r viewRepo) Upsert(ctx context.Context, n domain.Note) (int64, error) {
	v := r.view(ctx, n.VaultID)
	if v != nil && !v.CanWrite(n.Path) {
		return 0, folders.ErrFolderDenied
	}
	// Backstop of every move (REST, ops, revert, import): a write that
	// changes a note's path out of a rule needs folder.manage on it.
	if v.HasRules() {
		if prev, err := r.inner.Get(ctx, n.VaultID, n.ID); err == nil && prev.Path != n.Path {
			if !v.CanWrite(prev.Path) {
				return 0, folders.ErrFolderDenied
			}
			if err := v.MayMove(prev.Path, n.Path); err != nil {
				return 0, err
			}
		}
	}
	return r.inner.Upsert(ctx, n)
}

func (r viewRepo) Get(ctx context.Context, vaultID uuid.UUID, id string) (domain.Note, error) {
	n, err := r.inner.Get(ctx, vaultID, id)
	if err != nil {
		return n, err
	}
	if v := r.view(ctx, vaultID); v != nil && !v.Visible(n.Path) {
		return domain.Note{}, errHidden
	}
	return n, nil
}

func (r viewRepo) GetByPath(ctx context.Context, vaultID uuid.UUID, path string) (domain.Note, error) {
	// Check the path before the lookup: a path the caller cannot see is
	// missing whether or not a note lives there.
	if v := r.view(ctx, vaultID); v != nil && !v.Visible(path) {
		_, _ = r.inner.GetByPath(ctx, vaultID, path) // same database work as a lookup
		return domain.Note{}, errHidden
	}
	return r.inner.GetByPath(ctx, vaultID, path)
}

func (r viewRepo) ListForVault(ctx context.Context, vaultID uuid.UUID, limit, offset int) ([]domain.Note, error) {
	v := r.view(ctx, vaultID)
	if !v.Restricted() {
		return r.inner.ListForVault(ctx, vaultID, limit, offset)
	}
	// Counts and pages after filtering (§8.6).
	all, err := r.inner.ListForVault(ctx, vaultID, 0, 0)
	if err != nil {
		return nil, err
	}
	out := all[:0]
	for _, n := range all {
		if v.Visible(n.Path) {
			out = append(out, n)
		}
	}
	if offset >= len(out) {
		return []domain.Note{}, nil
	}
	out = out[offset:]
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (r viewRepo) Delete(ctx context.Context, vaultID uuid.UUID, id string) (int64, error) {
	if v := r.view(ctx, vaultID); v != nil {
		n, err := r.inner.Get(ctx, vaultID, id)
		if err != nil {
			return 0, err
		}
		switch v.Level(n.Path) {
		case folders.None:
			return 0, errHidden
		case folders.Read:
			return 0, folders.ErrFolderDenied
		}
	}
	return r.inner.Delete(ctx, vaultID, id)
}

func (r viewRepo) TouchContent(ctx context.Context, vaultID uuid.UUID, id string, at time.Time) (int64, error) {
	return r.inner.TouchContent(ctx, vaultID, id, at)
}

// maxFilteredScan bounds how many raw change entries one filtered
// /changes call reads looking for a visible one.
const maxFilteredScan = 20_000

func (r viewRepo) Changes(ctx context.Context, vaultID uuid.UUID, after int64, limit int) (domain.NoteChanges, error) {
	v := r.view(ctx, vaultID)
	if !v.HasRules() {
		return r.inner.Changes(ctx, vaultID, after, limit)
	}
	// Filter page by page until the answer holds something or the log
	// ends: an empty page with more=true would leave the client without
	// a cursor to advance. When a hidden tail ends the scan, more=false
	// and the client moves its cursor to head.
	var out domain.NoteChanges
	cursor := after
	scanned := 0
	for {
		page, err := r.inner.Changes(ctx, vaultID, cursor, limit)
		if err != nil {
			return domain.NoteChanges{}, err
		}
		if out.Head == 0 {
			out.Head = page.Head
		}
		for _, n := range page.Notes {
			if v.Visible(n.Path) {
				out.Notes = append(out.Notes, n)
			}
			cursor = max(cursor, n.ChangeSeq)
		}
		for _, t := range page.Deleted {
			cursor = max(cursor, t.Seq)
			t2, ok, err := r.tombstoneFor(ctx, v, vaultID, t)
			if err != nil {
				return domain.NoteChanges{}, err
			}
			if ok {
				out.Deleted = append(out.Deleted, t2)
			}
		}
		for _, f := range page.Files {
			if v.Visible(f.Path) {
				out.Files = append(out.Files, f)
			}
			cursor = max(cursor, f.Seq)
		}
		scanned += len(page.Notes) + len(page.Deleted) + len(page.Files)
		out.More = page.More
		if !page.More || len(out.Notes)+len(out.Deleted)+len(out.Files) > 0 || scanned >= maxFilteredScan {
			break
		}
	}
	return out, nil
}

// tombstoneFor decides what one tombstone says to the caller (§8.8):
// absent when the caller could not see the note's path; a re-key is
// "rekeyed" (with new_id) when the caller sees the note under its new id,
// "hidden" otherwise. A note that could not be read is neither: a client
// erases what is hidden from it.
func (r viewRepo) tombstoneFor(ctx context.Context, v *folders.View, vaultID uuid.UUID, t domain.NoteTombstone) (domain.NoteTombstone, bool, error) {
	if t.Reason == "" {
		t.Reason = "deleted"
	}
	// The end of a title-derived id is told to every reader: such an id
	// was never under a rule, so every member of the book could know it
	// (a rule created over existing notes keeps their path, and so does a
	// note home hid from this server). It is also what a new note and an
	// import show, which never take the id again. An opaque old id, and a
	// canvas id, which is a path, are told only to readers of the old path.
	known := (t.Reason == "rekeyed" || t.Reason == "hidden") && !folders.IsOpaqueID(t.ID) && !domain.IsCanvasPath(t.ID)
	if !known && t.OldPath != "" && !v.Visible(t.OldPath) {
		return t, false, nil
	}
	if t.NewID != "" {
		n, err := r.inner.Get(ctx, vaultID, t.NewID)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return t, false, err
		}
		if err == nil && v.Visible(n.Path) {
			t.Reason = "rekeyed"
		} else {
			t.Reason, t.NewID = "hidden", ""
		}
	}
	return t, true, nil
}

// systemCtx strips the caller's view: shared indexes are built over the
// whole book and filtered per caller when read.
func systemCtx(ctx context.Context) context.Context { return folders.WithView(ctx, nil) }

// requireWrite refuses a write to a path below write level for the
// caller (403 folder_denied, before any existence check, §8.6).
func requireWrite(ctx context.Context, vaultID uuid.UUID, path string) error {
	if v := folders.ForVault(ctx, vaultID); v != nil && !v.CanWrite(path) {
		return folders.ErrFolderDenied
	}
	return nil
}

// FolderDeps are the restricted-folder seams of the service.
type FolderDeps struct {
	// Rules reads a book's rules (cached; *folders.Service).
	Rules func(ctx context.Context, vaultID uuid.UUID) ([]*folders.Rule, error)
	// View compiles a caller's view (routes without :vault).
	View func(ctx context.Context, vaultID, userID uuid.UUID, caps domain.CapabilitySet) (*folders.View, error)
	// Move moves rules and notes in one transaction (*pg.FolderStore).
	Move func(ctx context.Context, vaultID, actor uuid.UUID, rules []folders.RuleMove, notes []folders.NoteMove, audit *domain.AuditEntry) (int64, error)
	// CanSee reports whether a user sees a path now (close codes of a
	// re-key: 4404 rekeyed vs 4410 access_lost).
	CanSee func(ctx context.Context, vaultID, userID uuid.UUID, path string) bool
	// HasFiles reports attachments under a prefix.
	HasFiles func(ctx context.Context, vaultID uuid.UUID, prefix string) (bool, error)
}

// SetFolders wires restricted folders; without it no note is re-keyed.
func (s *Service) SetFolders(d FolderDeps) { s.folders = d }

// bookRules returns the book's rules: the caller's view carries them;
// a server context reads them.
func (s *Service) bookRules(ctx context.Context, vaultID uuid.UUID) []*folders.Rule {
	if v := folders.FromContext(ctx); v != nil && v.Vault() == vaultID {
		return v.Rules()
	}
	if s.folders.Rules == nil {
		return nil
	}
	rules, err := s.folders.Rules(ctx, vaultID)
	if err != nil {
		// Fail toward opaque ids: an unknown rule set treats every
		// folder path as restricted for id allocation only.
		return []*folders.Rule{{PrefixFold: ""}}
	}
	return rules
}

// ruleKey names the set of rules matching a path ("" = none).
func ruleKey(rules []*folders.Rule, path string) string {
	if len(rules) == 0 {
		return ""
	}
	fp := folders.Fold(path)
	var b []byte
	for _, r := range rules {
		if len(fp) >= len(r.PrefixFold) && fp[:len(r.PrefixFold)] == r.PrefixFold {
			b = append(b, r.PrefixFold...)
			b = append(b, 0)
		}
	}
	return string(b)
}

// needsOpaqueID reports a path under any rule of the book (§8.7).
//
// A canvas is no exception when it is made in the folder, moved or imported
// into it. One that a new rule is made over keeps its id, as do those that
// were there before: when that id is made of the title, a canvas of the same
// title elsewhere gets "-2", which tells that the title exists.
func (s *Service) needsOpaqueID(ctx context.Context, vaultID uuid.UUID, path string) bool {
	return ruleKey(s.bookRules(ctx, vaultID), path) != ""
}

// movesIntoRule reports a move that enters a rule the note was not
// under (it takes an opaque id, §8.7).
func (s *Service) movesIntoRule(ctx context.Context, vaultID uuid.UUID, oldPath, newPath string) bool {
	rules := s.bookRules(ctx, vaultID)
	nk := ruleKey(rules, newPath)
	return nk != "" && nk != ruleKey(rules, oldPath)
}

// visibleIDs reports which note ids the caller can still see (op replays,
// changeset reverts). Unknown ids count as not visible.
func (s *Service) visibleIDs(ctx context.Context, vaultID uuid.UUID, ids []string) bool {
	v := folders.ForVault(ctx, vaultID)
	if !v.Restricted() {
		return true
	}
	for _, id := range ids {
		n, err := s.rawNotes.Get(ctx, vaultID, id)
		if err != nil {
			continue // a deleted note names nothing hidden
		}
		if !v.Visible(n.Path) {
			return false
		}
	}
	return true
}

// filteredSender is the feed seam for per-user payloads (*feed.Broker).
type filteredSender interface {
	SendFiltered(vaultID uuid.UUID, event string, build func(userID uuid.UUID) (any, bool))
}

// sendFolderFiltered sends a feed event naming notes in a book with
// restricted folders: each user gets only the ids they can see, and no
// event when none is left (§8.5). Returns false when the book has no
// rules (the caller sends as usual); true when it handled the event.
func (s *Service) sendFolderFiltered(ctx context.Context, vaultID uuid.UUID, event string, data map[string]any, key string, ids []string) bool {
	ctx = systemCtx(ctx)
	if len(s.bookRules(ctx, vaultID)) == 0 {
		return false
	}
	var feed any = s.aiFeed
	if event == "comment.added" {
		feed = s.commentFeed
	}
	sender, ok := feed.(filteredSender)
	if !ok || s.folders.View == nil {
		return true // cannot filter: send nothing (fail closed)
	}
	paths := make(map[string]string, len(ids))
	for _, id := range ids {
		if n, err := s.rawNotes.Get(ctx, vaultID, id); err == nil {
			paths[id] = n.Path
		}
	}
	sender.SendFiltered(vaultID, event, func(uid uuid.UUID) (any, bool) {
		role, err := s.resolver.RoleForUser(ctx, vaultID, uid)
		if err != nil {
			return nil, false
		}
		v, err := s.folders.View(ctx, vaultID, uid, role.Capabilities)
		if err != nil {
			return nil, false
		}
		keep := make([]string, 0, len(ids))
		for _, id := range ids {
			if p, ok := paths[id]; ok && v.Visible(p) {
				keep = append(keep, id)
			}
		}
		if len(keep) == 0 {
			return nil, false
		}
		out := make(map[string]any, len(data))
		for k, val := range data {
			out[k] = val
		}
		if key == "notes" {
			out[key] = keep
		}
		return out, true
	})
	return true
}

// GetRaw reads a note's row without the caller's filter (server-side
// checks that decide visibility themselves).
func (s *Service) GetRaw(ctx context.Context, vaultID uuid.UUID, id string) (domain.Note, error) {
	return s.rawNotes.Get(ctx, vaultID, id)
}
