package notes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

// ActionFolderRename is the audit action of a folder rename.
const ActionFolderRename = "folder.rename"

// AfterRekey finishes re-keys committed in a transaction (a rule
// create or widen): sockets of the old ids close 4404 "rekeyed", the
// frontmatter id is rewritten, indexes forget the book, federation hears
// a delete of the old id, and the head moves.
func (s *Service) AfterRekey(ctx context.Context, vaultID uuid.UUID, done []folders.Rekeyed) {
	if len(done) == 0 {
		return
	}
	v, err := s.vaults.GetByID(ctx, vaultID)
	var head int64
	for _, r := range done {
		s.dropRekeyed(ctx, vaultID, r.OldID, r.Path)
		if err == nil {
			s.rewriteFrontID(v.Slug, r.Path, r.NewID)
		}
		if s.fedNotify != nil {
			s.fedNotify.NoteDeleted(vaultID, r.OldID)
		}
		head = max(head, r.Seq)
	}
	s.ForgetAgenda(vaultID)
	s.forgetIssues(vaultID)
	s.publishHead(vaultID, head)
}

// dropRekeyed closes the old id's sockets (§8.7): 4404 "rekeyed" for
// users who still see the note at newPath, 4410 "access_lost" for the
// others. Without the per-user hook every socket closes 4410 (the safe
// side: the client drops its replica and reads /changes).
func (s *Service) dropRekeyed(ctx context.Context, vaultID uuid.UUID, oldID, newPath string) {
	if s.docs == nil {
		return
	}
	type perUser interface {
		DropNoteFor(vaultID uuid.UUID, noteID string, pick func(uuid.UUID) (int, string))
	}
	if d, ok := s.docs.(perUser); ok && s.folders.CanSee != nil {
		d.DropNoteFor(vaultID, oldID, func(u uuid.UUID) (int, string) {
			if s.folders.CanSee(ctx, vaultID, u, newPath) {
				return wsync.CloseNotFound, "rekeyed"
			}
			return wsync.CloseAccessLost, "access_lost"
		})
		return
	}
	s.docs.DropNote(vaultID, oldID, wsync.CloseAccessLost, "access_lost")
}

func (s *Service) rewriteFrontID(slug, path, id string) {
	if domain.IsCanvasPath(path) {
		return
	}
	if front, body, err := s.fs.ReadNote(slug, path); err == nil {
		front["id"] = id
		s.suppressFSEvent(slug, path)
		_ = s.fs.WriteNote(slug, path, front, body)
	}
}

// ruleIDs returns the ids of the rules that match path.
func ruleIDs(rules []*folders.Rule, path string) map[uuid.UUID]bool {
	out := map[uuid.UUID]bool{}
	for _, r := range rules {
		if r.Matches(path) {
			out[r.ID] = true
		}
	}
	return out
}

// RenameFolder moves the folder from → to atomically (§8.8): every note
// under from that the caller can write, and every rule on or under from,
// move together in one transaction with the re-keys and the audit.
// Rules on or under from need folder.manage and write level on them;
// a note that would leave a rule that stays behind needs the same
// (folder_declassify). Rules and notes the caller cannot see stay where
// they are and are not counted; a visible note the caller cannot write
// refuses the whole rename (folder_denied).
func (s *Service) RenameFolder(ctx context.Context, vaultID uuid.UUID, in folders.RenameInput) (folders.RenameResult, error) {
	var res folders.RenameResult
	from, ok1 := folders.NormalizePrefix(in.From)
	to, ok2 := folders.NormalizePrefix(in.To)
	if !ok1 || !ok2 {
		return res, fmt.Errorf("%w: invalid folder", domain.ErrValidation)
	}
	ff, ft := folders.Fold(from), folders.Fold(to)
	if ff == ft || strings.HasPrefix(ft, ff) {
		return res, fmt.Errorf("%w: a folder cannot move into itself", domain.ErrValidation)
	}
	if s.folders.Move == nil {
		return res, fmt.Errorf("%w: folder moves not wired", domain.ErrValidation)
	}
	view := folders.ForVault(ctx, vaultID)
	if err := requireWrite(ctx, vaultID, from); err != nil {
		return res, err
	}
	if err := requireWrite(ctx, vaultID, to); err != nil {
		return res, err
	}
	rules := s.bookRules(ctx, vaultID)
	if view == nil && len(rules) > 0 {
		return res, folders.ErrFolderDenied // the route always has a view
	}
	// Rules that move: on or under from, visible to the caller. Each needs
	// folder.manage and write level.
	newPrefix := map[uuid.UUID]string{}
	var ruleMoves []folders.RuleMove
	for _, r := range rules {
		if !strings.HasPrefix(r.PrefixFold, ff) {
			continue
		}
		if view.FolderLevel(r.Prefix) == folders.None {
			continue // hidden: stays (§8.8)
		}
		if !view.CanWrite(r.Prefix) {
			return res, folders.ErrFolderDenied
		}
		if !view.CanManage(r.Prefix) {
			return res, folders.ErrFolderDeclassify
		}
		np := folders.Rebase(r.Prefix, from, to)
		if !view.CanWrite(np) {
			return res, folders.ErrFolderDenied // before any rule_exists check
		}
		newPrefix[r.ID] = np
		ruleMoves = append(ruleMoves, folders.RuleMove{ID: r.ID, Prefix: np})
	}
	// Something hidden under a rule that moves would lose that rule's
	// protection: refuse (the hidden rule or note stays unnamed).
	movingRule := func(p string) bool {
		fp := folders.Fold(p)
		for _, r := range rules {
			if _, ok := newPrefix[r.ID]; ok && strings.HasPrefix(fp, r.PrefixFold) {
				return true
			}
		}
		return false
	}
	for _, r := range rules {
		if _, ok := newPrefix[r.ID]; !ok && strings.HasPrefix(r.PrefixFold, ff) && movingRule(r.Prefix) {
			return res, folders.ErrFolderDenied
		}
	}
	if len(ruleMoves) > 0 && s.folders.HasFiles != nil {
		has, err := s.folders.HasFiles(ctx, vaultID, from)
		if err != nil {
			return res, err
		}
		if has {
			return res, folders.ErrFolderHasFiles
		}
	}
	after := make([]*folders.Rule, 0, len(rules))
	for _, r := range rules {
		if np, ok := newPrefix[r.ID]; ok {
			c := *r
			c.Prefix, c.PrefixFold = np, folders.Fold(np)
			after = append(after, &c)
		} else {
			after = append(after, r)
		}
	}
	all, err := s.listAllNotes(systemCtx(ctx), vaultID)
	if err != nil {
		return res, err
	}
	taken := map[string]bool{}
	for _, n := range all {
		taken[folders.Fold(n.Path)] = true
	}
	var moves []folders.NoteMove
	for _, n := range all {
		if !strings.HasPrefix(folders.Fold(n.Path), ff) {
			continue
		}
		if !view.Visible(n.Path) {
			if movingRule(n.Path) {
				return res, folders.ErrFolderDenied
			}
			continue // hidden sub-tree: stays, not counted
		}
		if !view.CanWrite(n.Path) {
			return res, folders.ErrFolderDenied
		}
		dst := folders.Rebase(n.Path, from, to)
		if err := domain.ValidateNotePath(dst); err != nil {
			return res, err
		}
		// Every destination needs write level, checked before any
		// existence check (§8.6): a rename never plants a note in, nor
		// probes, a folder the caller cannot write.
		if !view.CanWrite(dst) {
			return res, folders.ErrFolderDenied
		}
		before, aft := ruleIDs(rules, n.Path), ruleIDs(after, dst)
		for _, r := range rules {
			if before[r.ID] && !aft[r.ID] && !view.CanManage(r.Prefix) {
				// Leaves a rule that does not move with it.
				return res, folders.ErrFolderDeclassify
			}
		}
		m := folders.NoteMove{ID: n.ID, From: n.Path, To: dst, Title: n.Title}
		if domain.IsCanvasPath(dst) {
			m.Title = domain.NoteStem(dst)
		} else {
			for id := range aft {
				if !before[id] {
					m.NewID = folders.OpaqueID() // enters a rule
					break
				}
			}
		}
		moves = append(moves, m)
	}
	// A destination path held by a note that does not move is a conflict.
	moving := map[string]bool{}
	for _, m := range moves {
		moving[folders.Fold(m.From)] = true
	}
	for _, m := range moves {
		if fd := folders.Fold(m.To); taken[fd] && !moving[fd] {
			return res, fmt.Errorf("%w: path %q already exists", domain.ErrConflict, m.To)
		}
	}
	if len(moves) == 0 && len(ruleMoves) == 0 {
		return res, domain.ErrNotFound
	}
	v, err := s.vaults.GetByID(ctx, vaultID)
	if err != nil {
		return res, err
	}
	// Files first, rolled back on any failure; then the transaction.
	var done []folders.NoteMove
	undo := func() {
		for i := len(done) - 1; i >= 0; i-- {
			s.suppressFSEvent(v.Slug, done[i].To)
			s.suppressFSEvent(v.Slug, done[i].From)
			_ = s.fs.MoveNote(v.Slug, done[i].To, done[i].From)
		}
	}
	for _, m := range moves {
		s.suppressFSEvent(v.Slug, m.From)
		s.suppressFSEvent(v.Slug, m.To)
		if err := s.fs.MoveNote(v.Slug, m.From, m.To); err != nil && !errors.Is(err, domain.ErrNotFound) {
			undo()
			return res, err
		}
		done = append(done, m)
	}
	for _, m := range moves {
		if m.NewID != "" {
			s.dropRekeyed(ctx, vaultID, m.ID, m.To)
		}
	}
	payload, _ := json.Marshal(map[string]any{"from": from, "to": to, "notes": len(moves), "rules": len(ruleMoves)})
	ip, ua := in.IP, in.UA
	audit := &domain.AuditEntry{UserID: &in.Actor, Action: ActionFolderRename, Payload: payload, IP: &ip, UserAgent: &ua}
	if ip == "" {
		audit.IP = nil
	}
	head, err := s.folders.Move(context.WithoutCancel(ctx), vaultID, in.Actor, ruleMoves, moves, audit)
	if err != nil {
		undo()
		return res, err
	}
	// Committed: frontmatter ids, sockets, federation, feeds.
	for _, m := range moves {
		res.Notes++
		if m.NewID != "" {
			res.Rekeyed++
			s.rewriteFrontID(v.Slug, m.To, m.NewID)
			if s.fedNotify != nil {
				s.fedNotify.NoteDeleted(vaultID, m.ID)
			}
		} else if s.fedNotify != nil {
			s.fedNotify.NoteMoved(vaultID, m.ID, m.To, m.Title)
		}
	}
	res.Rules = len(ruleMoves)
	s.ForgetAgenda(vaultID)
	s.forgetIssues(vaultID)
	s.publishHead(vaultID, head)
	return res, nil
}
