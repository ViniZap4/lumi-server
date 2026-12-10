package notes

// Folder styles follow folder moves and deletes (docs/SPEC-CORES-TIPOS.md
// §7.4). The server has no folder objects: a folder moves when its notes
// move one by one (PATCH path, note.move), and is deleted when its last
// note goes. So after each move or delete the service looks for the
// outermost styled folder the note left that is now empty: a move whose
// new path keeps the rest of the old one (`P/rest` → `Q/rest`) renames
// P's entries to Q; a delete removes them. A move into another shape
// leaves the entries as "pasta ausente". The rewrite runs on behalf of the
// user who moved the note (who may lack vault.manage): it only follows the
// move. It is best effort: a failure never fails the move.

import (
	"context"
	"strings"

	"github.com/google/uuid"
)

// FolderStyles is the book settings side (calendar.Service).
type FolderStyles interface {
	FolderStylePaths(ctx context.Context, vaultID uuid.UUID) []string
	FollowFolder(ctx context.Context, vaultID, actor uuid.UUID, from string, to *string) error
}

// SetFolderStyles wires the folder style rewrite; nil disables.
func (s *Service) SetFolderStyles(f FolderStyles) { s.folderStyles = f }

// followFolder runs after a note left oldPath (to newPath; "" = deleted).
func (s *Service) followFolder(ctx context.Context, vaultID, actor uuid.UUID, oldPath, newPath string) {
	if s.folderStyles == nil || !strings.Contains(oldPath, "/") {
		return
	}
	entries := s.folderStyles.FolderStylePaths(ctx, vaultID)
	if len(entries) == 0 {
		return
	}
	// the ancestors of oldPath, outermost first, that have an entry at or
	// under them
	var cands []string
	for i := 0; i < len(oldPath); i++ {
		if oldPath[i] != '/' {
			continue
		}
		p := oldPath[:i]
		for _, e := range entries {
			if e == p || strings.HasPrefix(e, p+"/") {
				cands = append(cands, p)
				break
			}
		}
	}
	if len(cands) == 0 {
		return
	}
	v, err := s.issueView(ctx, vaultID)
	if err != nil {
		return
	}
	empty := map[string]bool{}
	for _, p := range cands {
		empty[p] = true
	}
	for _, q := range v.Paths {
		for p := range empty {
			if strings.HasPrefix(q, p+"/") {
				delete(empty, p)
			}
		}
		if len(empty) == 0 {
			break
		}
	}
	v.Release()
	if len(empty) > 0 && s.attachments != nil {
		if files, err := s.attachments(ctx, vaultID); err == nil {
			for _, f := range files {
				for p := range empty {
					if strings.HasPrefix(f, p+"/") {
						delete(empty, p)
					}
				}
			}
		}
	}
	for _, p := range cands {
		if !empty[p] {
			continue
		}
		if newPath == "" {
			_ = s.folderStyles.FollowFolder(ctx, vaultID, actor, p, nil)
			return
		}
		rest := oldPath[len(p):] // "/rest"
		if q, ok := strings.CutSuffix(newPath, rest); ok && q != "" && q != p && !strings.HasPrefix(q, p+"/") {
			_ = s.folderStyles.FollowFolder(ctx, vaultID, actor, p, &q)
			return
		}
	}
}
