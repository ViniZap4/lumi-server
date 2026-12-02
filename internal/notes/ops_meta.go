package notes

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

func (e *OpError) Error() string { return "ops: " + e.Code }

// frontWritable: the server owns id, created_at and updated_at.
func frontWritable(k string) bool {
	switch k {
	case "", "id", "created_at", "updated_at":
		return false
	}
	return true
}

// applyMetaPatch applies an op's frontmatter patch (external mode,
// SPEC-OPS §4.3): per-key last-writer-wins on the file's YAML, the same
// re-read path as PATCH (the keys were allow-listed by the planner). The
// body written with it is the CRDT's current text, so the file never
// goes back to an older body. A title change renames the note row (and
// is relayed like a PATCH title); every change is replicated over
// federation noteMeta2 and audited as note.meta (key names only).
func (s *Service) applyMetaPatch(ctx context.Context, vaultID uuid.UUID, noteID string, p *ops.MetaPatch, caller OpsCaller) error {
	if p == nil || (len(p.Set) == 0 && len(p.Unset) == 0) {
		return nil
	}
	n, err := s.notes.Get(ctx, vaultID, noteID)
	if err != nil {
		return err
	}
	if domain.IsCanvasPath(n.Path) {
		return fmt.Errorf("%w: a canvas has no frontmatter", domain.ErrValidation)
	}
	v, err := s.vaults.GetByID(ctx, vaultID)
	if err != nil {
		return err
	}
	front, body, err := s.fs.ReadNote(v.Slug, n.Path)
	if err != nil {
		if !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		front = map[string]any{"id": noteID, "title": n.Title, "created_at": n.CreatedAt.UTC().Format(time.RFC3339)}
	}
	if s.docs != nil {
		_ = s.docs.View(ctx, vaultID, noteID, func(doc *crdt.Doc) error {
			t, err := doc.Text()
			if err == nil {
				body = []byte(t)
			}
			return nil
		})
	}
	keys := make([]string, 0, len(p.Set)+len(p.Unset))
	newTitle := n.Title
	for k, val := range p.Set {
		if !frontWritable(k) {
			continue
		}
		front[k] = val
		keys = append(keys, k)
		if k == "title" {
			if t, ok := val.(string); ok && strings.TrimSpace(t) != "" {
				newTitle = strings.TrimSpace(t)
				front[k] = newTitle
			}
		}
	}
	for _, k := range p.Unset {
		if !frontWritable(k) || k == "title" {
			continue
		}
		delete(front, k)
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil
	}
	sort.Strings(keys)
	now := s.now().UTC()
	front["updated_at"] = now.Format(time.RFC3339)
	if _, ok := front["id"]; !ok {
		front["id"] = noteID
	}
	s.suppressFSEvent(v.Slug, n.Path)
	if err := s.fs.WriteNote(v.Slug, n.Path, front, body); err != nil {
		return err
	}
	updated := n
	updated.Title = newTitle
	updated.UpdatedAt = now
	if err := s.upsertMeta(ctx, updated); err != nil {
		return err
	}
	if newTitle != n.Title && s.fedNotify != nil {
		s.fedNotify.NoteMoved(vaultID, noteID, n.Path, newTitle)
	}
	s.notifyMetaChanged(vaultID, noteID)
	s.recordAudit(ctx, caller.UserID, vaultID, domain.ActionNoteMeta, caller.IP, caller.UA, map[string]any{
		"note_id": noteID, "keys": keys, "source": caller.Origin,
	})
	return nil
}
