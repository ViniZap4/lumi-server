package notes

// The kind meta of the note DTO (docs/SPEC-CORES-TIPOS.md §3.1): the note
// list and /changes carry `meta`, the frontmatter subset a client needs to
// resolve a note's kind (lumi, type, scope, lumi-view, kanban-plugin,
// overview) without reading the note. It comes from the issue index, which
// already reads every changed note's frontmatter once and persists the
// result, so a list costs one change-log query, never a file read per note.
// Only those keys travel (strings ≤ 64 bytes): titles, tags and every
// other frontmatter value stay out of the list (payload, LGPD).

import (
	"context"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// FillKindMeta sets Meta on each note the index knows a kind meta for.
// Best effort: an index failure leaves the notes without meta (clients
// fall back to the path-only kind).
func (s *Service) FillKindMeta(ctx context.Context, vaultID uuid.UUID, notes []domain.Note) {
	if len(notes) == 0 || s.fs == nil {
		return
	}
	v, err := s.issueView(ctx, vaultID)
	if err != nil {
		return
	}
	defer v.Release()
	for i := range notes {
		if e := v.b.byID[notes[i].ID]; e != nil && e.km != nil && e.note.Path == notes[i].Path {
			km := *e.km
			notes[i].Meta = &km
		}
	}
}
