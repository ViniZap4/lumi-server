package notes

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// The note list and /changes carry the kind meta subset (SPEC-CORES-TIPOS
// §3.1): only the listed keys, only when present, long strings absent.
func TestFillKindMeta(t *testing.T) {
	f := newSeqFixture(t)
	ctx := context.Background()
	v := f.vault.ID
	plain, err := f.svc.Create(ctx, v, CreateInput{Title: "Plain"})
	if err != nil {
		t.Fatal(err)
	}
	board, err := f.svc.Create(ctx, v, CreateInput{Title: "Board", Frontmatter: map[string]any{"kanban-plugin": "board"}})
	if err != nil {
		t.Fatal(err)
	}
	issue, err := f.svc.Create(ctx, v, CreateInput{Title: "Issue"})
	if err != nil {
		t.Fatal(err)
	}
	front := map[string]any{"id": issue.ID, "title": "Issue", "lumi": "issue", "type": "bug", "secret": "never listed",
		"scope": strings.Repeat("x", 65), "overview": true}
	if err := f.svc.fs.WriteNote(f.vault.Slug, issue.Path, front, []byte("body")); err != nil {
		t.Fatal(err)
	}
	f.svc.BumpContent(ctx, v, issue.ID)

	list, err := f.svc.List(ctx, v, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.svc.FillKindMeta(ctx, v, list)
	by := map[string]*domain.KindMeta{}
	for _, n := range list {
		by[n.ID] = n.Meta
	}
	if by[plain.ID] != nil {
		t.Errorf("plain note meta %+v, want none", by[plain.ID])
	}
	if m := by[board.ID]; m == nil || m.KanbanPlugin != "board" || m.Lumi != "" {
		t.Errorf("board meta %+v", m)
	}
	m := by[issue.ID]
	if m == nil || m.Lumi != "issue" || m.Type != "bug" || m.Scope != "" || m.Overview == nil || !*m.Overview {
		t.Fatalf("issue meta %+v", m)
	}
	dto := toDTO(domain.Note{ID: issue.ID, Path: issue.Path, Meta: m})
	if dto.Meta == nil || len(m.Map()) != 3 {
		t.Errorf("issue meta map %v", m.Map())
	}

	// the persisted form round-trips the kind-meta-only rows
	row := (&issueEntry{note: board, km: by[board.ID]}).row()
	if row.Kind != kindMetaRow {
		t.Fatalf("board row kind %q", row.Kind)
	}
	if e := entryOfRow(board, row); e.held() || e.km == nil || e.km.KanbanPlugin != "board" {
		t.Errorf("board row reloaded as %+v", e)
	}
}

type fakeFolderStyles struct {
	mu      sync.Mutex
	entries []string
	calls   []string
}

func (f *fakeFolderStyles) FolderStylePaths(context.Context, uuid.UUID) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.entries...)
}

func (f *fakeFolderStyles) FollowFolder(_ context.Context, _, _ uuid.UUID, from string, to *string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if to == nil {
		f.calls = append(f.calls, "delete "+from)
	} else {
		f.calls = append(f.calls, from+" -> "+*to)
	}
	return nil
}

// A folder whose notes all moved (P/rest → Q/rest) renames its entries;
// one whose last note was deleted drops them; a partial move does nothing.
func TestFollowFolder(t *testing.T) {
	f := newSeqFixture(t)
	ctx := context.Background()
	v := f.vault.ID
	fs := &fakeFolderStyles{entries: []string{"Projetos", "Projetos/Web", "Diário"}}
	f.svc.SetFolderStyles(fs)
	mk := func(title, path string) domain.Note {
		n, err := f.svc.Create(ctx, v, CreateInput{Title: title})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.svc.Update(ctx, v, n.ID, UpdateInput{Path: &path}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	a := mk("A", "Projetos/a.md")
	b := mk("B", "Projetos/Web/b.md")
	d := mk("D", "Diário/d.md")
	fs.calls = nil

	move := func(n domain.Note, to string) {
		if _, err := f.svc.Update(ctx, v, n.ID, UpdateInput{Path: &to}); err != nil {
			t.Fatal(err)
		}
	}
	move(a, "Trabalho/a.md")
	if len(fs.calls) != 0 {
		t.Fatalf("partial move rewrote: %v", fs.calls)
	}
	move(b, "Trabalho/Web/b.md")
	if got := strings.Join(fs.calls, "; "); got != "Projetos -> Trabalho" {
		t.Fatalf("calls %q", got)
	}
	fs.calls = nil
	if err := f.svc.Delete(ctx, v, d.ID, uuid.Nil, "", ""); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fs.calls, "; "); got != "delete Diário" {
		t.Fatalf("calls %q", got)
	}
}
