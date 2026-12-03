package notes

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// mkNote creates a note at path through note.create and returns it.
func (f *opsFixture) mkNote(path, text string) domain.Note {
	f.t.Helper()
	r := f.ops(map[string]any{"ops": []any{op("note.create", "", map[string]any{"path": path, "text": text})}})
	if r.status != 200 {
		f.t.Fatalf("create %s: %d %s", path, r.status, r.raw)
	}
	n, err := f.svc.notes.GetByPath(context.Background(), f.vault.ID, path)
	if err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *opsFixture) pathOf(id string) string {
	f.t.Helper()
	n, err := f.svc.notes.Get(context.Background(), f.vault.ID, id)
	if err != nil {
		f.t.Fatal(err)
	}
	return n.Path
}

func TestOps_NoteMoveRewritesLinksInOneChangeset(t *testing.T) {
	f := newOpsFixture(t)
	f.svc.SetAttachmentLister(func(context.Context, uuid.UUID) ([]string, error) {
		return []string{"Formatação/img/g.png"}, nil
	})
	texto := f.mkNote("Formatação/Texto e citações.md", "[img](img/g.png) [alin](<Alinhamento.md>) [[Alinhamento]]\n")
	alin := f.mkNote("Formatação/Alinhamento.md", "Ver [t](<Texto e citações.md#Fim>)\n")
	start := f.mkNote("Comece aqui.md", "Veja [[Texto e citações]] e ![[Formatação/Texto e citações#^b|400]]\n")
	other := f.mkNote("Outra.md", "nada [[Alinhamento]]\n")
	before := map[string]string{texto.ID: f.text(texto.ID), alin.ID: f.text(alin.ID), start.ID: f.text(start.ID), other.ID: f.text(other.ID)}

	// Dry run: the plan, nothing applied.
	dry := f.ops(map[string]any{"dry_run": true, "ops": []any{op("note.move", "", map[string]any{"path": "Formatação/Texto e citações", "to": "Guias/"})}})
	if dry.status != 200 || len(dry.body.Results[0].Steps) != 3 || dry.body.Results[0].Steps[0].MoveTo != "Guias/Texto e citações.md" {
		t.Fatalf("dry %d %s", dry.status, dry.raw)
	}
	if f.pathOf(texto.ID) != "Formatação/Texto e citações.md" {
		t.Fatal("dry run moved the note")
	}

	r := f.ops(map[string]any{"idempotency_key": "mv1", "ops": []any{op("note.move", "", map[string]any{"path": "Formatação/Texto e citações", "to": "Guias/"})}})
	if r.status != 200 || r.body.ChangesetID == "" {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	res, _ := json.Marshal(r.body.Results[0].Result)
	if !strings.Contains(string(res), `"to":"Guias/Texto e citações.md"`) {
		t.Fatalf("result %s", res)
	}
	if got := f.pathOf(texto.ID); got != "Guias/Texto e citações.md" {
		t.Fatalf("path %q", got)
	}
	want := map[string]string{
		texto.ID: "[img](../Formatação/img/g.png) [alin](<../Formatação/Alinhamento.md>) [[Alinhamento]]\n",
		alin.ID:  "Ver [t](<../Guias/Texto e citações.md#Fim>)\n",
		start.ID: "Veja [[Texto e citações]] e ![[Guias/Texto e citações#^b|400]]\n",
		other.ID: before[other.ID],
	}
	for id, w := range want {
		if got := f.text(id); got != w {
			t.Fatalf("%s: %q\nwant %q", id, got, w)
		}
	}
	if _, body := f.disk(domain.Note{Path: "Guias/Texto e citações.md"}); !strings.Contains(body, "../Formatação/img/g.png") {
		t.Fatalf("disk %q", body)
	}
	if _, _, err := f.fsm.ReadNote(f.vault.Slug, "Formatação/Texto e citações.md"); err == nil {
		t.Fatal("old file still on disk")
	}

	// One revert undoes the move and every rewrite.
	rv := f.revert(r.body.ChangesetID)
	if rv.status != 200 {
		t.Fatalf("revert %d %s", rv.status, rv.raw)
	}
	if got := f.pathOf(texto.ID); got != "Formatação/Texto e citações.md" {
		t.Fatalf("after revert path %q", got)
	}
	for id, w := range before {
		if got := f.text(id); got != w {
			t.Fatalf("after revert %s: %q want %q", id, got, w)
		}
	}
	// Reverting the revert moves it again.
	redo := f.revert(rv.body.ChangesetID)
	if redo.status != 200 || f.pathOf(texto.ID) != "Guias/Texto e citações.md" || f.text(alin.ID) != want[alin.ID] {
		t.Fatalf("redo %d %s path %s", redo.status, redo.raw, f.pathOf(texto.ID))
	}
}

func TestOps_NoteMoveErrorsAndCaps(t *testing.T) {
	f := newOpsFixture(t)
	f.mkNote("a.md", "a\n")
	f.mkNote("b.md", "[[a]]\n")
	if r := f.ops(map[string]any{"ops": []any{op("note.move", "", map[string]any{"path": "a.md", "to": "b.md"})}}); r.status != 409 || errCode(r) != "conflict" {
		t.Fatalf("conflict %d %s", r.status, r.raw)
	}
	if r := f.ops(map[string]any{"ops": []any{op("note.move", "", map[string]any{"path": "nada.md", "to": "c.md"})}}); r.status != 404 {
		t.Fatalf("not found %d %s", r.status, r.raw)
	}
	if r := f.ops(map[string]any{"ops": []any{op("note.create", "", map[string]any{"path": "m.canvas"})}}); r.status != 422 || errCode(r) != "invalid_args" {
		t.Fatalf("note.create canvas %d %s", r.status, r.raw)
	}
	// A role that edits but cannot move.
	f.res.set(f.user, domain.Role{Name: "Escritor", Capabilities: domain.CapabilitySet{domain.CapNoteRead, domain.CapNoteEdit}})
	if r := f.ops(map[string]any{"ops": []any{op("note.move", "", map[string]any{"path": "a.md", "to": "c.md"})}}); r.status != 403 || errCode(r) != "forbidden" {
		t.Fatalf("caps %d %s", r.status, r.raw)
	}
}

func TestOps_LinksConvertBook(t *testing.T) {
	f := newOpsFixture(t)
	f.mkNote("Formatação/Texto e citações.md", "# T\n")
	f.mkNote("a/nota.md", "a\n")
	f.mkNote("b/nota.md", "b\n")
	s := f.mkNote("Comece aqui.md", "Veja [[Texto e citações#Fim|o fim]], [[nota]] e [[Nada]].\n")
	plain := f.mkNote("Sem links.md", "texto\n")
	r := f.ops(map[string]any{"ops": []any{op("links.convert", "", map[string]any{"scope": "book"})}})
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	if got := f.text(s.ID); got != "Veja [o fim](<Formatação/Texto e citações.md#Fim>), [[nota]] e [[Nada]].\n" {
		t.Fatalf("text %q", got)
	}
	if f.text(plain.ID) != "texto\n" {
		t.Fatal("untouched note changed")
	}
	res, _ := json.Marshal(r.body.Results[0].Result)
	if !strings.Contains(string(res), `"converted":1`) || !strings.Contains(string(res), `"reason":"ambiguous"`) || !strings.Contains(string(res), `"reason":"missing"`) {
		t.Fatalf("result %s", res)
	}
	// Scope note with a path given without .md; back to wiki.
	r = f.ops(map[string]any{"ops": []any{op("links.convert", "", map[string]any{"scope": "note", "note": "Comece aqui", "to": "wiki"})}})
	if r.status != 200 || f.text(s.ID) != "Veja [[Texto e citações#Fim|o fim]], [[nota]] e [[Nada]].\n" {
		t.Fatalf("to wiki %d %s %q", r.status, r.raw, f.text(s.ID))
	}
	if r := f.ops(map[string]any{"link_style": "obsidian", "ops": []any{op("links.convert", "", map[string]any{"scope": "book"})}}); r.status != 422 {
		t.Fatalf("bad link_style %d", r.status)
	}
}

func TestOps_CardPromoteLinkStyle(t *testing.T) {
	f := newOpsFixture(t)
	b := f.note("Quadro", "board", "## A\n\n- [ ] Escrever post ^abc123\n")
	r := f.ops(map[string]any{"ops": []any{op("card.promote", "", map[string]any{"board": b.Path, "card": map[string]any{"id": "abc123"}, "folder": "posts"})}})
	if r.status != 200 || !strings.Contains(f.text(b.ID), "[Escrever post](<posts/Escrever post.md>) ^abc123") {
		t.Fatalf("markdown %d %s %q", r.status, r.raw, f.text(b.ID))
	}
	b2 := f.note("Quadro 2", "board", "## A\n\n- [ ] Outro post ^abc124\n")
	r = f.ops(map[string]any{"link_style": "wiki", "ops": []any{op("card.promote", "", map[string]any{"board": b2.Path, "card": map[string]any{"id": "abc124"}, "folder": "posts"})}})
	if r.status != 200 || !strings.Contains(f.text(b2.ID), "[[Outro post]] ^abc124") {
		t.Fatalf("wiki %d %s %q", r.status, r.raw, f.text(b2.ID))
	}
}
