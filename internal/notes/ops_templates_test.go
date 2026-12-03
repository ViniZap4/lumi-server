package notes

import (
	"context"
	"testing"
	"time"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// Templates, folder rules and task.promote through the executor
// (SPEC-TEMPLATES): the rules and templates folder come from the book
// settings, the clock from the book's zone, the template notes from the
// book.
func TestOps_TemplatesRulesPromote(t *testing.T) {
	f := newOpsFixture(t)
	f.svc.now = func() time.Time { return time.Date(2026, 12, 3, 17, 5, 0, 0, time.UTC) } // 14:05 in São Paulo
	f.svc.SetBookSettings(staticSettings{f.vault.ID: {Rules: []domain.FolderRule{
		{Folder: "Projetos", Template: "Modelos/Projeto.md", Name: "{{date:YYYY-MM-DD}} {{title}}"},
		{Folder: "Inbox", PromoteTarget: true},
	}}})
	ctx := context.Background()
	must := func(r httpResp) map[string]any {
		t.Helper()
		if r.status != 200 || !r.body.Results[0].OK {
			t.Fatalf("%d %s", r.status, r.raw)
		}
		res, _ := r.body.Results[0].Result.(map[string]any)
		return res
	}
	byPath := func(p string) domain.Note {
		t.Helper()
		n, err := f.svc.notes.GetByPath(ctx, f.vault.ID, p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		return n
	}

	// A template in the templates folder (rules never apply there).
	must(f.ops(map[string]any{"ops": []any{op("note.create", "", map[string]any{
		"path": "Modelos/Projeto.md", "text": "# {{title}}\n\n{{time}} · {{book}}\n- [ ] {{cursor}}\n", "meta": map[string]any{"tags": []string{"projeto"}},
	})}}))

	// The folder rule names and fills a new note.
	res := must(f.ops(map[string]any{"ops": []any{op("note.create", "", map[string]any{"path": "Projetos/Lumi"})}}))
	if res["path"] != "Projetos/2026-12-03 Lumi.md" || res["template"] != "Modelos/Projeto.md" || res["rule"] != "Projetos" || res["cursor"] != float64(28) {
		t.Fatalf("rule create: %v", res)
	}
	n := byPath("Projetos/2026-12-03 Lumi.md")
	if got := f.text(n.ID); got != "# Lumi\n\n14:05 · Livro\n- [ ] \n" {
		t.Fatalf("rendered: %q", got)
	}
	if front, _ := f.disk(n); front["title"] != "2026-12-03 Lumi" || len(front["tags"].([]any)) != 1 {
		t.Fatalf("front: %v", front)
	}

	// rules: false creates the plain note.
	if res := must(f.ops(map[string]any{"ops": []any{op("note.create", "", map[string]any{"path": "Projetos/Cru", "rules": false})}})); res["path"] != "Projetos/Cru.md" {
		t.Fatalf("rules off: %v", res)
	}

	// template.list reads the templates folder.
	res = must(f.ops(map[string]any{"ops": []any{op("template.list", "", map[string]any{})}}))
	if l := res["templates"].([]any); len(l) != 1 || l[0].(map[string]any)["path"] != "Modelos/Projeto.md" {
		t.Fatalf("list: %v", res)
	}

	// template.insert appends the rendered template and adds the tags.
	r := f.note("Reunião", "markdown", "# Reunião\n")
	res = must(f.ops(map[string]any{"ops": []any{op("template.insert", r.ID, map[string]any{"template": "Projeto"})}}))
	if got := f.text(r.ID); got != "# Reunião\n\n# Reunião\n\n14:05 · Livro\n- [ ] \n" {
		t.Fatalf("insert: %q", got)
	}
	if res["template"] != "Modelos/Projeto.md" || res["cursor"] == nil {
		t.Fatalf("insert result: %v", res)
	}
	if front, _ := f.disk(byPath(r.Path)); front["tags"] == nil {
		t.Fatalf("insert meta: %v", front)
	}
	if r := f.ops(map[string]any{"ops": []any{op("template.insert", r.ID, map[string]any{"template": "Nada"})}}); r.status == 200 || r.body.Results[0].Error.Code != ops.ErrNotFound {
		t.Fatalf("missing template: %d %s", r.status, r.raw)
	}

	// task.promote moves the task into the promote-target folder.
	s := f.note("Semana", "markdown", "- [ ] Ligar 📅 2026-12-04\n  - detalhe\n")
	res = must(f.ops(map[string]any{"ops": []any{op("task.promote", "", map[string]any{
		"note": s.Path, "task": map[string]any{"h": ops.Hash("- [ ] Ligar 📅 2026-12-04"), "n": 0},
	})}}))
	if res["note"] != "Inbox/Ligar.md" {
		t.Fatalf("promote: %v", res)
	}
	p := byPath("Inbox/Ligar.md")
	if got := f.text(p.ID); got != "# Ligar\n\n- detalhe\n" {
		t.Fatalf("promoted body: %q", got)
	}
	if front, _ := f.disk(p); front["due"] == nil || front["title"] != "Ligar" {
		t.Fatalf("promoted front: %v", front)
	}
	id := res["task"].(map[string]any)["id"].(string)
	if got := f.text(s.ID); got != "- [ ] [Ligar](Inbox/Ligar.md) 📅 2026-12-04 ^"+id+"\n" {
		t.Fatalf("source: %q", got)
	}
}
