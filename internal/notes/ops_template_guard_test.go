package notes

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

const hiddenText = "SALARIO-CONFIDENCIAL"

// guardFixture is a book with restricted folders: f.user is on every one
// of them, the returned outsider on none.
func guardFixture(t *testing.T, bs domain.BookSettings, prefixes ...string) (*opsFixture, uuid.UUID) {
	t.Helper()
	f := newOpsFixture(t)
	f.svc.now = func() time.Time { return time.Date(2026, 12, 2, 15, 0, 0, 0, time.UTC) }
	f.svc.SetBookSettings(staticSettings{f.vault.ID: bs})
	outsider := uuid.New()
	f.res.set(outsider, domain.Role{Name: "Editor", Capabilities: domain.SeedRoles()["Editor"]})
	insider := f.user
	var rules []*folders.Rule
	for _, p := range prefixes {
		rules = append(rules, &folders.Rule{ID: uuid.New(), VaultID: f.vault.ID, Prefix: p, PrefixFold: folders.Fold(p),
			ACL: []folders.ACL{{SubjectKind: folders.SubjectUser, SubjectID: &insider, Level: folders.Write}}})
	}
	f.views = map[uuid.UUID]*folders.View{}
	for _, u := range []uuid.UUID{insider, outsider} {
		f.views[u] = folders.Compile(f.vault.ID, folders.Subject{User: u}, true, true, rules)
	}
	return f, outsider
}

func (f *opsFixture) opAs(u uuid.UUID, name string, args map[string]any) httpResp {
	f.t.Helper()
	return f.do("POST", "/api/vaults/"+f.vault.ID.String()+"/ops",
		map[string]any{"include_edits": true, "ops": []any{op(name, "", args)}}, map[string]string{"X-Test-User": u.String()})
}

func daily(folder, template string) domain.BookSettings {
	return domain.BookSettings{Daily: &domain.DailySettings{Folder: folder, Format: "YYYY-MM-DD", Template: template}}
}

// TestTemplateGuard_DailyNeverCarriesHiddenText: a daily template under a
// restricted folder (set by somebody who cannot see it, or restricted after
// it became the template) never reaches a daily outside that folder, even
// when the first to open the day sees the template. Everyone gets the same
// answer, and it names no path.
func TestTemplateGuard_DailyNeverCarriesHiddenText(t *testing.T) {
	for _, c := range []struct {
		name, template, at string
		prefixes           []string
	}{
		{"path", "RH/Plano.md", "RH/Plano.md", []string{"RH/"}},
		{"path without extension", "RH/Plano", "RH/Plano.md", []string{"RH/"}},
		{"another case", "rh/Plano.md", "rh/Plano.md", []string{"RH/"}},
		{"bare name", "Dia", "Modelos/Dia.md", []string{"Modelos/"}},
	} {
		for _, who := range []string{"insider", "outsider"} {
			t.Run(c.name+"/"+who, func(t *testing.T) {
				f, outsider := guardFixture(t, daily("Diário", c.template), c.prefixes...)
				f.put(c.at, "# "+hiddenText+"\n", map[string]any{"tags": []any{"segredo"}}, "")
				u := f.user
				if who == "outsider" {
					u = outsider
				}
				r := f.opAs(u, "daily.open", map[string]any{})
				if r.status != 200 {
					t.Fatalf("%d %s", r.status, r.raw)
				}
				res := r.body.Results[0].Result.(map[string]any)
				if res["created"] != true || res["template_skipped"] != true {
					t.Fatalf("result: %v", res)
				}
				for _, s := range []string{hiddenText, "segredo", "Plano", "Dia.md"} {
					if strings.Contains(string(r.raw), s) {
						t.Fatalf("the answer has %q: %s", s, r.raw)
					}
				}
				n := f.at("Diário/2026-12-02.md")
				front, body := f.disk(n)
				if strings.Contains(f.text(n.ID)+body, hiddenText) || front["tags"] != nil {
					t.Fatalf("the daily carries the template: %v %q", front, body)
				}
			})
		}
	}
}

// TestTemplateGuard_SameRestrictionStillWorks: a note under the template's
// own restriction uses it; one level more restricted does not.
func TestTemplateGuard_SameRestrictionStillWorks(t *testing.T) {
	f, _ := guardFixture(t, daily("RH/Diário", "RH/Plano.md"), "RH/")
	f.put("RH/Plano.md", "# "+hiddenText+"\n", nil, "")
	r := f.opAs(f.user, "daily.open", map[string]any{})
	if r.status != 200 || strings.Contains(string(r.raw), "template_skipped") || !strings.Contains(f.text(f.at("RH/Diário/2026-12-02.md").ID), hiddenText) {
		t.Fatalf("same restriction: %d %s", r.status, r.raw)
	}

	f, _ = guardFixture(t, daily("RH/Diário", "RH/Sócios/Plano.md"), "RH/", "RH/Sócios/")
	f.put("RH/Sócios/Plano.md", "# "+hiddenText+"\n", nil, "")
	r = f.opAs(f.user, "daily.open", map[string]any{})
	if r.status != 200 || !strings.Contains(string(r.raw), "template_skipped") || strings.Contains(f.text(f.at("RH/Diário/2026-12-02.md").ID), hiddenText) {
		t.Fatalf("nested restriction: %d %s", r.status, r.raw)
	}
}

// TestTemplateGuard_FolderRules: every op that takes a template from a
// folder rule, with a bare name in a hidden templates folder and with a
// path; the rule still names the note.
func TestTemplateGuard_FolderRules(t *testing.T) {
	for _, tpl := range []string{"Ata.md", "RH/Ata.md"} {
		bs := domain.BookSettings{Rules: []domain.FolderRule{{Folder: "Atas", Template: tpl, Name: "Ata {{title}}", PromoteTarget: true}}}
		f, _ := guardFixture(t, bs, "RH/", "Modelos/")
		f.put("RH/Ata.md", hiddenText+"\n", nil, "")
		f.put("Modelos/Ata.md", hiddenText+"\n", nil, "")
		f.put("Semana.md", "- [ ] Ligar\n", nil, "")
		for name, args := range map[string]map[string]any{
			"note.create":  {"path": "Atas/Um"},
			"task.promote": {"note": "Semana.md", "task": map[string]any{"h": ops.Hash("- [ ] Ligar"), "n": 0}},
		} {
			r := f.opAs(f.user, name, args)
			if r.status != 200 || strings.Contains(string(r.raw), hiddenText) || !strings.Contains(string(r.raw), `"template_skipped":true`) {
				t.Fatalf("%s with %s: %d %s", name, tpl, r.status, r.raw)
			}
		}
		if got := f.text(f.at("Atas/Ata Um.md").ID); strings.Contains(got, hiddenText) {
			t.Fatalf("note.create: %q", got)
		}
		if got := f.text(f.at("Atas/Ata Ligar.md").ID); strings.Contains(got, hiddenText) {
			t.Fatalf("task.promote: %q", got)
		}
	}
}

// TestTemplateGuard_OpenTemplatesUnchanged: in a book with restricted
// folders an open template is used as before, a refused first candidate
// gives way to an open one at the root, a missing open template is still
// not_found, and an existing daily needs no template.
func TestTemplateGuard_OpenTemplatesUnchanged(t *testing.T) {
	f, outsider := guardFixture(t, daily("Diário", "Modelos/Dia"), "RH/")
	if r := f.opAs(outsider, "daily.open", map[string]any{}); r.status == 200 || resultCodes(r)[0] != "not_found" {
		t.Fatalf("missing: %d %s", r.status, r.raw)
	}
	f.put("Modelos/Dia.md", "ABERTO\n", nil, "")
	r := f.opAs(outsider, "daily.open", map[string]any{})
	if r.status != 200 || strings.Contains(string(r.raw), "template_skipped") || !strings.Contains(f.text(f.at("Diário/2026-12-02.md").ID), "ABERTO") {
		t.Fatalf("open: %d %s", r.status, r.raw)
	}
	if r := f.opAs(f.user, "daily.open", map[string]any{}); r.status != 200 || r.body.Results[0].Result.(map[string]any)["created"] != false {
		t.Fatalf("again: %d %s", r.status, r.raw)
	}

	f, _ = guardFixture(t, daily("Diário", "Dia"), "Modelos/")
	f.put("Modelos/Dia.md", hiddenText+"\n", nil, "")
	f.put("Dia.md", "ABERTO\n", nil, "")
	r = f.opAs(f.user, "daily.open", map[string]any{})
	if got := f.text(f.at("Diário/2026-12-02.md").ID); r.status != 200 || !strings.Contains(got, "ABERTO") || strings.Contains(got, hiddenText) {
		t.Fatalf("root candidate: %d %q", r.status, got)
	}
}

// TestTemplateGuard_NamedByTheCaller: a template the caller names is their
// own act: it works for who sees it and is not_found for who does not.
func TestTemplateGuard_NamedByTheCaller(t *testing.T) {
	f, outsider := guardFixture(t, domain.BookSettings{}, "RH/")
	f.put("RH/Plano.md", hiddenText+"\n", nil, "")
	if r := f.opAs(outsider, "note.create", map[string]any{"path": "Um", "template": "RH/Plano.md"}); r.status == 200 || resultCodes(r)[0] != "not_found" {
		t.Fatalf("outsider: %d %s", r.status, r.raw)
	}
	if r := f.opAs(f.user, "note.create", map[string]any{"path": "Dois", "template": "RH/Plano.md"}); r.status != 200 || !strings.Contains(f.text(f.at("Dois.md").ID), hiddenText) {
		t.Fatalf("insider: %d %s", r.status, r.raw)
	}
}

// TestTemplateGuard_ProjectRules: an issue takes nothing, frontmatter
// included, from a hidden note its project's rules or the folder rule name.
func TestTemplateGuard_ProjectRules(t *testing.T) {
	bs := domain.BookSettings{Projects: &domain.ProjectsSettings{Model: 2}, Issues: &domain.IssuesSettings{Prefix: "LUMI"},
		Rules: []domain.FolderRule{{Folder: "", Template: "RH/Base.md"}}}
	f, _ := guardFixture(t, bs, "RH/", "Modelos/")
	f.res.set(f.user, domain.Role{Name: "Admin", Capabilities: domain.SeedRoles()["Admin"]})
	st := newMemSettings()
	st.put(f.vault.ID, bs)
	f.svc.SetBookSettings(st)
	f.put("RH/Base.md", hiddenText+"\n", map[string]any{"assignee": "segredo"}, "")
	f.put("Modelos/Caso.md", hiddenText+"\n", map[string]any{"lumi": "issue", "key": "X-1", "title": "Caso", "assignee": "segredo", "labels": []any{"segredo"}}, "")
	f.put("Projetos/Web.md", "# Web\n", map[string]any{"lumi": "project", "title": "Web", "status": "active",
		"rules": map[string]any{"template": "Modelos/Caso.md"}}, "")
	r := f.opAs(f.user, "issue.create", map[string]any{"title": "Nova", "projects": []any{"Web"}})
	if r.status != 200 || !strings.Contains(string(r.raw), `"template_skipped":true`) {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	for _, s := range []string{hiddenText, "segredo", "Caso.md", "Base.md"} {
		if strings.Contains(string(r.raw), s) {
			t.Fatalf("the answer has %q: %s", s, r.raw)
		}
	}
	p, _ := r.body.Results[0].Result.(map[string]any)["path"].(string)
	front, body := f.disk(f.at(p))
	if front["assignee"] != nil || front["labels"] != nil || strings.Contains(body, hiddenText) {
		t.Fatalf("the issue carries the template: %v %q", front, body)
	}
}

func (f *opsFixture) at(p string) domain.Note {
	f.t.Helper()
	n, err := f.svc.notes.GetByPath(context.Background(), f.vault.ID, p)
	if err != nil {
		f.t.Fatalf("%s: %v", p, err)
	}
	return n
}

// TestTemplateGuard_CanvasRuleOverIssues: an issue and a card promoted in a
// model-2 book ask for the template of a rule even when it is a canvas, so
// a hidden one must not come back in a not_found, whoever asks.
func TestTemplateGuard_CanvasRuleOverIssues(t *testing.T) {
	rules := []domain.FolderRule{{Folder: "", Template: "RH/Mapa.canvas"}}
	ask := func(t *testing.T, f *opsFixture, u uuid.UUID, name string, args map[string]any) {
		t.Helper()
		r := f.opAs(u, name, args)
		if r.status != 200 || !strings.Contains(string(r.raw), `"template_skipped":true`) || strings.Contains(string(r.raw), "Mapa") || strings.Contains(string(r.raw), "RH/") {
			t.Fatalf("%s: %d %s", name, r.status, r.raw)
		}
	}
	admin := domain.Role{Name: "Admin", Capabilities: domain.SeedRoles()["Admin"]}
	for _, who := range []string{"outsider", "insider"} {
		setup := func(t *testing.T, bs domain.BookSettings) (*opsFixture, uuid.UUID) {
			f, u := guardFixture(t, bs, "RH/")
			if who == "insider" {
				u = f.user
			}
			f.res.set(u, admin)
			st := newMemSettings()
			st.put(f.vault.ID, bs)
			f.svc.SetBookSettings(st)
			if _, err := f.svc.createForOp(context.Background(), f.vault.ID, "RH/Mapa.canvas", domain.NoteKindCanvas, nil, OpsCaller{UserID: f.user}); err != nil {
				t.Fatal(err)
			}
			return f, u
		}
		t.Run("model 2/"+who, func(t *testing.T) {
			f, u := setup(t, domain.BookSettings{Projects: &domain.ProjectsSettings{Model: 2}, Issues: &domain.IssuesSettings{Prefix: "LUMI"}, Rules: rules})
			f.put("Projetos/Web.md", "# Web\n", map[string]any{"lumi": "project", "title": "Web", "status": "active"}, "")
			f.put("Quadro.md", "## A fazer\n\n- [ ] Busca ^abc123\n", nil, "board")
			ask(t, f, u, "issue.create", map[string]any{"title": "Nova", "projects": []any{"Web"}})
			ask(t, f, u, "card.promote", map[string]any{"board": "Quadro.md", "card": map[string]any{"id": "abc123"}, "projects": []any{"Web"}})
		})
		t.Run("model 1/"+who, func(t *testing.T) {
			f, u := setup(t, domain.BookSettings{Rules: rules})
			if r := f.opAs(u, "project.create", map[string]any{"path": "proj/app", "key": "APP", "name": "App", "cadence": "1w"}); r.status != 200 {
				t.Fatalf("project: %d %s", r.status, r.raw)
			}
			ask(t, f, u, "issue.create", map[string]any{"project": "proj/app", "title": "Login"})
		})
	}
}
