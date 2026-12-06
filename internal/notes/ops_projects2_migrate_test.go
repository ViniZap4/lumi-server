package notes

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

func TestProjects2_MigrateVectorsThroughExecutor(t *testing.T) {
	var d struct {
		Cases []p2Case `json:"cases"`
	}
	loadP2(t, "migrate.json", &d)
	for _, c := range d.Cases {
		c := c
		t.Run(strings.ReplaceAll(c.Name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			runP2(t, nil, c)
		})
	}
}

// ---- project.migrate -------------------------------------------------------------

// migrateBook builds the v1 book of a migrate.json case on a fresh fixture.
func migrateBook(t *testing.T, caseName string) (*v2Fixture, p2Case) {
	t.Helper()
	var d struct {
		Cases []p2Case `json:"cases"`
	}
	loadP2(t, "migrate.json", &d)
	var c p2Case
	for _, x := range d.Cases {
		if x.Name == caseName {
			c = x
		}
	}
	if c.Name == "" {
		t.Fatalf("no migrate case %q", caseName)
	}
	f := newOpsFixture(t)
	f.res.set(f.user, domain.Role{Name: "Admin", Capabilities: domain.SeedRoles()["Admin"]})
	st := newMemSettings()
	bs := domain.BookSettings{}
	if c.Ctx != nil {
		bs = bookSettingsOf(*c.Ctx)
	}
	st.put(f.vault.ID, bs)
	f.svc.SetBookSettings(st)
	paths := make([]string, 0, len(c.Notes))
	for p := range c.Notes {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		n := c.Notes[p]
		f.put(p, n.Text, n.Meta, n.Kind)
	}
	return &v2Fixture{opsFixture: f, settings: st}, c
}

func stepsOf(r httpResp) []StepResult {
	if len(r.body.Results) == 0 {
		return nil
	}
	return r.body.Results[0].Steps
}

// The dry run of project.migrate plans exactly what the real run writes; a
// second run has nothing left to do; the changeset reverts the book.
func TestProjects2_MigrateDryRunEqualsRealThenRevert(t *testing.T) {
	f, c := migrateBook(t, "converts-one-project-in-place")
	call := op("project.migrate", "", json.RawMessage(c.Args))
	dry := f.ops(map[string]any{"dry_run": true, "include_edits": true, "ops": []any{call}})
	if dry.status != 200 || len(stepsOf(dry)) == 0 {
		t.Fatalf("dry run: %d %s", dry.status, dry.raw)
	}
	before := map[string]string{}
	snap := func() map[string]string {
		out := map[string]string{}
		for p := range c.Notes {
			if n, err := f.svc.notes.GetByPath(context.Background(), f.vault.ID, p); err == nil {
				fr, body := f.disk(n)
				delete(fr, "updated_at") // stamped by the server on every write
				j, _ := json.Marshal(fr)
				out[p] = string(j) + "\n" + f.text(n.ID) + "\n" + body
			}
		}
		return out
	}
	before = snap()
	if after := snap(); fmt.Sprint(before) != fmt.Sprint(after) {
		t.Fatal("a dry run wrote")
	}

	real := f.ops(map[string]any{"idempotency_key": "mig-1", "include_edits": true, "ops": []any{call}})
	if real.status != 200 || real.body.ChangesetID == "" {
		t.Fatalf("real run: %d %s", real.status, real.raw)
	}
	ds, rs := stepsOf(dry), stepsOf(real)
	if len(ds) != len(rs) {
		t.Fatalf("dry %d steps, real %d", len(ds), len(rs))
	}
	for i := range ds {
		a, b := maskStep(ds[i]), maskStep(rs[i])
		if fmt.Sprint(a) != fmt.Sprint(b) {
			t.Fatalf("step %d differs:\n dry  %v\n real %v", i, a, b)
		}
	}
	// the issue was edited in place and the book now holds v2 notes
	n, err := f.svc.notes.GetByPath(context.Background(), f.vault.ID, "proj/app/notas/APP-1 Login.md")
	if err != nil {
		t.Fatal(err)
	}
	fr, _ := f.disk(n)
	if fr["rank"] == nil || fr["type"] == nil || fr["projects"] == nil || fr["epic"] != nil {
		t.Fatalf("issue not converted in place: %v", fr)
	}

	// idempotent by result: nothing left to write
	again := f.ops(map[string]any{"dry_run": true, "ops": []any{call}})
	if again.status != 200 || len(stepsOf(again)) != 0 {
		t.Fatalf("second run is not a no-op: %d %s", again.status, again.raw)
	}

	// reverting the changeset restores every note
	rv := f.revert(real.body.ChangesetID)
	if rv.status != 200 {
		t.Fatalf("revert: %d %s", rv.status, rv.raw)
	}
	if after := snap(); fmt.Sprint(after) != fmt.Sprint(before) {
		for p := range before {
			if before[p] != after[p] {
				t.Errorf("%s not restored:\n before %q\n after  %q", p, before[p], after[p])
			}
		}
	}
	for _, p := range []string{"Issues/APP-5 Avulso.md"} {
		if _, err := f.svc.notes.GetByPath(context.Background(), f.vault.ID, p); err == nil {
			t.Errorf("%s survived the revert", p)
		}
	}
}

func maskStep(s StepResult) string {
	s.ID, s.CRDTEpoch = "", ""
	if s.Edits != nil {
		e := maskIDs(*s.Edits)
		s.Edits = &e
	}
	if s.Inverse != nil {
		e := maskIDs(*s.Inverse)
		s.Inverse = &e
	}
	raw, _ := json.Marshal(s)
	return string(raw)
}

// The finish moves each project note, flips projects.model to 2 and its
// revert flips it back.
func TestProjects2_MigrateFinishAndRevert(t *testing.T) {
	f, _ := migrateBook(t, "finish-moves-the-project-notes-and-flips-the-book")
	finish := op("project.migrate", "", map[string]any{"finish": true})
	r := f.ops(map[string]any{"idempotency_key": "fin-1", "ops": []any{finish}})
	if r.status != 200 {
		t.Fatalf("finish: %d %s", r.status, r.raw)
	}
	b, _ := f.settings.BookSettings(context.Background(), f.vault.ID)
	if b.ProjectsModel() != 2 {
		t.Fatalf("model after finish: %+v", b.Projects)
	}
	for _, p := range []string{"Projetos/App.md", "Projetos/Web.md"} {
		n, err := f.svc.notes.GetByPath(context.Background(), f.vault.ID, p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if fr, _ := f.disk(n); fr["legacy_key"] == nil || fr["key"] != nil {
			t.Fatalf("%s frontmatter: %v", p, fr)
		}
	}
	// v1 ops are refused from now on
	if r := f.run("fin-2", op("milestone.create", "", map[string]any{"project": "x", "name": "y"})); r.status != 409 || r.body.Results[0].Error.Code != "unsupported_model" {
		t.Fatalf("v1 op after finish: %d %s", r.status, r.raw)
	}
	rv := f.revert(r.body.ChangesetID)
	if rv.status != 200 {
		t.Fatalf("revert finish: %d %s", rv.status, rv.raw)
	}
	b, _ = f.settings.BookSettings(context.Background(), f.vault.ID)
	if b.ProjectsModel() != 1 {
		t.Fatalf("model after revert: %+v", b.Projects)
	}
	if _, err := f.svc.notes.GetByPath(context.Background(), f.vault.ID, "proj/app/project.md"); err != nil {
		t.Fatalf("project.md not back: %v", err)
	}
	if fr := func() map[string]any {
		n, _ := f.svc.notes.GetByPath(context.Background(), f.vault.ID, "proj/app/project.md")
		fr, _ := f.disk(n)
		return fr
	}(); fr["key"] != "APP" || fr["legacy_key"] != nil {
		t.Fatalf("project.md frontmatter after revert: %v", fr)
	}
}
