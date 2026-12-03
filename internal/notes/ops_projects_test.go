package notes

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// Project management through the executor (docs/SPEC-PROJECTS.md): the
// whole project folder is handed to the planners, issues get a card on the
// backlog, issue.set moves the card into a sprint, and the reads see
// milestones, epics, issues and velocity.
func TestOps_ProjectManagementFlow(t *testing.T) {
	f := newOpsFixture(t)
	ctx := context.Background()
	f.svc.SetBookSettings(staticSettings{})
	run := func(key string, ops ...any) httpResp {
		t.Helper()
		r := f.ops(map[string]any{"idempotency_key": key, "ops": ops})
		if r.status != 200 {
			t.Fatalf("%s: %d %s", key, r.status, r.raw)
		}
		return r
	}
	byPath := func(p string) domain.Note {
		t.Helper()
		n, err := f.svc.notes.GetByPath(ctx, f.vault.ID, p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		return n
	}
	run("pm-1", op("project.create", "", map[string]any{"path": "proj/app", "key": "APP", "name": "App", "cadence": "1w"}))
	run("pm-2",
		op("milestone.create", "", map[string]any{"project": "proj/app", "name": "Beta", "due": "2026-12-20"}),
		op("epic.create", "", map[string]any{"project": "proj/app", "name": "Auth", "milestone": "Beta", "color": "4"}),
		op("sprint.create", "", map[string]any{"project": "proj/app", "start": "2026-11-30", "name": "S1"}),
	)
	r := run("pm-3", op("issue.create", "", map[string]any{"project": "proj/app", "title": "Login", "est": 3, "epic": "Auth", "labels": []any{"web"}}))
	var res struct {
		Path, Key string
	}
	reJSON(r.body.Results[0].Result, &res)
	if res.Key != "APP-1" || res.Path != "proj/app/notas/APP-1 Login.md" {
		t.Fatalf("issue.create: %s", r.raw)
	}
	issue := byPath(res.Path)
	front, body := f.disk(issue)
	if front["lumi"] != "issue" || front["epic"] != "[Auth](../epicos/Auth.md)" || front["status"] != "Ideias" || !strings.Contains(body, "# Login") {
		t.Fatalf("issue on disk: %v %q", front, body)
	}
	backlog := byPath("proj/app/backlog.md")
	if got := f.text(backlog.ID); !strings.Contains(got, "[APP-1 Login](<notas/APP-1 Login.md>) ^") {
		t.Fatalf("backlog card: %q", got)
	}

	// the card moves into the sprint; its link is rewritten for the folder
	run("pm-4", op("issue.set", "", map[string]any{"issue": res.Path, "field": "sprint", "value": "S1"}))
	sprint := byPath("proj/app/sprints/S1.md")
	if got := f.text(sprint.ID); !strings.Contains(got, "[APP-1 Login](<../notas/APP-1 Login.md>)") {
		t.Fatalf("sprint card: %q", got)
	}
	if got := f.text(backlog.ID); strings.Contains(got, "APP-1") {
		t.Fatalf("backlog kept the card: %q", got)
	}
	if front, _ := f.disk(issue); front["status"] != "A fazer" {
		t.Fatalf("status after the move: %v", front["status"])
	}

	// status follows the lane; the issue counts as done in the reads
	run("pm-5", op("issue.set", "", map[string]any{"issue": res.Path, "field": "status", "value": "feito"}))
	if front, _ := f.disk(issue); front["status"] != "Feito" {
		t.Fatalf("status spelling: %v", front["status"])
	}
	r = run("pm-6", op("project.status", "", map[string]any{"project": "proj/app"}), op("roadmap.read", "", map[string]any{"project": "proj/app"}))
	var st struct {
		Issues     struct{ Total, Open, Closed int }
		Milestones []struct {
			Title   string
			Percent int
		}
		Epics []struct {
			Title     string
			Milestone string
		}
		Current string
	}
	reJSON(r.body.Results[0].Result, &st)
	if st.Issues.Total != 1 || st.Issues.Closed != 1 || len(st.Milestones) != 1 || st.Milestones[0].Percent != 100 ||
		len(st.Epics) != 1 || st.Epics[0].Milestone != "proj/app/milestones/Beta.md" {
		t.Fatalf("project.status: %s", r.raw)
	}
	var rm struct {
		Sprints []struct{ Name string }
		From    string
	}
	reJSON(r.body.Results[1].Result, &rm)
	if len(rm.Sprints) != 1 || rm.Sprints[0].Name != "S1" || rm.From == "" {
		t.Fatalf("roadmap.read: %s", r.raw)
	}

	// issue.list reads the whole project folder too (it used to get only
	// project.md and answer no issues while project.status counted them)
	r = run("pm-7", op("issue.list", "", map[string]any{"project": "proj/app"}),
		op("issue.list", "", map[string]any{"project": "proj/app", "open": true}))
	var il struct {
		Issues []struct {
			Key, Path, Sprint string
			Done              bool
		}
	}
	reJSON(r.body.Results[0].Result, &il)
	if len(il.Issues) != 1 || il.Issues[0].Key != "APP-1" || !il.Issues[0].Done || il.Issues[0].Sprint == "" {
		t.Fatalf("issue.list: %s", r.raw)
	}
	reJSON(r.body.Results[1].Result, &il)
	if len(il.Issues) != 0 {
		t.Fatalf("issue.list open: %s", r.raw)
	}
}

// Projects v2 (SPEC-PROJECTS §3.1, registry 1.6.0): issue.create lands
// the card where it was typed (board + index), issue.move moves the card
// and sets the issue's status in one changeset (one revert undoes both),
// across boards too, and legacy cards convert with N card.promote ops in
// one request (one changeset, sequential keys).
func TestOps_ProjectsV2IssueMove(t *testing.T) {
	f := newOpsFixture(t)
	ctx := context.Background()
	f.svc.SetBookSettings(staticSettings{})
	run := func(key string, ops ...any) httpResp {
		t.Helper()
		r := f.ops(map[string]any{"idempotency_key": key, "ops": ops})
		if r.status != 200 {
			t.Fatalf("%s: %d %s", key, r.status, r.raw)
		}
		return r
	}
	byPath := func(p string) domain.Note {
		t.Helper()
		n, err := f.svc.notes.GetByPath(ctx, f.vault.ID, p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		return n
	}
	run("v2-1", op("project.create", "", map[string]any{"path": "proj/app", "key": "APP", "name": "App", "cadence": "1w"}))
	run("v2-2", op("sprint.create", "", map[string]any{"project": "proj/app", "start": "2026-11-30", "name": "S1"}))
	run("v2-3", op("issue.create", "", map[string]any{"project": "proj/app", "title": "Login", "board": "S1"}))
	r := run("v2-4", op("issue.create", "", map[string]any{"project": "proj/app", "title": "Logout", "board": "proj/app/sprints/S1.md", "index": 0}))
	var cr struct {
		Path, Key, Board string
	}
	reJSON(r.body.Results[0].Result, &cr)
	if cr.Key != "APP-2" || cr.Board != "proj/app/sprints/S1.md" {
		t.Fatalf("issue.create board: %s", r.raw)
	}
	sprint := byPath("proj/app/sprints/S1.md")
	if got := f.text(sprint.ID); strings.Index(got, "APP-2 Logout") > strings.Index(got, "APP-1 Login") {
		t.Fatalf("index 0 did not land first: %q", got)
	}
	issue := byPath(cr.Path)
	lanes := regexpLanes(f.text(sprint.ID))
	if len(lanes) < 2 {
		t.Fatalf("sprint lanes: %q", f.text(sprint.ID))
	}

	// within the sprint: the card moves to the second lane, the status follows
	r = run("v2-5", op("issue.move", "", map[string]any{"issue": cr.Path, "to_lane": lanes[1]}))
	if front, _ := f.disk(issue); front["status"] != lanes[1] {
		t.Fatalf("status after issue.move: %v (%s)", front["status"], r.raw)
	}
	if r.body.ChangesetID == "" {
		t.Fatalf("no changeset: %s", r.raw)
	}
	// one revert undoes the card move and the status
	if rv := f.revert(r.body.ChangesetID); rv.status != 200 {
		t.Fatalf("revert %d %s", rv.status, rv.raw)
	}
	if front, _ := f.disk(issue); front["status"] != lanes[0] {
		t.Fatalf("status after revert: %v", front["status"])
	}

	// across boards, addressed by card + from: sprint -> backlog
	r = run("v2-6", op("issue.move", "", map[string]any{"card": map[string]any{"lane": lanes[0], "h": opsHashOfLine(f.text(sprint.ID), "APP-2 Logout"), "i": 0},
		"from": "proj/app/sprints/S1.md", "board": "backlog", "to_lane": "Pronto"}))
	backlog := byPath("proj/app/backlog.md")
	if got := f.text(backlog.ID); !strings.Contains(got, "[APP-2 Logout](<notas/APP-2 Logout.md>)") {
		t.Fatalf("backlog after the move: %q (%s)", got, r.raw)
	}
	if got := f.text(sprint.ID); strings.Contains(got, "APP-2") {
		t.Fatalf("sprint kept the card: %q", got)
	}
	if front, _ := f.disk(issue); front["status"] != "Pronto" {
		t.Fatalf("status after the cross-board move: %v", front["status"])
	}

	// "Converter cartões em issues": two legacy cards, two card.promote ops, one changeset
	run("v2-7", op("card.add", backlog.ID, map[string]any{"lane": "Ideias", "text": "Busca"}),
		op("card.add", backlog.ID, map[string]any{"lane": "Ideias", "text": "Cache"}))
	bt := f.text(backlog.ID)
	r = run("v2-8",
		op("card.promote", "", map[string]any{"board": "proj/app/backlog.md", "card": map[string]any{"lane": "Ideias", "h": opsHashOfLine(bt, "Busca"), "i": 0}}),
		op("card.promote", "", map[string]any{"board": "proj/app/backlog.md", "card": map[string]any{"lane": "Ideias", "h": opsHashOfLine(bt, "Cache"), "i": 1}}))
	if r.body.ChangesetID == "" || len(r.body.Results) != 2 {
		t.Fatalf("promote batch: %s", r.raw)
	}
	for _, p := range []string{"proj/app/notas/APP-3 Busca.md", "proj/app/notas/APP-4 Cache.md"} {
		n := byPath(p)
		if front, _ := f.disk(n); front["lumi"] != "issue" {
			t.Fatalf("%s is not an issue: %v", p, front)
		}
	}
}

// regexpLanes lists a board's lane titles in order.
func regexpLanes(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "## ") {
			out = append(out, strings.TrimSpace(l[3:]))
		}
	}
	return out
}

// opsHashOfLine is the address hash of the single-line card containing s.
func opsHashOfLine(text, s string) string {
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "- ") && strings.Contains(l, s) {
			return ops.Hash(l)
		}
	}
	return ""
}

// Every multi op of the registry that takes a `project` reads the whole
// project folder, or is known to need only project.md.
func TestProjectWideOpsCoverRegistry(t *testing.T) {
	raw, err := os.ReadFile("../specops/registry.json")
	if err != nil {
		t.Fatal(err)
	}
	var reg struct {
		Ops []struct {
			Name  string `json:"name"`
			Scope string `json:"scope"`
			Args  struct {
				Properties map[string]any `json:"properties"`
			} `json:"args"`
		} `json:"ops"`
	}
	if err := json.Unmarshal(raw, &reg); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, o := range reg.Ops {
		if o.Scope != "multi" {
			continue
		}
		_, hasProject := o.Args.Properties["project"]
		_, hasIssue := o.Args.Properties["issue"]
		if !hasProject && !hasIssue {
			continue
		}
		n++
		if !projectWideOps[o.Name] && !projectFileOps[o.Name] {
			t.Errorf("%s takes a project or an issue but multiNeededPaths does not hand it the project folder", o.Name)
		}
	}
	if n == 0 {
		t.Fatal("no multi op with a project argument: registry shape changed?")
	}
	all := []string{"p/project.md", "p/backlog.md", "p/notas/P-1 A.md", "p/sprints/S1.md", "outro/x.md"}
	got := multiNeededPaths("issue.list", json.RawMessage(`{"project":"p"}`), all)
	if len(got) != 4 {
		t.Fatalf("issue.list needs %v", got)
	}
	// issue.move finds the project above the issue, or above the card's board
	for _, args := range []string{`{"issue":"p/notas/P-1 A.md","to_lane":"X"}`, `{"card":{"id":"x"},"from":"p/sprints/S1.md"}`} {
		if got := multiNeededPaths("issue.move", json.RawMessage(args), all); len(got) != 4 {
			t.Fatalf("issue.move %s needs %v", args, got)
		}
	}
	// a project at the book root: the whole book
	root := []string{"project.md", "backlog.md", "notas/P-1 A.md", "outro/x.md"}
	if got := multiNeededPaths("issue.move", json.RawMessage(`{"issue":"notas/P-1 A.md"}`), root); len(got) != 4 {
		t.Fatalf("issue.move at the root needs %v", got)
	}
}

// The book's task_statuses reach the planners (book_settings) and the
// agenda index rebuilds when they change.
func TestOps_TaskStatusesFromBookSettings(t *testing.T) {
	f := newOpsFixture(t)
	settings := staticSettings{}
	f.svc.SetBookSettings(settings)
	n := f.note("Lista", "markdown", "- [ ] Revisar 📅 2026-12-04\n- [r] Testar 📅 2026-12-04\n")

	// default registry: [r] is an unknown (open) status, not in the registry
	r := f.ops(map[string]any{"ops": []any{op("task.setStatus", n.ID, map[string]any{"task": task("- [ ] Revisar 📅 2026-12-04", 0), "symbol": "r"})}})
	if r.status == 200 {
		t.Fatalf("unknown symbol accepted: %s", r.raw)
	}
	settings[f.vault.ID] = domain.BookSettings{TaskStatuses: []domain.TaskStatus{
		{Symbol: " ", Name: "Aberta", Type: "TODO", Next: "r"},
		{Symbol: "r", Name: "Em revisão", Type: "DONE", Next: " "},
		{Symbol: "x", Name: "Feita", Type: "DONE", Next: " "},
	}}
	r = f.ops(map[string]any{"ops": []any{op("task.setStatus", n.ID, map[string]any{"task": task("- [ ] Revisar 📅 2026-12-04", 0), "cycle": true})}})
	if r.status != 200 || !strings.HasPrefix(f.text(n.ID), "- [r] Revisar") {
		t.Fatalf("cycle with the book registry: %d %s %q", r.status, r.raw, f.text(n.ID))
	}
	// [r] is DONE in this book: the agenda files both tasks as done
	_, out := f.agenda(map[string]any{"from": "2026-12-01", "to": "2026-12-07", "done": true})
	if len(out.Items) != 2 || !out.Items[0].Done || !out.Items[1].Done {
		t.Fatalf("agenda with the book registry: %+v", out.Items)
	}
	settings[f.vault.ID] = domain.BookSettings{}
	_, out = f.agenda(map[string]any{"from": "2026-12-01", "to": "2026-12-07", "done": true})
	if len(out.Items) != 2 || out.Items[0].Done || out.Items[1].Done {
		t.Fatalf("agenda after reset: %+v", out.Items)
	}
}

func reJSON(in, out any) {
	raw, _ := json.Marshal(in)
	_ = json.Unmarshal(raw, out)
}
