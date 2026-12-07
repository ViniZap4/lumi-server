package notes

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// v2Fixture is an executor fixture on a projects.model 2 book with two
// projects (Web, Server), signed in as an Admin named vinizap.
type v2Fixture struct {
	*opsFixture
	settings *memSettings
}

func newV2Fixture(t testing.TB) *v2Fixture {
	t.Helper()
	f := newOpsFixture(t)
	f.res.set(f.user, domain.Role{Name: "Admin", Capabilities: domain.SeedRoles()["Admin"]})
	st := newMemSettings()
	st.put(f.vault.ID, domain.BookSettings{
		Projects: &domain.ProjectsSettings{Model: 2},
		Issues:   &domain.IssuesSettings{Prefix: "LUMI"},
	})
	f.svc.SetBookSettings(st)
	f.put("Projetos/Web.md", "# Web\n", map[string]any{"lumi": "project", "title": "Web", "status": "active"}, "")
	f.put("Projetos/Server.md", "# Server\n", map[string]any{"lumi": "project", "title": "Server", "status": "active"}, "")
	return &v2Fixture{opsFixture: f, settings: st}
}

func (f *v2Fixture) run(key string, calls ...any) httpResp {
	f.t.Helper()
	return f.ops(map[string]any{"idempotency_key": key, "ops": calls})
}

type createdIssue struct {
	Path, Key, Rank string
	Seq             int
}

func (f *v2Fixture) create(key string, args map[string]any) createdIssue {
	f.t.Helper()
	r := f.run(key, op("issue.create", "", args))
	if r.status != 200 {
		f.t.Fatalf("issue.create %v: %d %s", args, r.status, r.raw)
	}
	var out createdIssue
	reJSON(r.body.Results[0].Result, &out)
	return out
}

type listedIssue struct {
	Path, Key, Rank, Status, Title string
}

func (f *v2Fixture) list(args map[string]any) (rows []listedIssue, next any) {
	f.t.Helper()
	r := f.ops(map[string]any{"ops": []any{op("issue.list", "", args)}})
	if r.status != 200 {
		f.t.Fatalf("issue.list: %d %s", r.status, r.raw)
	}
	var res struct {
		Rows  []listedIssue
		Total int
		Next  any
	}
	reJSON(r.body.Results[0].Result, &res)
	return res.Rows, res.Next
}

func keysOf(rows []listedIssue) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.Key
	}
	return out
}

// Two peers creating issues at the same moment always get distinct keys:
// the key lock and issues.seq (SPEC-PROJECTS-V2 §3.1, §7).
func TestProjects2_ConcurrentCreateKeysAreUnique(t *testing.T) {
	f := newV2Fixture(t)
	const n = 12
	keys := make([]string, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := f.run(fmt.Sprintf("c-%d", i), op("issue.create", "", map[string]any{"title": fmt.Sprintf("Item %d", i), "projects": []string{"Web"}}))
			if r.status != 200 {
				t.Errorf("create %d: %d %s", i, r.status, r.raw)
				return
			}
			var out createdIssue
			reJSON(r.body.Results[0].Result, &out)
			keys[i] = out.Key
		}(i)
	}
	wg.Wait()
	seen := map[string]bool{}
	for _, k := range keys {
		if k == "" || seen[k] {
			t.Fatalf("keys not unique: %v", keys)
		}
		seen[k] = true
	}
	for i := 1; i <= n; i++ {
		if !seen[fmt.Sprintf("LUMI-%d", i)] {
			t.Fatalf("keys %v are not LUMI-1..LUMI-%d", keys, n)
		}
	}
	if b, _ := f.settings.BookSettings(context.Background(), f.vault.ID); b.Issues.Seq != n {
		t.Fatalf("issues.seq = %d, want %d", b.Issues.Seq, n)
	}
	// every key is also unique on disk and in the index
	rows, _ := f.list(map[string]any{"query": "status:all", "limit": 100})
	if len(rows) != n {
		t.Fatalf("%d rows listed", len(rows))
	}
}

// Deleting the newest issue never makes its key come back.
func TestProjects2_KeyNeverRecycled(t *testing.T) {
	f := newV2Fixture(t)
	f.create("k1", map[string]any{"title": "Um", "projects": []string{"Web"}})
	b := f.create("k2", map[string]any{"title": "Dois", "projects": []string{"Web"}})
	if b.Key != "LUMI-2" {
		t.Fatalf("key %s", b.Key)
	}
	n, err := f.svc.notes.GetByPath(context.Background(), f.vault.ID, b.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Delete(context.Background(), f.vault.ID, n.ID, f.user, "", ""); err != nil {
		t.Fatal(err)
	}
	if c := f.create("k3", map[string]any{"title": "Tres", "projects": []string{"Web"}}); c.Key != "LUMI-3" {
		t.Fatalf("a deleted key came back: %s", c.Key)
	}
}

// Ranks: new issues land at the end, issue.move places by anchors read
// from the current order, concurrent moves of different issues all land.
func TestProjects2_RankOrderAndMoves(t *testing.T) {
	f := newV2Fixture(t)
	a := f.create("r1", map[string]any{"title": "A", "projects": []string{"Web"}})
	b := f.create("r2", map[string]any{"title": "B", "projects": []string{"Web"}})
	c := f.create("r3", map[string]any{"title": "C", "projects": []string{"Web"}})
	if !(a.Rank < b.Rank && b.Rank < c.Rank) {
		t.Fatalf("ranks %q %q %q", a.Rank, b.Rank, c.Rank)
	}
	if r := f.run("m1", op("issue.move", "", map[string]any{"issue": c.Key, "before": a.Key})); r.status != 200 {
		t.Fatalf("move: %d %s", r.status, r.raw)
	}
	rows, _ := f.list(map[string]any{"query": "status:all"})
	if got := strings.Join(keysOf(rows), ","); got != "LUMI-3,LUMI-1,LUMI-2" {
		t.Fatalf("order %s", got)
	}
	// moving next to an anchor that moved since: stale_address with fresh rows
	if r := f.run("m2", op("issue.move", "", map[string]any{"issue": b.Key, "before": c.Key, "after": a.Key})); r.status != 409 {
		t.Fatalf("anchors out of order: %d %s", r.status, r.raw)
	}
	// concurrent moves of different issues
	d := f.create("r4", map[string]any{"title": "D", "projects": []string{"Web"}})
	e := f.create("r5", map[string]any{"title": "E", "projects": []string{"Web"}})
	var wg sync.WaitGroup
	for i, mv := range []map[string]any{
		{"issue": d.Key, "status": "doing"},
		{"issue": e.Key, "status": "todo", "before": c.Key},
	} {
		wg.Add(1)
		go func(i int, mv map[string]any) {
			defer wg.Done()
			if r := f.run(fmt.Sprintf("cm-%d", i), op("issue.move", "", mv)); r.status != 200 {
				t.Errorf("move %d: %d %s", i, r.status, r.raw)
			}
		}(i, mv)
	}
	wg.Wait()
	rows, _ = f.list(map[string]any{"query": "status:all"})
	if len(rows) != 5 || rows[0].Key != e.Key {
		t.Fatalf("after concurrent moves: %v", keysOf(rows))
	}
}

// issue.list pages with a cursor: every row once, in rank order.
func TestProjects2_ListCursor(t *testing.T) {
	f := newV2Fixture(t)
	for i := 0; i < 25; i++ {
		f.create(fmt.Sprintf("p%d", i), map[string]any{"title": fmt.Sprintf("Item %02d", i), "projects": []string{"Web"}})
	}
	var all []string
	var cursor any
	pages := 0
	for {
		args := map[string]any{"query": "status:all", "limit": 10}
		if cursor != nil {
			args["cursor"] = cursor
		}
		rows, next := f.list(args)
		for _, r := range rows {
			all = append(all, r.Key)
		}
		pages++
		if next == nil || next == "" || next == float64(0) {
			break
		}
		cursor = next
		if pages > 5 {
			t.Fatal("cursor never ends")
		}
	}
	if pages != 3 || len(all) != 25 {
		t.Fatalf("%d pages, %d rows", pages, len(all))
	}
	for i, k := range all {
		if k != fmt.Sprintf("LUMI-%d", i+1) {
			t.Fatalf("row %d is %s (rank order is creation order here): %v", i, k, all)
		}
	}
}

// v1 ops and arguments on a model-2 book are refused with unsupported_model
// (409), and the other way round, before anything is read or written.
func TestProjects2_UnsupportedModel(t *testing.T) {
	f := newV2Fixture(t)
	issue := f.create("u1", map[string]any{"title": "A", "projects": []string{"Web"}})
	for _, c := range []struct {
		name string
		call map[string]any
	}{
		{"milestone.create", op("milestone.create", "", map[string]any{"project": "proj", "name": "v1"})},
		{"epic.create", op("epic.create", "", map[string]any{"project": "proj", "name": "E"})},
		{"sprint.create", op("sprint.create", "", map[string]any{"project": "proj"})},
		{"sprint.close", op("sprint.close", "", map[string]any{"sprint": "x"})},
		{"board arg", op("issue.create", "", map[string]any{"title": "x", "projects": []string{"Web"}, "board": "b.md"})},
		{"v1 field", op("issue.set", "", map[string]any{"issue": issue.Key, "field": "epic", "value": "x"})},
		{"migrate on model 2", op("project.migrate", "", map[string]any{})},
	} {
		r := f.run("um-"+strings.ReplaceAll(c.name, " ", "-"), c.call)
		if r.status != http.StatusConflict || len(r.body.Results) != 1 || r.body.Results[0].Error == nil || r.body.Results[0].Error.Code != "unsupported_model" {
			t.Errorf("%s: %d %s", c.name, r.status, r.raw)
		}
	}
	// the single-note v1 op too
	m := f.note("Sprint", "board", "## A fazer\n")
	if r := f.run("um-status", op("sprint.status", m.ID, map[string]any{})); r.status != http.StatusConflict || r.body.Results[0].Error.Code != "unsupported_model" {
		t.Errorf("sprint.status: %d %s", r.status, r.raw)
	}
	// a model-1 book refuses the v2-only ops
	f.settings.put(f.vault.ID, domain.BookSettings{})
	for _, c := range []map[string]any{
		op("cycle.create", "", map[string]any{"title": "x", "start": "2026-12-01", "end": "2026-12-02"}),
		op("issue.rerank", "", map[string]any{}),
		op("release.create", "", map[string]any{"title": "x"}),
	} {
		if r := f.run("um1-"+c["op"].(string), c); r.status != http.StatusConflict || r.body.Results[0].Error.Code != "unsupported_model" {
			t.Errorf("model 1 %v: %d %s", c["op"], r.status, r.raw)
		}
	}
}

// A federated follower refuses the ops that mint keys; the home server owns
// the counter.
func TestProjects2_FollowerRefusesKeyOps(t *testing.T) {
	f := newV2Fixture(t)
	f.svc.SetFollowerCheck(func(context.Context, uuid.UUID) bool { return true })
	r := f.run("f1", op("issue.create", "", map[string]any{"title": "A", "projects": []string{"Web"}}))
	if r.status != http.StatusForbidden || r.body.Results[0].Error.Code != "forbidden" {
		t.Fatalf("follower create: %d %s", r.status, r.raw)
	}
	// reads and plain edits still work
	if r := f.run("f2", op("issue.list", "", map[string]any{})); r.status != 200 {
		t.Fatalf("follower list: %d %s", r.status, r.raw)
	}
}

// The index follows external edits: a hand edit of the file (any writer
// that bumps the note's change_seq) shows in the next read.
func TestProjects2_IndexSeesExternalEdits(t *testing.T) {
	f := newV2Fixture(t)
	a := f.create("e1", map[string]any{"title": "Antes", "projects": []string{"Web"}})
	n, err := f.svc.notes.GetByPath(context.Background(), f.vault.ID, a.Path)
	if err != nil {
		t.Fatal(err)
	}
	front, body := f.disk(n)
	front["title"], front["status"] = "Depois", "doing"
	if err := f.fsm.WriteNote(f.vault.Slug, n.Path, front, []byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.upsertMeta(context.Background(), n); err != nil {
		t.Fatal(err)
	}
	rows, _ := f.list(map[string]any{"query": "status:all"})
	if len(rows) != 1 || rows[0].Title != "Depois" || rows[0].Status != "doing" {
		t.Fatalf("stale index: %+v", rows)
	}
	// a deleted note leaves the index
	if err := f.svc.Delete(context.Background(), f.vault.ID, n.ID, f.user, "", ""); err != nil {
		t.Fatal(err)
	}
	if rows, _ := f.list(map[string]any{"query": "status:all"}); len(rows) != 0 {
		t.Fatalf("deleted issue still listed: %+v", rows)
	}
}

// Roles: Viewers read, Editors write issues, only vault.manage runs the
// ops that change the book's model or the meaning of a registry.
func TestProjects2_CapabilityMatrix(t *testing.T) {
	f := newV2Fixture(t)
	f.create("cap0", map[string]any{"title": "A", "projects": []string{"Web"}})
	role := func(name string) {
		f.res.set(f.user, domain.Role{Name: name, Capabilities: domain.SeedRoles()[name]})
	}
	calls := map[string]map[string]any{
		"list":    op("issue.list", "", map[string]any{}),
		"create":  op("issue.create", "", map[string]any{"title": "B", "projects": []string{"Web"}}),
		"set":     op("issue.set", "", map[string]any{"issue": "LUMI-1", "field": "priority", "value": "p1"}),
		"cycle":   op("cycle.create", "", map[string]any{"title": "S1", "start": "2026-12-01", "end": "2026-12-07"}),
		"remap":   op("issue.remap", "", map[string]any{"field": "status", "from": "backlog", "to": "todo"}),
		"migrate": op("project.migrate", "", map[string]any{"dry_run": true}),
	}
	want := map[string]map[string]int{
		"Viewer": {"list": 200, "create": 403, "set": 403, "cycle": 403, "remap": 403, "migrate": 403},
		"Editor": {"list": 200, "create": 200, "set": 200, "cycle": 200, "remap": 403},
		"Admin":  {"list": 200, "create": 200, "set": 200, "cycle": 200, "remap": 200},
	}
	for _, rn := range []string{"Viewer", "Editor", "Admin"} {
		role(rn)
		for name, call := range calls {
			w, ok := want[rn][name]
			if !ok {
				continue
			}
			if name == "cycle" {
				call = op("cycle.create", "", map[string]any{"title": "S-" + rn, "start": "2026-12-01", "end": "2026-12-07"})
			}
			r := f.run(fmt.Sprintf("cap-%s-%s", rn, name), call)
			if r.status != w {
				t.Errorf("%s %s: %d, want %d: %s", rn, name, r.status, w, r.raw)
			}
		}
	}
	// a model-1 book's migrate: a Viewer and an Editor are refused too
	f.settings.put(f.vault.ID, domain.BookSettings{})
	for _, rn := range []string{"Viewer", "Editor"} {
		role(rn)
		if r := f.run("capm-"+rn, calls["migrate"]); r.status != 403 {
			t.Errorf("%s migrate: %d %s", rn, r.status, r.raw)
		}
	}
	role("Admin")
	if r := f.run("capm-admin", calls["migrate"]); r.status != 200 {
		t.Errorf("Admin migrate dry run: %d %s", r.status, r.raw)
	}
}

// ---- agents ------------------------------------------------------------------------

func newV2AgentFixture(t *testing.T) *agentOpsFixture {
	t.Helper()
	f := newAgentOpsFixture(t, domain.AIPolicyAllowed)
	st := newMemSettings()
	st.put(f.vault.ID, domain.BookSettings{Projects: &domain.ProjectsSettings{Model: 2}, Issues: &domain.IssuesSettings{Prefix: "LUMI"}})
	f.svc.SetBookSettings(st)
	f.put("Projetos/Web.md", "# Web\n", map[string]any{"lumi": "project", "title": "Web", "status": "active"}, "")
	return f
}

// An lpk_ token never reaches project.migrate or issue.remap (they need
// vault.manage, which is in the agent hard floor), whatever its scope.
func TestProjects2_AgentsRefusedForMigrateAndRemap(t *testing.T) {
	f := newV2AgentFixture(t)
	for _, call := range []map[string]any{
		op("project.migrate", "", map[string]any{"dry_run": true}),
		op("project.migrate", "", map[string]any{"finish": true}),
		op("issue.remap", "", map[string]any{"field": "status", "from": "backlog", "to": "todo"}),
	} {
		r := f.agentOps("destr", "r1", map[string]any{"ops": []any{call}})
		if r.status != http.StatusForbidden || errCode(r) != "agent_forbidden" {
			t.Errorf("%v: %d %s", call["op"], r.status, r.raw)
		}
	}
}

// Agents create and edit issues, but destructive project ops wait for a
// person, and so does a run that reaches more than 20 distinct notes
// cumulatively (splitting the work into small requests does not avoid it).
func TestProjects2_AgentConfirmationRules(t *testing.T) {
	f := newV2AgentFixture(t)
	create := func(run string, i int) httpResp {
		return f.agentOps("write", run, map[string]any{"ops": []any{
			op("issue.create", "", map[string]any{"title": fmt.Sprintf("Item %d", i), "projects": []string{"Web"}}),
		}})
	}
	// 20 creates in one run go through; the 21st is a bulk write
	for i := 1; i <= 20; i++ {
		if r := create("bulk", i); r.status != 200 {
			t.Fatalf("create %d: %d %s", i, r.status, r.raw)
		}
	}
	r := create("bulk", 21)
	if r.status != http.StatusConflict || errCode(r) != "needs_confirmation" || fmt.Sprint(r.body.Error.Details["reasons"]) != "[bulk]" {
		t.Fatalf("21st note of the run: %d %s", r.status, r.raw)
	}
	// another run starts again from zero
	if r := create("other", 1); r.status != 200 {
		t.Fatalf("new run: %d %s", r.status, r.raw)
	}
	// destructive project ops need a person even for one note
	for _, call := range []map[string]any{
		op("issue.rerank", "", map[string]any{}),
		op("issue.relink", "", map[string]any{}),
		op("cycle.close", "", map[string]any{"cycle": "x"}),
	} {
		r := f.agentOps("destr", "fresh", map[string]any{"ops": []any{call}})
		if r.status != http.StatusConflict || errCode(r) != "needs_confirmation" {
			t.Errorf("%v: %d %s", call["op"], r.status, r.raw)
		}
	}
}
