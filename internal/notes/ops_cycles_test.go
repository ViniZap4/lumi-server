package notes

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// cyclesFixture is a model-2 book with one visible project and cycle, a
// cycle under the restricted folder RH/, and issues on both sides. The
// outsider sees nothing under RH/; the fixture's own user is unrestricted.
func cyclesFixture(t *testing.T) (*opsFixture, uuid.UUID) {
	t.Helper()
	f := newOpsFixture(t)
	f.res.set(f.user, domain.Role{Name: "Admin", Capabilities: domain.SeedRoles()["Admin"]})
	outsider := uuid.New()
	f.res.set(outsider, domain.Role{Name: "Editor", Capabilities: domain.SeedRoles()["Editor"]})
	settings := newMemSettings()
	settings.put(f.vault.ID, domain.BookSettings{
		Projects: &domain.ProjectsSettings{Model: 2},
		Issues:   &domain.IssuesSettings{Prefix: "W", Seq: 100},
	})
	f.svc.SetBookSettings(settings)
	noon := time.Date(2026, 5, 8, 15, 0, 0, 0, time.UTC)
	f.svc.now = func() time.Time { return noon }

	f.put("Projetos/Web.md", "# Web\n", map[string]any{"lumi": "project", "title": "Web"}, "")
	f.put("C/S1.md", "# S1\n", map[string]any{"lumi": "cycle", "title": "S1", "start": "2026-05-01", "end": "2026-05-14", "status": "active"}, "")
	f.put("RH/S2.md", "# S2\n", map[string]any{"lumi": "cycle", "title": "S2", "start": "2026-05-15", "end": "2026-05-28", "status": "planned"}, "")
	issue := func(p, key, cycle string, est float64) {
		f.put(p, "# x\n", map[string]any{"lumi": "issue", "key": key, "title": key, "type": "task", "status": "todo",
			"projects": []any{"Projetos/Web.md"}, "cycle": cycle, "est": est}, "")
	}
	issue("I/W-1.md", "W-1", "C/S1.md", 3)
	issue("RH/W-2.md", "W-2", "C/S1.md", 40) // hidden from the outsider, planned in a visible cycle

	rule := &folders.Rule{ID: uuid.New(), VaultID: f.vault.ID, Prefix: "RH/", PrefixFold: folders.Fold("RH/")}
	f.views = map[uuid.UUID]*folders.View{
		outsider: folders.Compile(f.vault.ID, folders.Subject{User: outsider}, true, true, []*folders.Rule{rule}),
	}
	return f, outsider
}

func (f *opsFixture) readOp(user uuid.UUID, name string, args map[string]any) (map[string]any, string) {
	f.t.Helper()
	r := f.do("POST", "/api/vaults/"+f.vault.ID.String()+"/ops", map[string]any{"ops": []any{op(name, "", args)}},
		map[string]string{"X-Test-User": user.String()})
	if len(r.body.Results) != 1 {
		f.t.Fatalf("%s: %d %s", name, r.status, r.raw)
	}
	res := r.body.Results[0]
	if !res.OK {
		code := ""
		if res.Error != nil {
			code = res.Error.Code
		}
		return nil, code
	}
	b, _ := json.Marshal(res.Result)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m, ""
}

// cycle.summary over the caller's visible notes (registry 1.13.0 notes,
// SPEC-NAVEGACAO-PROJETOS §6.1): an issue under a restricted folder never
// counts for an outsider, and a restricted cycle is not listed, so total
// and max_points follow the caller's view.
func TestCycleSummary_RestrictedIssuesNeverCount(t *testing.T) {
	f, outsider := cyclesFixture(t)
	in, code := f.readOp(f.user, "cycle.summary", map[string]any{"project": "Projetos/Web.md"})
	if code != "" {
		t.Fatalf("insider: %s", code)
	}
	out, code := f.readOp(outsider, "cycle.summary", map[string]any{"project": "Projetos/Web.md"})
	if code != "" {
		t.Fatalf("outsider: %s", code)
	}
	if in["total"] != float64(2) || out["total"] != float64(1) {
		t.Fatalf("total: insider %v outsider %v (a restricted cycle is not listed)", in["total"], out["total"])
	}
	first := func(m map[string]any) map[string]any { return m["cycles"].([]any)[0].(map[string]any) }
	if p := first(in)["planned"]; p != float64(43) {
		t.Errorf("insider S1 planned %v, want 43", p)
	}
	if p := first(out)["planned"]; p != float64(3) {
		t.Errorf("outsider S1 planned %v, want 3 (the hidden issue never counts)", p)
	}
	if out["max_points"] != float64(3) {
		t.Errorf("outsider max_points %v, want 3", out["max_points"])
	}
	raw, _ := json.Marshal(out)
	for _, leak := range []string{"RH/", "W-2", "S2"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("outsider summary names %q: %s", leak, raw)
		}
	}
}

// cycle.report on a cycle under a restricted folder is not_found for an
// outsider (the same answer as a missing cycle), and a visible cycle's
// report counts only visible issues.
func TestCycleReport_RestrictedCycleNotFound(t *testing.T) {
	f, outsider := cyclesFixture(t)
	if _, code := f.readOp(outsider, "cycle.report", map[string]any{"cycle": "RH/S2.md", "project": "all"}); code != "not_found" {
		t.Fatalf("hidden cycle: %q, want not_found", code)
	}
	if _, code := f.readOp(outsider, "cycle.report", map[string]any{"cycle": "C/Nope.md", "project": "all"}); code != "not_found" {
		t.Fatalf("missing cycle: %q, want not_found", code)
	}
	if _, code := f.readOp(f.user, "cycle.report", map[string]any{"cycle": "RH/S2.md", "project": "all"}); code != "" {
		t.Fatalf("insider hidden cycle: %q", code)
	}
	r, code := f.readOp(outsider, "cycle.report", map[string]any{"cycle": "C/S1.md", "project": "all"})
	if code != "" {
		t.Fatalf("outsider report: %s", code)
	}
	pts := r["points"].(map[string]any)
	if pts["planned"] != float64(3) {
		t.Errorf("outsider planned %v, want 3", pts["planned"])
	}
	if by := r["by_assignee"].([]any); len(by) != 1 || by[0].(map[string]any)["planned"] != float64(3) {
		t.Errorf("by_assignee %v", by)
	}
}

// cycle.plan v2 refuses a closed cycle; cycle.close v2 records `carried`
// on the issues it moves out (through the executor, with the vectors'
// details.reason).
func TestCyclePlan_RefusesClosedCycle(t *testing.T) {
	f, _ := cyclesFixture(t)
	f.put("C/S0.md", "# S0\n", map[string]any{"lumi": "cycle", "title": "S0", "start": "2026-04-01", "end": "2026-04-14", "status": "closed"}, "")
	r := f.ops(map[string]any{"ops": []any{op("cycle.plan", "", map[string]any{"cycle": "C/S0.md", "issues": []any{"W-1"}})}})
	if len(r.body.Results) != 1 || r.body.Results[0].Error == nil || r.body.Results[0].Error.Code != "invalid_args" ||
		r.body.Results[0].Error.Details["reason"] != "cycle_closed" {
		t.Fatalf("plan into closed: %d %s", r.status, r.raw)
	}
}

// cycle.close over a cycle with an issue the caller sees but cannot write
// (read level on a restricted folder) is refused whole before any write:
// the cycle stays open and no issue is carried (no partial close).
func TestCycleClose_ReadOnlyIssueRefusedWhole(t *testing.T) {
	f, _ := cyclesFixture(t)
	reader := uuid.New()
	f.res.set(reader, domain.Role{Name: "Editor", Capabilities: domain.SeedRoles()["Editor"]})
	f.put("RO/W-3.md", "# x\n", map[string]any{"lumi": "issue", "key": "W-3", "title": "W-3", "type": "task", "status": "todo",
		"projects": []any{"Projetos/Web.md"}, "cycle": "C/S1.md", "est": 1}, "")
	uid := reader
	ro := &folders.Rule{ID: uuid.New(), VaultID: f.vault.ID, Prefix: "RO/", PrefixFold: folders.Fold("RO/"),
		ACL: []folders.ACL{{SubjectKind: folders.SubjectUser, SubjectID: &uid, Level: folders.Read}}}
	rh := &folders.Rule{ID: uuid.New(), VaultID: f.vault.ID, Prefix: "RH/", PrefixFold: folders.Fold("RH/"),
		ACL: []folders.ACL{{SubjectKind: folders.SubjectUser, SubjectID: &uid, Level: folders.Write}}}
	f.views[reader] = folders.Compile(f.vault.ID, folders.Subject{User: reader}, true, true, []*folders.Rule{ro, rh})

	r := f.do("POST", "/api/vaults/"+f.vault.ID.String()+"/ops",
		map[string]any{"ops": []any{op("cycle.close", "", map[string]any{"cycle": "C/S1.md", "carry": "backlog"})}},
		map[string]string{"X-Test-User": reader.String()})
	if len(r.body.Results) != 1 || r.body.Results[0].Error == nil || r.body.Results[0].Error.Code != "folder_denied" {
		t.Fatalf("close over a read-only issue: %d %s", r.status, r.raw)
	}
	if d := r.body.Results[0].Error.Details; d["applied_steps"] != float64(0) {
		t.Fatalf("applied steps %v, want 0", d["applied_steps"])
	}
	cycle, _ := f.disk(f.notePath("C/S1.md"))
	if cycle["status"] != "active" {
		t.Fatalf("the cycle was closed anyway: %v", cycle["status"])
	}
	w1, _ := f.disk(f.notePath("I/W-1.md"))
	if w1["cycle"] != "C/S1.md" || w1["carried"] != nil {
		t.Fatalf("an issue was carried anyway: %v %v", w1["cycle"], w1["carried"])
	}
}
