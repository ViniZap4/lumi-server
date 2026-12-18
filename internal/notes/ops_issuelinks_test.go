package notes

// External links on issues through the executor (SPEC-PROJECTS §3.4,
// LUMI-345, registry 1.12.0): issue.link.add / issue.link.remove, their
// changesets and revert, the issue.list `links` column, the note.meta.set
// guard, capabilities, agents, and the URL rules end to end.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// opRefusal is the first failure of a response: the request's error, or
// the first op result's.
func opRefusal(r httpResp) (code, reason string) {
	e := r.body.Error
	if e == nil && len(r.body.Results) > 0 {
		e = r.body.Results[0].Error
	}
	if e == nil {
		return "", ""
	}
	reason, _ = e.Details["reason"].(string)
	return e.Code, reason
}

func diskLinks(f *opsFixture, n domain.Note) []string {
	f.t.Helper()
	front, _ := f.disk(n)
	return issueLinkItems(front)
}

func (f *v2Fixture) issue(key, title string) domain.Note {
	f.t.Helper()
	is := f.create(key, map[string]any{"title": title, "projects": []string{"Web"}})
	return f.notePath(is.Path)
}

const (
	prURL     = "https://forge.example/acme/app/pull/12"
	commitURL = "https://forge.example/acme/app/commit/0123456789abcdef0123456789abcdef01234567"
)

// Add, idempotent re-add, retitle, the issue.list column, remove, and the
// changeset revert restoring the list: one changeset per request.
func TestIssueLinks_AddRemoveRevertThroughOps(t *testing.T) {
	f := newV2Fixture(t)
	n := f.issue("c1", "Exportar PDF")

	r := f.run("a1", op("issue.link.add", n.ID, map[string]any{"url": "HTTPS://Forge.Example:443/acme/app/pull/12"}))
	if r.status != 200 || !r.body.Results[0].OK {
		t.Fatalf("add: %d %s", r.status, r.raw)
	}
	res := r.body.Results[0].Result.(map[string]any)
	link, _ := res["link"].(map[string]any)
	if res["outcome"] != "added" || link["kind"] != "pr" || link["url"] != prURL || link["label"] != "acme/app#12" {
		t.Fatalf("add result %v", res)
	}
	if got := diskLinks(f.opsFixture, n); fmt.Sprint(got) != fmt.Sprint([]string{prURL}) {
		t.Fatalf("disk after add: %v", got)
	}
	addCS := r.body.ChangesetID
	if addCS == "" {
		t.Fatal("no changeset for issue.link.add")
	}
	// The changeset's op list names the op and the issue, never the URL
	// (SPEC-OPS §10.6).
	cs, err := f.store.GetChangeset(context.Background(), addCS)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cs.Ops), `"issue.link.add"`) || strings.Contains(string(cs.Ops), "forge.example") {
		t.Fatalf("changeset ops %s", cs.Ops)
	}

	// The same link again (another form) writes nothing.
	r = f.run("a2", op("issue.link.add", n.ID, map[string]any{"url": prURL}))
	if res := r.body.Results[0].Result.(map[string]any); r.status != 200 || res["outcome"] != "unchanged" {
		t.Fatalf("re-add: %d %s", r.status, r.raw)
	}
	r = f.run("a3", op("issue.link.add", n.ID, map[string]any{"url": commitURL, "title": "Correção"}))
	if res := r.body.Results[0].Result.(map[string]any); r.status != 200 || res["outcome"] != "added" || res["count"] != 2.0 {
		t.Fatalf("second: %d %s", r.status, r.raw)
	}
	want := []string{prURL, "[Correção](" + commitURL + ")"}
	if got := diskLinks(f.opsFixture, n); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("disk: %v", got)
	}

	// issue.list carries the stored items (the Issues table's column).
	r = f.run("l1", op("issue.list", "", map[string]any{}))
	rows, _ := r.body.Results[0].Result.(map[string]any)["rows"].([]any)
	if len(rows) != 1 || fmt.Sprint(rows[0].(map[string]any)["links"]) != fmt.Sprint(want) {
		t.Fatalf("issue.list rows %v", rows)
	}
	// and so does the index sync (raw meta).
	r = f.run("l2", op("issue.list", "", map[string]any{"since": 0}))
	srows, _ := r.body.Results[0].Result.(map[string]any)["rows"].([]any)
	found := false
	for _, x := range srows {
		row := x.(map[string]any)
		if row["id"] == n.ID {
			meta, _ := row["meta"].(map[string]any)
			found = fmt.Sprint(meta["links"]) == fmt.Sprint(want)
		}
	}
	if !found {
		t.Fatalf("issue.list since rows %v", srows)
	}

	// Remove by an equivalent form; the last one unsets the key.
	r = f.run("r1", op("issue.link.remove", n.ID, map[string]any{"url": "https://FORGE.example/acme/app/pull/12"}))
	if res := r.body.Results[0].Result.(map[string]any); r.status != 200 || res["removed"] != 1.0 || res["count"] != 1.0 {
		t.Fatalf("remove: %d %s", r.status, r.raw)
	}
	r = f.run("r2", op("issue.link.remove", n.ID, map[string]any{"url": commitURL}))
	if r.status != 200 || r.body.ChangesetID == "" {
		t.Fatalf("remove last: %d %s", r.status, r.raw)
	}
	lastCS := r.body.ChangesetID
	front, _ := f.disk(n)
	if _, ok := front["links"]; ok {
		t.Fatalf("links not unset: %v", front["links"])
	}
	// A missing link is a no-op.
	r = f.run("r3", op("issue.link.remove", n.ID, map[string]any{"url": prURL}))
	if res := r.body.Results[0].Result.(map[string]any); r.status != 200 || res["removed"] != 0.0 {
		t.Fatalf("remove missing: %d %s", r.status, r.raw)
	}

	// Reverting the last removal restores the commit link.
	if r := f.revert(lastCS); r.status != 200 {
		t.Fatalf("revert remove: %d %s", r.status, r.raw)
	}
	if got := diskLinks(f.opsFixture, n); fmt.Sprint(got) != fmt.Sprint([]string{want[1]}) {
		t.Fatalf("after revert of remove: %v", got)
	}
}

// Every hostile URL is refused by the planner through POST /ops, with its
// reason; nothing is written, no changeset is kept, and the server never
// requests the URL (a reachable https listener counts every hit).
func TestIssueLinks_HostileURLRefusedEndToEnd(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	reachable := "https://localhost:" + port + "/runs/1"

	f := newV2Fixture(t)
	n := f.issue("c1", "Exportar PDF")
	cases := []struct {
		url, title, reason string
	}{
		{"http://forge.example/acme/app/pull/12", "", "url_scheme"},
		{"javascript:alert(1)", "", "url_scheme"},
		{"JavaScript:alert(document.cookie)//https://x", "", "url_scheme"},
		{"data:text/html;base64,PHNjcmlwdD4=", "", "url_scheme"},
		{"file:///etc/passwd", "", "url_scheme"},
		{"forge.example/acme/app", "", "url_malformed"},
		{"https://user:hunter2@forge.example/acme/app", "", "url_credentials"},
		{"https://forge.example/x?access_token=abc", "", "url_credentials"},
		{"https://bucket.example/o?X-Amz-Signature=abc&x=1", "", "url_credentials"},
		{"https://forge.example/x#token=abc", "", "url_credentials"},
		{"https://forge.example/x/lpk_abcdefghijklmnopqrstu", "", "url_credentials"},
		{"https://forge.example/a b", "", "url_malformed"},
		{"https://forge.example/<script>", "", "url_malformed"},
		{"https://forge.example/%zz", "", "url_malformed"},
		{"https://forge_example.com/x", "", "url_malformed"},
		{"https://forge.example/" + strings.Repeat("a", 1100), "", "url_too_long"},
		{"https://forge.example/x", "bad\u0007title", "title_invalid"},
		{"https://forge.example/x", "a b", "title_invalid"},
	}
	for i, tc := range cases {
		args := map[string]any{"url": tc.url}
		if tc.title != "" {
			args["title"] = tc.title
		}
		r := f.run(fmt.Sprintf("h%d", i), op("issue.link.add", n.ID, args))
		code, reason := opRefusal(r)
		if r.status == 200 && r.body.Results[0].OK {
			t.Errorf("%q accepted: %s", tc.url, r.raw)
			continue
		}
		if code != "invalid_args" {
			t.Errorf("%q: code %q (%d %s)", tc.url, code, r.status, r.raw)
		}
		// the registry schema (length) may refuse before the planner
		if reason != tc.reason && !(tc.reason == "url_too_long" && reason == "") {
			t.Errorf("%q: reason %q, want %q", tc.url, reason, tc.reason)
		}
		if r.body.ChangesetID != "" {
			t.Errorf("%q: a refused op kept changeset %s", tc.url, r.body.ChangesetID)
		}
	}
	if got := diskLinks(f.opsFixture, n); len(got) != 0 {
		t.Fatalf("a hostile URL reached the file: %v", got)
	}
	// A valid, reachable link is stored and never fetched.
	if r := f.run("ok", op("issue.link.add", n.ID, map[string]any{"url": reachable})); r.status != 200 || !r.body.Results[0].OK {
		t.Fatalf("reachable: %d %s", r.status, r.raw)
	}
	f.run("ok-l", op("issue.list", "", map[string]any{}))
	if hits.Load() != 0 {
		t.Fatalf("the server fetched an issue link (%d requests)", hits.Load())
	}
}

// note.meta.set cannot set `links` on an issue (reason issue_links_op),
// may unset it, and leaves `links` an ordinary property elsewhere.
func TestIssueLinks_MetaSetRefusesLinksOnIssue(t *testing.T) {
	f := newV2Fixture(t)
	n := f.issue("c1", "Exportar PDF")
	r := f.run("m1", op("note.meta.set", n.ID, map[string]any{"set": map[string]any{"links": []string{"javascript:alert(1)"}}}))
	if code, reason := opRefusal(r); code != "invalid_args" || reason != "issue_links_op" {
		t.Fatalf("set on issue: %d %s", r.status, r.raw)
	}
	// becoming an issue in the same patch is refused too
	plain := f.note("Leitura", "markdown", "# Leitura\n")
	r = f.run("m2", op("note.meta.set", plain.ID, map[string]any{"set": map[string]any{"lumi": "issue", "links": []string{"https://x.example/"}}}))
	if code, reason := opRefusal(r); code != "invalid_args" || reason != "issue_links_op" {
		t.Fatalf("set with lumi: issue: %d %s", r.status, r.raw)
	}
	// a plain note keeps `links` as a user property
	r = f.run("m3", op("note.meta.set", plain.ID, map[string]any{"set": map[string]any{"links": []string{"qualquer coisa"}}}))
	if r.status != 200 || !r.body.Results[0].OK {
		t.Fatalf("plain note: %d %s", r.status, r.raw)
	}
	// unsetting on an issue is allowed
	f.run("m4", op("issue.link.add", n.ID, map[string]any{"url": prURL}))
	r = f.run("m5", op("note.meta.set", n.ID, map[string]any{"unset": []string{"links"}}))
	if r.status != 200 || !r.body.Results[0].OK || len(diskLinks(f.opsFixture, n)) != 0 {
		t.Fatalf("unset on issue: %d %s", r.status, r.raw)
	}
	// the ops refuse a note that is not an issue
	r = f.run("m6", op("issue.link.add", plain.ID, map[string]any{"url": prURL}))
	if code, reason := opRefusal(r); code != "invalid_args" || reason != "not_issue" {
		t.Fatalf("not an issue: %d %s", r.status, r.raw)
	}
}

// The ops need note.edit: a Viewer and a mirror are refused before
// planning.
func TestIssueLinks_Capabilities(t *testing.T) {
	f := newV2Fixture(t)
	n := f.issue("c1", "Exportar PDF")
	f.res.set(f.user, domain.Role{Name: "Viewer", Capabilities: domain.SeedRoles()["Viewer"]})
	for i, name := range []string{"issue.link.add", "issue.link.remove"} {
		r := f.run(fmt.Sprintf("v%d", i), op(name, n.ID, map[string]any{"url": prURL}))
		if r.status != http.StatusForbidden || errCode(r) != "forbidden" || r.body.Error.Details["capability"] != "note.edit" {
			t.Errorf("viewer %s: %d %s", name, r.status, r.raw)
		}
	}
	f.res.set(f.user, domain.Role{Name: "Admin", Capabilities: domain.SeedRoles()["Admin"], MirrorReadOnly: true})
	if r := f.run("mr", op("issue.link.add", n.ID, map[string]any{"url": prURL})); errCode(r) != "mirror_read_only" {
		t.Errorf("mirror: %d %s", r.status, r.raw)
	}
	if got := diskLinks(f.opsFixture, n); len(got) != 0 {
		t.Fatalf("refused writes reached the file: %v", got)
	}
}

// An lpk_ token with the write scope attaches links (origin ai:mcp, a
// changeset of its own); the URL rules hold for it too; a read scope or
// a read-only policy cannot; a tainted run waits for a person and the
// confirmation says the request adds a remote URL.
func TestIssueLinks_AgentToken(t *testing.T) {
	f := newV2AgentFixture(t)
	r := f.ops(map[string]any{"idempotency_key": "c1", "ops": []any{op("issue.create", "", map[string]any{"title": "Exportar PDF", "projects": []string{"Web"}})}})
	if r.status != 200 {
		t.Fatalf("create: %d %s", r.status, r.raw)
	}
	p, _ := r.body.Results[0].Result.(map[string]any)["path"].(string)
	n := f.notePath(p)
	add := map[string]any{"ops": []any{op("issue.link.add", n.ID, map[string]any{"url": prURL})}}

	r = f.agentOps("write", "r1", add)
	if r.status != 200 || !r.body.Results[0].OK {
		t.Fatalf("agent add: %d %s", r.status, r.raw)
	}
	cs, err := f.store.GetChangeset(context.Background(), r.body.ChangesetID)
	if err != nil || cs.Origin != "ai:mcp" || cs.AgentTokenID == nil || *cs.AgentTokenID != f.tokens["write"].ID {
		t.Fatalf("agent changeset: %+v %v", cs, err)
	}
	if ev := f.feed.last(); ev == nil || fmt.Sprint(ev["ops"]) != "[issue.link.add]" {
		t.Fatalf("ai.changeset: %v", ev)
	}
	// hostile URLs are refused for agents as for people
	for i, u := range []string{"http://forge.example/x", "https://forge.example/x?private_token=abc", "https://forge.example/x/lps_abcdefghijklmnopqrst"} {
		r = f.agentOps("write", fmt.Sprintf("r-h%d", i), map[string]any{"ops": []any{op("issue.link.add", n.ID, map[string]any{"url": u})}})
		if code, _ := opRefusal(r); code != "invalid_args" {
			t.Errorf("agent %q: %d %s", u, r.status, r.raw)
		}
	}
	// read scope: token_scope
	if r := f.agentOps("read", "r1", add); r.status != http.StatusForbidden || r.body.Error.Details["reason"] != "token_scope" {
		t.Fatalf("read scope: %d %s", r.status, r.raw)
	}
	// tainted: a person confirms, and the URL is flagged
	f.taint["r-t"] = true
	r = f.agentOps("write", "r-t", map[string]any{"ops": []any{op("issue.link.add", n.ID, map[string]any{"url": commitURL})}})
	if r.status != http.StatusConflict || errCode(r) != "needs_confirmation" || r.body.Error.Details["adds_remote_urls"] != true {
		t.Fatalf("tainted: %d %s", r.status, r.raw)
	}
	// ai_policy read: writes refused
	f.layer.policy = domain.AIPolicyRead
	if r := f.agentOps("write", "r1", add); r.status != http.StatusForbidden || errCode(r) != "ai_policy_read_only" {
		t.Fatalf("read policy: %d %s", r.status, r.raw)
	}
	if got := diskLinks(f.opsFixture, n); fmt.Sprint(got) != fmt.Sprint([]string{prURL}) {
		t.Fatalf("disk: %v", got)
	}
}
