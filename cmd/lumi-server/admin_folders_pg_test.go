package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

// LUMI-351: the admin API's restricted-folder rule writes
// (docs/SPEC-ENTERPRISE.md §8.2, §8.9, §15.1, §15.2) on Postgres, through
// the same *folders.Handlers the public routes use.

type adminFolderEnv struct {
	*entEnv
	app   *fiber.App
	lpa   string // Bearer lpa_…
	lps   string // Bearer lps_… (owner, a server admin), stepped up
	fresh string // another lps_ session of owner, never stepped up
	vault string
	path  string // /admin/v1/vaults/{vault}/folders
}

func newAdminFolderEnv(t *testing.T) *adminFolderEnv {
	t.Helper()
	var live adminLive
	testAdminLive = func(l adminLive) { live = l }
	t.Cleanup(func() { testAdminLive = nil })
	e := newEnt(t)
	testAdminLive = nil
	if live.folderRules == nil {
		t.Fatal("buildApp did not wire the admin folder rules")
	}
	e.exec(`UPDATE users SET server_admin = TRUE WHERE id = $1`, e.id("owner"))
	h, secret := e.adminHTTPWithMFA()
	h.Folders, h.FolderRules = live.folders, live.folderRules
	app := h.App()
	login := func() string {
		r := e.call(app, "", "POST", "/admin/v1/session", map[string]string{"username": "owner", "password": entPassword})
		if r.status != 201 || r.str("token") == "" {
			t.Fatalf("panel login: %d %s", r.status, r.raw)
		}
		return "Bearer " + r.str("token")
	}
	lps, fresh := login(), login()
	if r := e.call(app, lps, "POST", "/admin/v1/step-up", map[string]string{"password": entPassword}); r.status != 200 {
		t.Fatalf("panel step-up: %d %s", r.status, r.raw)
	}

	eng := e.group("eng", nil)
	e.join(eng, "alice", "owner")
	e.join(eng, "carol", "member")
	vault := e.book("alice", map[string]any{"kind": "group", "group_id": eng, "grant_role": "Editor"})
	eventually(t, 5*time.Second, "alice writes the group book", func() bool {
		return e.do("alice", "POST", "/api/vaults/"+vault+"/notes", map[string]any{"title": "Secret", "body": "zebra\n"}).status == 201
	})
	if r := e.do("alice", "PATCH", "/api/vaults/"+vault+"/notes/secret", map[string]any{"path": "RH/Secret.md"}); r.status != 200 {
		t.Fatalf("move secret: %d %s", r.status, r.raw)
	}
	return &adminFolderEnv{entEnv: e, app: app, lpa: "Bearer " + secret, lps: lps, fresh: fresh,
		vault: vault, path: "/admin/v1/vaults/" + vault + "/folders"}
}

func (a *adminFolderEnv) admin(authz, method, path string, body any) entResp {
	a.t.Helper()
	return a.call(a.app, authz, method, path, body)
}

func row(kind string, id uuid.UUID, level string) map[string]any {
	return map[string]any{"subject_kind": kind, "subject_id": id.String(), "level": level}
}

// sees reports whether user's note list holds path.
func (a *adminFolderEnv) sees(user, path string) bool {
	r := a.do(user, "GET", "/api/vaults/"+a.vault+"/notes?limit=200", nil)
	return strings.Contains(r.raw, `"path":"`+path+`"`)
}

// auditRows are the folder.rule.* rows of the book, in order.
type folderAudit struct {
	action  string
	user    *uuid.UUID
	payload map[string]any
}

func (a *adminFolderEnv) folderAudit() []folderAudit {
	a.t.Helper()
	rows, err := a.pool.Query(a.ctx, `SELECT action, user_id, payload FROM audit_log WHERE vault_id = $1 AND action LIKE 'folder.rule.%' ORDER BY id`, a.vault)
	if err != nil {
		a.t.Fatal(err)
	}
	defer rows.Close()
	var out []folderAudit
	for rows.Next() {
		var r folderAudit
		var raw []byte
		if err := rows.Scan(&r.action, &r.user, &raw); err != nil {
			a.t.Fatal(err)
		}
		_ = json.Unmarshal(raw, &r.payload)
		out = append(out, r)
	}
	return out
}

func want(t *testing.T, what string, r entResp, status int, code string) entResp {
	t.Helper()
	if r.status != status || (code != "" && r.str("error") != code) {
		t.Fatalf("%s: %d %s, want %d %s", what, r.status, r.raw, status, code)
	}
	return r
}

// TestAdminFolders_CreateDeleteAudited: a panel session needs a fresh
// step-up; create re-keys the note under the rule and the allow-list
// decides who sees it; every write leaves one audit row naming the admin.
func TestAdminFolders_CreateDeleteAudited(t *testing.T) {
	a := newAdminFolderEnv(t)
	carolW := []any{row("user", a.id("carol"), "write")}

	want(t, "panel create without step-up", a.admin(a.fresh, "PUT", a.path, map[string]any{"prefix": "RH", "acl": carolW}), 428, "step_up_required")
	if n := len(a.folderAudit()); n != 0 {
		t.Fatalf("a refused write was audited: %d rows", n)
	}
	created := want(t, "create", a.admin(a.lps, "PUT", a.path, map[string]any{"prefix": "RH", "acl": carolW}), 201, "")
	if created.str("prefix") != "RH/" || created.body["rekeyed"] != float64(1) {
		t.Fatalf("created: %s", created.raw)
	}
	rule := created.str("id")
	if !a.sees("carol", "RH/Secret.md") || a.sees("alice", "RH/Secret.md") {
		t.Fatal("the allow-list decides: carol sees RH/, alice (group book owner, not listed) does not")
	}
	want(t, "same prefix again", a.admin(a.lpa, "PUT", a.path, map[string]any{"prefix": "rh/", "acl": carolW}), 409, "rule_exists")
	// The admin sees no paths: no rule inside a restricted folder.
	want(t, "nested create", a.admin(a.lpa, "PUT", a.path, map[string]any{"prefix": "RH/Sub", "acl": carolW}), 403, "folder_denied")
	// An lpa_ token creates; it may not delete (a delete declassifies).
	want(t, "lpa create", a.admin(a.lpa, "PUT", a.path, map[string]any{"prefix": "Fin", "acl": carolW}), 201, "")

	g := want(t, "list", a.admin(a.lpa, "GET", a.path, nil), 200, "")
	if !strings.Contains(g.raw, a.id("carol").String()) || strings.Contains(g.raw, "Secret") {
		t.Fatalf("admin list: %s", g.raw)
	}
	want(t, "panel delete without step-up", a.admin(a.fresh, "DELETE", a.path+"/"+rule, nil), 428, "step_up_required")
	want(t, "delete", a.admin(a.lps, "DELETE", a.path+"/"+rule, nil), 204, "")
	want(t, "delete again", a.admin(a.lps, "DELETE", a.path+"/"+rule, nil), 404, "not_found")
	eventually(t, 5*time.Second, "alice sees RH/ after the delete", func() bool { return a.sees("alice", "RH/Secret.md") })

	rows := a.folderAudit()
	if len(rows) != 3 || rows[0].action != "folder.rule.create" || rows[1].action != "folder.rule.create" || rows[2].action != "folder.rule.delete" {
		t.Fatalf("audit rows: %+v", rows)
	}
	if rows[0].user == nil || *rows[0].user != a.id("owner") || rows[2].user == nil || *rows[2].user != a.id("owner") {
		t.Fatalf("the panel session's admin is the actor: %+v", rows)
	}
	if rows[1].user != nil {
		t.Fatalf("an lpa_ token creates without a user: %+v", rows[1])
	}
	for _, r := range rows {
		if r.payload["actor"] != "admin" || r.payload["token_id"] == nil {
			t.Fatalf("admin audit payload: %+v", r)
		}
	}
}

// TestAdminFolders_AdminNeverReplacesAllowList (security review, HIGH 1):
// PUT with an id would let an admin put anyone, themselves included, on
// a restricted folder whose managers are still there (§8.2). Refused for
// every token, and the allow-list stays as it was.
func TestAdminFolders_AdminNeverReplacesAllowList(t *testing.T) {
	a := newAdminFolderEnv(t)
	rule := want(t, "create", a.admin(a.lps, "PUT", a.path, map[string]any{"prefix": "RH",
		"acl": []any{row("user", a.id("carol"), "write")}}), 201, "").str("id")
	widen := map[string]any{"id": rule, "prefix": "RH/", "acl": []any{
		row("user", a.id("carol"), "write"), row("user", a.id("owner"), "write"), row("user", a.id("alice"), "read")}}
	want(t, "panel replace", a.admin(a.lps, "PUT", a.path, widen), 409, "rule_update_refused")
	want(t, "lpa replace", a.admin(a.lpa, "PUT", a.path, widen), 409, "rule_update_refused")
	want(t, "prefix move", a.admin(a.lps, "PUT", a.path, map[string]any{"id": rule, "prefix": "Outro", "acl": widen["acl"]}), 409, "rule_update_refused")
	g := want(t, "list", a.admin(a.lpa, "GET", a.path, nil), 200, "").raw
	if strings.Contains(g, a.id("owner").String()) || strings.Contains(g, a.id("alice").String()) {
		t.Fatalf("the allow-list changed: %s", g)
	}
	if a.sees("alice", "RH/Secret.md") {
		t.Fatal("alice reached RH/ through an admin replace")
	}
	if rows := a.folderAudit(); len(rows) != 1 {
		t.Fatalf("a refused replace was audited: %+v", rows)
	}
}

// TestAdminFolders_LpaNeedsPerson (security review, HIGH 2): a delete
// (declassifies the folder) and a manager (grants write) need a person,
// an lps_ session; an lpa_ token gets 403 session_required (§15.1), and
// nothing is written or audited.
func TestAdminFolders_LpaNeedsPerson(t *testing.T) {
	a := newAdminFolderEnv(t)
	rule := want(t, "create", a.admin(a.lpa, "PUT", a.path, map[string]any{"prefix": "RH",
		"acl": []any{row("user", a.id("carol"), "write")}}), 201, "").str("id")
	a.exec(`UPDATE users SET disabled_at = NOW() WHERE id = $1`, a.id("carol"))
	want(t, "lpa manager", a.admin(a.lpa, "POST", a.path+"/"+rule+"/managers",
		map[string]any{"subject_kind": "user", "subject_id": a.id("alice").String()}), 403, "session_required")
	want(t, "lpa delete", a.admin(a.lpa, "DELETE", a.path+"/"+rule, nil), 403, "session_required")
	if rows := a.folderAudit(); len(rows) != 1 {
		t.Fatalf("refused writes were audited: %+v", rows)
	}
	if a.sees("alice", "RH/Secret.md") {
		t.Fatal("alice reached RH/ through an lpa_ token")
	}
}

// TestAdminFolders_LockoutRefused: the anti lock-out of §8.2 holds on the
// admin route: an allow-list without a write row naming an active user is
// refused, as are unknown groups.
func TestAdminFolders_LockoutRefused(t *testing.T) {
	a := newAdminFolderEnv(t)
	empty := a.group("vazio", nil)
	for name, acl := range map[string][]any{
		"read only":    {row("user", a.id("carol"), "read")},
		"unknown user": {row("user", uuid.New(), "write")},
		"empty group":  {row("group", empty, "write")},
	} {
		want(t, name, a.admin(a.lpa, "PUT", a.path, map[string]any{"prefix": "RH", "acl": acl}), 409, "rule_lockout")
	}
	want(t, "unknown group", a.admin(a.lpa, "PUT", a.path, map[string]any{"prefix": "RH", "acl": []any{row("group", uuid.New(), "write")}}), 422, "group_not_found")
	want(t, "no rows", a.admin(a.lpa, "PUT", a.path, map[string]any{"prefix": "RH", "acl": []any{}}), 422, "invalid_acl")
	want(t, "bad prefix", a.admin(a.lpa, "PUT", a.path, map[string]any{"prefix": "../x", "acl": []any{row("user", a.id("carol"), "write")}}), 422, "invalid_prefix")
	if n := len(a.folderAudit()); n != 0 {
		t.Fatalf("refused writes were audited: %d rows", n)
	}
}

// TestAdminFolders_ManagersOnlyAfterEveryManagerLeft: POST …/managers
// adds a write row only to a rule none of whose managers is active (§8.2),
// keeps the other rows, and audits a folder.rule.update.
func TestAdminFolders_ManagersOnlyAfterEveryManagerLeft(t *testing.T) {
	a := newAdminFolderEnv(t)
	r := want(t, "create", a.admin(a.lps, "PUT", a.path, map[string]any{"prefix": "RH", "acl": []any{
		row("user", a.id("carol"), "write"), row("user", a.id("bob"), "read")}}), 201, "")
	managers := a.path + "/" + r.str("id") + "/managers"
	alice := map[string]any{"subject_kind": "user", "subject_id": a.id("alice").String()}

	want(t, "rule with an active manager", a.admin(a.lps, "POST", managers, alice), 409, "rule_has_managers")
	a.exec(`UPDATE users SET disabled_at = NOW() WHERE id = $1`, a.id("carol"))
	want(t, "unknown group", a.admin(a.lps, "POST", managers, map[string]any{"subject_kind": "group", "subject_id": uuid.NewString()}), 422, "group_not_found")
	want(t, "org kind", a.admin(a.lps, "POST", managers, map[string]any{"subject_kind": "org", "subject_id": uuid.NewString()}), 422, "invalid_acl")
	want(t, "inactive user", a.admin(a.lps, "POST", managers, map[string]any{"subject_kind": "user", "subject_id": a.id("carol").String()}), 409, "rule_lockout")
	want(t, "panel without step-up", a.admin(a.fresh, "POST", managers, alice), 428, "step_up_required")
	want(t, "add alice", a.admin(a.lps, "POST", managers, alice), 204, "")
	want(t, "now managed", a.admin(a.lps, "POST", managers, alice), 409, "rule_has_managers")
	want(t, "missing rule", a.admin(a.lps, "POST", a.path+"/"+uuid.NewString()+"/managers", alice), 404, "not_found")

	eventually(t, 5*time.Second, "alice writes RH/", func() bool {
		return a.do("alice", "POST", "/api/vaults/"+a.vault+"/notes", map[string]any{"title": "Novo", "path": "RH/Novo.md", "body": "x\n"}).status == 201
	})
	g := want(t, "list", a.admin(a.lpa, "GET", a.path, nil), 200, "").raw
	for _, id := range []uuid.UUID{a.id("alice"), a.id("bob"), a.id("carol")} {
		if !strings.Contains(g, id.String()) {
			t.Fatalf("the other rows stay: %s", g)
		}
	}
	rows := a.folderAudit()
	last := rows[len(rows)-1]
	if len(rows) != 2 || last.action != "folder.rule.update" || last.payload["change"] != "manager_add" ||
		last.payload["subject_id"] != a.id("alice").String() || last.user == nil || *last.user != a.id("owner") {
		t.Fatalf("audit: %+v", rows)
	}
}

// TestAdminFolders_ConcurrentManagersOneWins (security review, MEDIUM 3):
// admins adding managers to the same locked-out rule at once serialise on
// the rule's row lock: exactly one is added, the others see it (409
// rule_has_managers), and no row is lost.
func TestAdminFolders_ConcurrentManagersOneWins(t *testing.T) {
	a := newAdminFolderEnv(t)
	r := want(t, "create", a.admin(a.lps, "PUT", a.path, map[string]any{"prefix": "RH", "acl": []any{
		row("user", a.id("carol"), "write"), row("user", a.id("bob"), "read")}}), 201, "")
	rule := r.str("id")
	a.exec(`UPDATE users SET disabled_at = NOW() WHERE id = $1`, a.id("carol"))

	names := []string{"alice", "boss", "gina", "owner"}
	statuses := make([]int, len(names))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, n := range names {
		wg.Add(1)
		go func(i int, n string) {
			defer wg.Done()
			b, _ := json.Marshal(map[string]any{"subject_kind": "user", "subject_id": a.id(n).String()})
			req := httptest.NewRequest("POST", a.path+"/"+rule+"/managers", bytes.NewReader(b))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", a.lps)
			<-start
			resp, err := a.app.Test(req, -1)
			if err == nil {
				statuses[i] = resp.StatusCode
				resp.Body.Close()
			}
		}(i, n)
	}
	close(start)
	wg.Wait()
	won := 0
	for i, s := range statuses {
		switch s {
		case 204:
			won++
		case 409:
		default:
			t.Fatalf("%s: status %d", names[i], s)
		}
	}
	if won != 1 {
		t.Fatalf("%d concurrent manager adds succeeded, want exactly 1: %v", won, statuses)
	}
	var writers, rows int
	if err := a.pool.QueryRow(a.ctx, `SELECT count(*) FILTER (WHERE level = 'write'), count(*) FROM folder_acl WHERE rule_id = $1`, rule).Scan(&writers, &rows); err != nil {
		t.Fatal(err)
	}
	// carol (write, disabled), bob (read) and the one new manager.
	if writers != 2 || rows != 3 {
		t.Fatalf("allow-list after concurrent adds: %d write rows of %d", writers, rows)
	}
}

// TestAdminFolders_BookKinds: personal books are metadata only (404,
// §7.1); a standard book is its owner's (409 book_kind); an org book
// takes rules.
func TestAdminFolders_BookKinds(t *testing.T) {
	a := newAdminFolderEnv(t)
	body := map[string]any{"prefix": "RH", "acl": []any{row("user", a.id("alice"), "write")}}
	personal := a.book("alice", map[string]any{"kind": "personal"})
	standard := a.book("alice", map[string]any{})
	org := a.book("owner", map[string]any{"kind": "org"})
	want(t, "personal", a.admin(a.lpa, "PUT", "/admin/v1/vaults/"+personal+"/folders", body), 404, "not_found")
	want(t, "personal delete", a.admin(a.lpa, "DELETE", "/admin/v1/vaults/"+personal+"/folders/"+uuid.NewString(), nil), 404, "not_found")
	want(t, "standard", a.admin(a.lpa, "PUT", "/admin/v1/vaults/"+standard+"/folders", body), 409, "book_kind")
	want(t, "org", a.admin(a.lpa, "PUT", "/admin/v1/vaults/"+org+"/folders",
		map[string]any{"prefix": "RH", "acl": []any{map[string]any{"subject_kind": "org", "level": "write"}}}), 201, "")
	var n int
	if err := a.pool.QueryRow(a.ctx, `SELECT count(*) FROM folder_rules WHERE vault_id = ANY($1::uuid[])`, []string{personal, standard}).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rules on personal/standard books: %d %v", n, err)
	}
}
