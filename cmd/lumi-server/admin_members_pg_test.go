package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/storage/pg"
)

// LUMI-359: people and roles in books from the admin panel
// (docs/SPEC-ADMIN.md §2.11), through the services of the running app.
// owner is the server admin acting; alice owns the books.

type memEnv struct {
	*entEnv
	panel *fiber.App
	lpa   string // Bearer lpa_…
	lps   string // owner's session, stepped up
	fresh string // owner's session, never stepped up
}

func newMemEnv(t *testing.T) *memEnv {
	t.Helper()
	var live adminLive
	testAdminLive = func(l adminLive) { live = l }
	t.Cleanup(func() { testAdminLive = nil })
	e := newEnt(t)
	testAdminLive = nil
	if live.enterprise == nil {
		t.Fatal("buildApp did not wire the admin enterprise routes")
	}
	e.exec(`UPDATE users SET server_admin = TRUE WHERE id = $1`, e.id("owner"))
	h, secret := e.adminHTTPWithMFA()
	h.Enterprise = live.enterprise
	m := &memEnv{entEnv: e, panel: h.App(), lpa: "Bearer " + secret}
	m.lps, m.fresh = m.session("owner"), m.session("owner")
	if r := m.admin(m.lps, "POST", "/admin/v1/step-up", map[string]string{"password": entPassword}); r.status != 200 {
		t.Fatalf("panel step-up: %d %s", r.status, r.raw)
	}
	return m
}

func (m *memEnv) session(user string) string {
	m.t.Helper()
	r := m.admin("", "POST", "/admin/v1/session", map[string]string{"username": user, "password": entPassword})
	if r.status != 201 {
		m.t.Fatalf("panel login %s: %d %s", user, r.status, r.raw)
	}
	return "Bearer " + r.str("token")
}

func (m *memEnv) admin(authz, method, path string, body any) entResp {
	m.t.Helper()
	return m.call(m.panel, authz, method, path, body)
}

func (m *memEnv) put(authz, vault, user, role string) entResp {
	m.t.Helper()
	return m.admin(authz, "PUT", "/admin/v1/vaults/"+vault+"/members/"+m.id(user).String(), map[string]string{"role_id": role})
}

func (m *memEnv) del(authz, vault, user string) entResp {
	m.t.Helper()
	return m.admin(authz, "DELETE", "/admin/v1/vaults/"+vault+"/members/"+m.id(user).String(), nil)
}

// direct is the name of the user's direct role ("" when none).
func (m *memEnv) direct(vault, user string) string {
	m.t.Helper()
	var name string
	_ = m.pool.QueryRow(m.ctx, `SELECT r.name FROM vault_members m JOIN vault_roles r ON r.id = m.role_id WHERE m.vault_id = $1 AND m.user_id = $2`,
		vault, m.id(user)).Scan(&name)
	return name
}

type memberAudit struct {
	action  string
	user    *uuid.UUID
	raw     string
	payload map[string]any
}

func (m *memEnv) memberAudit(vault string) []memberAudit {
	m.t.Helper()
	rows, err := m.pool.Query(m.ctx, `SELECT action, user_id, payload::text FROM audit_log WHERE vault_id = $1 AND payload->>'via' = 'admin' ORDER BY id`, vault)
	if err != nil {
		m.t.Fatal(err)
	}
	defer rows.Close()
	var out []memberAudit
	for rows.Next() {
		var a memberAudit
		if err := rows.Scan(&a.action, &a.user, &a.raw); err != nil {
			m.t.Fatal(err)
		}
		_ = json.Unmarshal([]byte(a.raw), &a.payload)
		out = append(out, a)
	}
	return out
}

func (m *memEnv) customRole(vault, name string, caps string) string {
	m.t.Helper()
	id := uuid.NewString()
	m.exec(`INSERT INTO vault_roles (id, vault_id, name, capabilities, is_seed) VALUES ($1, $2, $3, $4::jsonb, FALSE)`, id, vault, name, caps)
	return id
}

func (m *memEnv) fed(vault, role, mode, status string) {
	m.t.Helper()
	m.exec(`INSERT INTO vault_federations (vault_id, role, mode, status, peer_url, peer_pubkey) VALUES ($1, $2, $3, $4, 'https://peer.test', $5)`,
		vault, role, mode, status, make([]byte, 32))
}

// TestAdminMembers_AddChangeRemove_NoOrg runs the whole flow on the real
// admin listener of a server that has no organization.
func TestAdminMembers_AddChangeRemove_NoOrg(t *testing.T) {
	e := newRegEnv(t, "invite-only")
	token := func(user string) string {
		return e.public("", "POST", "/api/auth/login", map[string]string{"username": user, "password": entPassword}).str("token")
	}
	boss := token("boss")
	v := e.public(token("alice"), "POST", "/api/vaults", map[string]string{"slug": "team", "name": "Team"})
	if v.status != 201 {
		t.Fatalf("book: %d %s", v.status, v.raw)
	}
	vault := v.str("id")
	e.exec(`INSERT INTO users (id, username, display_name, password_hash) SELECT gen_random_uuid(), 'ana', 'Ana', password_hash FROM users WHERE username = 'alice'`)
	var ana string
	if err := e.pool.QueryRow(e.ctx, `SELECT id::text FROM users WHERE username = 'ana'`).Scan(&ana); err != nil {
		t.Fatal(err)
	}
	sess := e.login()
	if r := e.panel(sess, "POST", "/admin/v1/step-up", map[string]string{"password": entPassword}); r.status != 200 {
		t.Fatalf("step-up: %d %s", r.status, r.raw)
	}
	list := e.panel(sess, "GET", "/admin/v1/vaults/"+vault+"/members", nil)
	roles := map[string]string{}
	for _, x := range list.body["roles"].([]any) {
		m := x.(map[string]any)
		roles[m["name"].(string)] = m["id"].(string)
		want := map[string]string{"Admin": "admin true", "Editor": "edit false", "Viewer": "read false"}[m["name"].(string)]
		if got := fmt.Sprintf("%v %v", m["level"], m["sensitive"]); want != "" && got != want {
			t.Errorf("role %s: %s, want %s", m["name"], got, want)
		}
	}
	path := "/admin/v1/vaults/" + vault + "/members/" + ana
	r := e.panel(sess, "PUT", path, map[string]string{"role_id": roles["Viewer"]})
	user, _ := r.body["user"].(map[string]any)
	if r.status != 201 || user["username"] != "ana" || r.body["display_name"] != "Ana" || r.body["owner"] != false || r.str("joined_at") == "" {
		t.Fatalf("add: %d %s", r.status, r.raw)
	}
	at := token("ana")
	if g := e.public(at, "GET", "/api/vaults/"+vault, nil); g.status != 200 {
		t.Fatalf("ana after add: %d", g.status)
	}
	r = e.panel(sess, "PUT", path, map[string]string{"role_id": roles["Editor"]})
	if role, _ := r.body["role"].(map[string]any); r.status != 200 || role["name"] != "Editor" {
		t.Fatalf("change: %d %s", r.status, r.raw)
	}
	if n := e.public(at, "POST", "/api/vaults/"+vault+"/notes", map[string]any{"title": "x", "body": "y"}); n.status != 201 {
		t.Fatalf("ana writes as Editor: %d %s", n.status, n.raw)
	}
	if r = e.panel(sess, "DELETE", path, nil); r.status != 204 {
		t.Fatalf("remove: %d %s", r.status, r.raw)
	}
	if g := e.public(at, "GET", "/api/vaults/"+vault, nil); g.status/100 != 4 {
		t.Fatalf("ana after removal: %d", g.status)
	}
	if r = e.panel(sess, "DELETE", path, nil); r.status != 404 {
		t.Fatalf("remove again: %d %s", r.status, r.raw)
	}
	var by int
	if err := e.pool.QueryRow(e.ctx, `SELECT count(*) FROM audit_log a JOIN users u ON u.id = a.user_id WHERE a.vault_id = $1 AND a.payload->>'via' = 'admin' AND u.username = 'boss'`, vault).Scan(&by); err != nil || by != 3 {
		t.Fatalf("audit rows of the admin: %d %v", by, err)
	}
	// The public API has no such route, whoever calls.
	if r := e.public(boss, "PUT", path, map[string]string{"role_id": roles["Viewer"]}); r.status != 404 && r.status != 405 {
		t.Fatalf("public listener: %d %s", r.status, r.raw)
	}
}

func TestAdminMembers_TokenRefused(t *testing.T) {
	m := newMemEnv(t)
	vault := m.book("alice", map[string]any{})
	viewer := m.roleID("alice", vault, "Viewer")
	want(t, "lpa_ add", m.put(m.lpa, vault, "bob", viewer), 403, "session_required")
	want(t, "lpa_ remove", m.del(m.lpa, vault, "alice"), 403, "session_required")
	// The person check comes before the body and the book.
	want(t, "lpa_ bad body", m.admin(m.lpa, "PUT", "/admin/v1/vaults/x/members/y", map[string]any{"role_id": 7}), 403, "session_required")
	want(t, "no token", m.put("", vault, "bob", viewer), 401, "unauthorized")
	want(t, "user session", m.put("Bearer "+m.tokens["owner"], vault, "bob", viewer), 401, "unauthorized")
	for _, body := range []any{map[string]any{}, map[string]any{"role_id": "x"}, map[string]any{"role_id": 7}, map[string]any{"role_id": nil}} {
		if r := want(t, "bad body", m.admin(m.lps, "PUT", "/admin/v1/vaults/"+vault+"/members/"+m.id("bob").String(), body), 400, "validation_failed"); r.str("field") != "role_id" {
			t.Fatalf("field: %s", r.raw)
		}
	}
	want(t, "unknown field", m.admin(m.lps, "PUT", "/admin/v1/vaults/"+vault+"/members/"+m.id("bob").String(), map[string]any{"role_id": viewer, "x": 1}), 400, "validation_failed")
	want(t, "unknown book", m.put(m.lps, uuid.NewString(), "bob", viewer), 404, "not_found")
	want(t, "unknown account", m.admin(m.lps, "PUT", "/admin/v1/vaults/"+vault+"/members/"+uuid.NewString(), map[string]string{"role_id": viewer}), 404, "not_found")
	if m.direct(vault, "bob") != "" || len(m.memberAudit(vault)) != 0 {
		t.Fatal("a refused call changed something")
	}
}

func TestAdminMembers_SelfRefusedOnEveryKind(t *testing.T) {
	m := newMemEnv(t)
	g := m.group("eng", nil)
	m.join(g, "alice", "owner")
	books := map[string]string{
		"standard": m.book("alice", map[string]any{}),
		"group":    m.book("alice", map[string]any{"kind": "group", "group_id": g}),
		"org":      m.book("boss", map[string]any{"kind": "org"}),
	}
	for kind, vault := range books {
		admin := "alice"
		if kind == "org" {
			admin = "boss"
		}
		viewer, adminRole := m.roleID(admin, vault, "Viewer"), m.roleID(admin, vault, "Admin")
		want(t, kind+" self-add", m.put(m.lps, vault, "owner", viewer), 409, "self_action")
		if m.direct(vault, "owner") != "" {
			t.Fatalf("%s: the admin got in", kind)
		}
		// Raise, cut and no change alike.
		m.addMember(vault, "owner", m.roleID(admin, vault, "Editor"))
		for _, role := range []string{viewer, adminRole, m.roleID(admin, vault, "Editor")} {
			want(t, kind+" self-change", m.put(m.lps, vault, "owner", role), 409, "self_action")
		}
		if d := m.direct(vault, "owner"); d != "Editor" {
			t.Fatalf("%s: own role is %s", kind, d)
		}
	}
	own := m.book("owner", map[string]any{"kind": "personal"})
	want(t, "own personal book", m.put(m.lps, own, "owner", uuid.NewString()), 409, "book_kind")
}

func TestAdminMembers_SelfRemoveAllowed(t *testing.T) {
	m := newMemEnv(t)
	vault := m.book("alice", map[string]any{})
	m.addMember(vault, "owner", m.roleID("alice", vault, "Editor"))
	want(t, "self remove", m.del(m.fresh, vault, "owner"), 204, "")
	if m.direct(vault, "owner") != "" {
		t.Fatal("still a member")
	}
}

func TestAdminMembers_PersonalRefused(t *testing.T) {
	m := newMemEnv(t)
	vault := m.book("alice", map[string]any{"kind": "personal"})
	want(t, "add", m.put(m.lps, vault, "bob", uuid.NewString()), 409, "book_kind")
	want(t, "remove", m.del(m.lps, vault, "alice"), 409, "book_kind")
}

func TestAdminMembers_OwnerAndSoleAdminProtected(t *testing.T) {
	m := newMemEnv(t)
	vault := m.book("alice", map[string]any{})
	editor, admin := m.roleID("alice", vault, "Editor"), m.roleID("alice", vault, "Admin")
	want(t, "demote owner", m.put(m.lps, vault, "alice", editor), 409, "owner_protected")
	want(t, "remove owner", m.del(m.lps, vault, "alice"), 409, "owner_protected")
	want(t, "owner stays Admin", m.put(m.fresh, vault, "alice", admin), 200, "")
	// bob as the only seed Admin (the owner's row moved below it by hand).
	m.addMember(vault, "bob", admin)
	m.exec(`UPDATE vault_members SET role_id = $1 WHERE vault_id = $2 AND user_id = $3`, editor, vault, m.id("alice"))
	want(t, "demote sole admin", m.put(m.lps, vault, "bob", editor), 409, "sole_admin")
	want(t, "remove sole admin", m.del(m.lps, vault, "bob"), 409, "sole_admin")
	want(t, "restore owner", m.put(m.lps, vault, "alice", admin), 200, "")
	want(t, "demote bob", m.put(m.lps, vault, "bob", editor), 200, "")
}

// together runs the calls at the same time on a book: its row is held
// until every one of them waits for it, then released.
func (m *memEnv) together(vault string, calls ...func() entResp) []entResp {
	m.t.Helper()
	tx, err := m.pool.Begin(m.ctx)
	if err != nil {
		m.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(m.ctx) }()
	if _, err := tx.Exec(m.ctx, `SELECT 1 FROM vaults WHERE id = $1 FOR UPDATE`, vault); err != nil {
		m.t.Fatal(err)
	}
	out := make([]entResp, len(calls))
	var wg sync.WaitGroup
	for i, c := range calls {
		wg.Add(1)
		early := make(chan struct{})
		go func() { defer wg.Done(); out[i] = c(); close(early) }()
		eventually(m.t, 20*time.Second, fmt.Sprintf("call %d waits for the book", i), func() bool {
			select {
			case <-early:
				m.t.Fatalf("call %d did not wait for the book: %d %s", i, out[i].status, out[i].raw)
			default:
			}
			var n int
			_ = m.pool.QueryRow(m.ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n)
			return n > i
		})
	}
	if err := tx.Rollback(m.ctx); err != nil {
		m.t.Fatal(err)
	}
	wg.Wait()
	return out
}

// oneWins checks that exactly one of two calls passed.
func oneWins(t *testing.T, what string, rs []entResp) {
	t.Helper()
	if (rs[0].status/100 == 2) == (rs[1].status/100 == 2) {
		t.Fatalf("%s: %d %s / %d %s", what, rs[0].status, rs[0].raw, rs[1].status, rs[1].raw)
	}
}

// TestAdminMembers_ConcurrentRemovalsKeepAnAdmin: two Admins removed at
// the same time through the admin and the public route; one stays. The
// owner holds a custom role with every capability instead of Admin, so
// both calls are allowed and only the lock protects the book.
func TestAdminMembers_ConcurrentRemovalsKeepAnAdmin(t *testing.T) {
	m := newMemEnv(t)
	for round := range 2 {
		vault := m.book("alice", map[string]any{})
		admin, editor := m.roleID("alice", vault, "Admin"), m.roleID("alice", vault, "Editor")
		m.addMember(vault, "bob", admin)
		m.addMember(vault, "carol", admin)
		m.exec(`UPDATE vault_members SET role_id = $1 WHERE vault_id = $2 AND user_id = $3`, m.customRole(vault, "Tudo", `["*"]`), vault, m.id("alice"))
		public := func(target string) entResp {
			return m.do("alice", "DELETE", "/api/vaults/"+vault+"/members/"+m.id(target).String(), nil)
		}
		calls := []func() entResp{
			func() entResp { return m.del(m.lps, vault, "bob") },
			func() entResp { return public("carol") },
		}
		if round == 1 {
			calls[0] = func() entResp { return public("bob") }
			calls[1] = func() entResp { return m.put(m.lps, vault, "carol", editor) }
		}
		rs := m.together(vault, calls...)
		oneWins(t, fmt.Sprint("round ", round), rs)
		if (m.direct(vault, "bob") == "Admin") == (m.direct(vault, "carol") == "Admin") {
			t.Fatalf("round %d: bob %q, carol %q", round, m.direct(vault, "bob"), m.direct(vault, "carol"))
		}
	}
}

// TestVaults_TransferAgainstRemoval: ownership goes to someone who is
// being removed at that moment; the owner always ends up as an Admin.
func TestVaults_TransferAgainstRemoval(t *testing.T) {
	m := newMemEnv(t)
	for round := range 2 {
		vault := m.book("alice", map[string]any{})
		m.addMember(vault, "bob", m.roleID("alice", vault, "Editor"))
		calls := []func() entResp{
			func() entResp {
				return m.do("alice", "POST", "/api/vaults/"+vault+"/transfer-ownership", map[string]string{"user_id": m.id("bob").String()})
			},
			func() entResp { return m.del(m.lps, vault, "bob") },
		}
		if round == 1 {
			slices.Reverse(calls)
		}
		oneWins(t, fmt.Sprint("round ", round), m.together(vault, calls...))
		var owner uuid.UUID
		if err := m.pool.QueryRow(m.ctx, `SELECT owner_user_id FROM vaults WHERE id = $1`, vault).Scan(&owner); err != nil {
			t.Fatal(err)
		}
		name := "alice"
		if owner == m.id("bob") {
			name = "bob"
		}
		if d := m.direct(vault, name); d != "Admin" {
			t.Fatalf("round %d: the owner %s is %q", round, name, d)
		}
		if moved := contains(m.auditActions(vault), "vault.transfer"); moved != (name == "bob") {
			t.Fatalf("round %d: transfer audited %v, owner %s", round, moved, name)
		}
	}
	// Two transfers at once: the second is no longer the owner's.
	vault := m.book("alice", map[string]any{})
	editor := m.roleID("alice", vault, "Editor")
	m.addMember(vault, "bob", editor)
	m.addMember(vault, "carol", editor)
	to := func(user string) func() entResp {
		return func() entResp {
			return m.do("alice", "POST", "/api/vaults/"+vault+"/transfer-ownership", map[string]string{"user_id": m.id(user).String()})
		}
	}
	oneWins(t, "two transfers", m.together(vault, to("bob"), to("carol")))
	if (m.direct(vault, "bob") == "Admin") == (m.direct(vault, "carol") == "Admin") {
		t.Fatal("not exactly one new Admin")
	}
}

func TestAdminMembers_ForeignRoleRefused(t *testing.T) {
	m := newMemEnv(t)
	vault, other := m.book("alice", map[string]any{}), m.book("bob", map[string]any{})
	want(t, "role of another book", m.put(m.lps, vault, "carol", m.roleID("bob", other, "Viewer")), 422, "unknown_role")
	want(t, "unknown role", m.put(m.lps, vault, "carol", uuid.NewString()), 422, "unknown_role")
	want(t, "custom role of the book", m.put(m.lps, vault, "carol", m.customRole(vault, "Leitura", `["note.read"]`)), 201, "")
}

// TestAdminMembers_StepUpMatrix (rule 6): a session without a fresh mark
// gets 428 for every widening or sensitive change and for nothing else.
func TestAdminMembers_StepUpMatrix(t *testing.T) {
	m := newMemEnv(t)
	vault := m.book("alice", map[string]any{})
	viewer, editor, admin := m.roleID("alice", vault, "Viewer"), m.roleID("alice", vault, "Editor"), m.roleID("alice", vault, "Admin")
	keeper := m.customRole(vault, "Porteiro", `["note.read","members.manage"]`)
	set := func(role string) {
		t.Helper()
		m.exec(`DELETE FROM vault_members WHERE vault_id = $1 AND user_id = $2`, vault, m.id("bob"))
		if role != "" {
			m.addMember(vault, "bob", role)
		}
	}
	for _, c := range []struct {
		name, from, to string // to "" removes
		stepUp         bool
	}{
		{"add", "", viewer, true},
		{"widen", viewer, editor, true},
		{"narrow", editor, viewer, false},
		{"sensitive old", admin, viewer, true},
		{"sensitive old, narrower sensitive new", admin, keeper, true},
		{"sensitive new", editor, keeper, true},
		{"unchanged", editor, editor, false},
		{"unchanged sensitive", admin, admin, false},
		{"remove", editor, "", false},
		{"remove sensitive", keeper, "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			set(c.from)
			call := func(authz string) entResp {
				if c.to == "" {
					return m.del(authz, vault, "bob")
				}
				return m.put(authz, vault, "bob", c.to)
			}
			before := len(m.memberAudit(vault))
			had := m.direct(vault, "bob")
			r := call(m.fresh)
			if c.stepUp {
				want(t, "fresh session", r, 428, "step_up_required")
				if m.direct(vault, "bob") != had || len(m.memberAudit(vault)) != before {
					t.Fatal("a refused change was written")
				}
				r = call(m.lps)
			}
			if r.status/100 != 2 {
				t.Fatalf("%d %s", r.status, r.raw)
			}
			rows := len(m.memberAudit(vault)) - before
			if unchanged := c.from == c.to; unchanged && rows != 0 || !unchanged && rows != 1 {
				t.Fatalf("%d audit rows", rows)
			}
		})
	}
}

// TestAdminMembers_StepUpUsesSessionMark: the mark is the acting
// session's own and lasts 5 minutes, here and on the other privilege
// routes of §15.2.
func TestAdminMembers_StepUpUsesSessionMark(t *testing.T) {
	m := newMemEnv(t)
	g, child := m.group("eng", nil), m.group("old", nil)
	m.join(g, "alice", "owner")
	std := m.book("alice", map[string]any{})
	vault := m.book("alice", map[string]any{"kind": "group", "group_id": g})
	viewer, admin := m.roleID("alice", vault, "Viewer"), m.roleID("alice", vault, "Admin")
	orgBody := map[string]any{"name": "B", "slug": "b", "audit_retention_days": 365, "owners": []string{"owner"}}
	type call struct {
		name, method, path string
		body               any
		status             int // with a fresh mark
	}
	user := func(n string) string { return m.id(n).String() }
	calls := []call{
		{"add a person", "PUT", "/vaults/" + std + "/members/" + user("bob"), map[string]any{"role_id": m.roleID("alice", std, "Viewer")}, 201},
		{"self-add", "POST", "/vaults/" + vault + "/self-add", map[string]any{"role": "Viewer"}, 204},
		{"org role", "PATCH", "/org/members/" + user("carol"), map[string]any{"role": "admin"}, 204},
		{"sensitive grant", "PUT", "/vaults/" + vault + "/grants", map[string]any{"subject_kind": "org", "role_id": admin}, 201},
		{"join own group", "PUT", "/groups/" + g.String() + "/members/" + user("owner"), map[string]any{"role": "member"}, 204},
		{"re-parent", "POST", "/groups/" + child.String() + "/parent", map[string]any{"parent_id": g}, 204},
		{"delete group", "DELETE", "/groups/" + child.String(), nil, 204},
	}
	run := func(authz string, c call) entResp { return m.admin(authz, c.method, "/admin/v1"+c.path, c.body) }
	for _, c := range calls {
		want(t, c.name+", never stepped up", run(m.fresh, c), 428, "step_up_required")
	}
	stale := m.lps
	m.exec(`UPDATE admin_tokens SET step_up_at = NOW() - INTERVAL '5 minutes 1 second' WHERE step_up_at IS NOT NULL`)
	for _, c := range calls {
		want(t, c.name+", stale mark", run(stale, c), 428, "step_up_required")
	}
	if r := m.admin(m.lps, "POST", "/admin/v1/step-up", map[string]string{"password": entPassword}); r.status != 200 {
		t.Fatalf("step-up: %d %s", r.status, r.raw)
	}
	for _, c := range calls {
		want(t, c.name+", stepped up", run(m.lps, c), c.status, "")
	}
	// Ordinary changes ask nothing.
	want(t, "plain grant", m.admin(m.fresh, "PUT", "/admin/v1/vaults/"+vault+"/grants", map[string]any{"subject_kind": "group", "subject_id": m.group("ops", nil), "role_id": viewer}), 201, "")
	want(t, "group member", m.admin(m.fresh, "PUT", "/admin/v1/groups/"+g.String()+"/members/"+user("bob"), map[string]any{"role": "member"}), 204, "")
	// Removing the sensitive org grant asks; an lpa_ token passes there.
	var grant string
	if err := m.pool.QueryRow(m.ctx, `SELECT id::text FROM book_grants WHERE vault_id = $1 AND subject_kind = 'org'`, vault).Scan(&grant); err != nil {
		t.Fatal(err)
	}
	want(t, "delete sensitive grant", m.admin(m.fresh, "DELETE", "/admin/v1/vaults/"+vault+"/grants/"+grant, nil), 428, "step_up_required")
	want(t, "lpa_ deletes it", m.admin(m.lpa, "DELETE", "/admin/v1/vaults/"+vault+"/grants/"+grant, nil), 204, "")
	// The organization itself: what cannot happen is said before the
	// password is asked.
	want(t, "create a second org", m.admin(m.fresh, "POST", "/admin/v1/org", orgBody), 409, "org_exists")
	want(t, "delete org", m.admin(m.fresh, "DELETE", "/admin/v1/org", nil), 428, "step_up_required")
	want(t, "delete org in use, lpa_", m.admin(m.lpa, "DELETE", "/admin/v1/org", nil), 409, "org_in_use")
}

func TestAdminMembers_MirrorAndFollowerRefused(t *testing.T) {
	m := newMemEnv(t)
	for _, c := range []struct {
		name, mode, status, code string
		want                     int
	}{
		{"mirror", "mirror", "active", "mirror_read_only", 403},
		{"frozen mirror", "mirror", "severed", "mirror_read_only", 403},
		{"two-way follower", "replica", "active", "federated", 409},
	} {
		vault := m.book("alice", map[string]any{})
		viewer := m.roleID("alice", vault, "Viewer")
		m.fed(vault, "follower", c.mode, c.status)
		want(t, c.name+" add", m.put(m.lps, vault, "bob", viewer), c.want, c.code)
		want(t, c.name+" remove", m.del(m.lps, vault, "alice"), c.want, c.code)
	}
	// A severed two-way copy is an ordinary book again.
	vault := m.book("alice", map[string]any{})
	m.fed(vault, "follower", "replica", "severed")
	want(t, "severed copy", m.put(m.lps, vault, "bob", m.roleID("alice", vault, "Viewer")), 201, "")
}

// TestAdminMembers_HomeChangeReachesFollower: on the home side a change
// is in the next signed control state, the document followers get.
func TestAdminMembers_HomeChangeReachesFollower(t *testing.T) {
	m := newMemEnv(t)
	vault := m.book("alice", map[string]any{})
	m.fed(vault, "home", "replica", "active")
	state := func() (int64, string) {
		var seq int64
		var raw string
		_ = m.pool.QueryRow(m.ctx, `SELECT seq, convert_from(state, 'UTF8') FROM federation_control_state WHERE vault_id = $1`, vault).Scan(&seq, &raw)
		return seq, raw
	}
	role := func() string {
		_, raw := state()
		var doc struct {
			Members []map[string]any `json:"members"`
		}
		_ = json.Unmarshal([]byte(raw), &doc)
		for _, x := range doc.Members {
			b, _ := json.Marshal(x)
			if strings.Contains(string(b), `"bob@https://e1.test"`) {
				r, _ := x["role"].(string)
				return r
			}
		}
		return ""
	}
	want(t, "add", m.put(m.lps, vault, "bob", m.roleID("alice", vault, "Viewer")), 201, "")
	eventually(t, 5*time.Second, "bob in the control state", func() bool { return role() == "Viewer" })
	first, _ := state()
	want(t, "change", m.put(m.lps, vault, "bob", m.roleID("alice", vault, "Editor")), 200, "")
	eventually(t, 5*time.Second, "bob's new role in the control state", func() bool { return role() == "Editor" })
	want(t, "remove", m.del(m.lps, vault, "bob"), 204, "")
	eventually(t, 5*time.Second, "bob gone from the control state", func() bool { s, _ := state(); return role() == "" && s > first })
}

func TestAdminMembers_SocketsClosedWithin5s(t *testing.T) {
	m := newMemEnv(t)
	vault := m.book("alice", map[string]any{})
	if r := m.do("alice", "POST", "/api/vaults/"+vault+"/notes", map[string]any{"title": "Plan", "body": "x\n"}); r.status != 201 {
		t.Fatalf("note: %d %s", r.status, r.raw)
	}
	editor, viewer := m.roleID("alice", vault, "Editor"), m.roleID("alice", vault, "Viewer")
	want(t, "add", m.put(m.lps, vault, "bob", editor), 201, "")
	conn := m.wsOpen("bob", vault, "plan", "edit")
	want(t, "narrow", m.put(m.lps, vault, "bob", viewer), 200, "")
	if code, took := wsClose(conn, 5*time.Second); code != 4403 {
		t.Fatalf("edit socket after the cut: close %d after %s", code, took)
	}
	conn = m.wsOpen("bob", vault, "plan", "read")
	want(t, "remove", m.del(m.lps, vault, "bob"), 204, "")
	if code, took := wsClose(conn, 5*time.Second); code != 4403 {
		t.Fatalf("read socket after the removal: close %d after %s", code, took)
	}
}

func TestAdminMembers_NoticesAdminsAndPerson(t *testing.T) {
	m := newMemEnv(t)
	vault := m.book("alice", map[string]any{})
	admin, editor, viewer := m.roleID("alice", vault, "Admin"), m.roleID("alice", vault, "Editor"), m.roleID("alice", vault, "Viewer")
	m.addMember(vault, "owner", admin)
	m.addMember(vault, "carol", viewer)
	eventually(t, 5*time.Second, "owner is an Admin", func() bool { return m.do("owner", "GET", "/api/vaults/"+vault, nil).status == 200 })
	feeds := map[string]<-chan string{}
	for _, u := range []string{"alice", "bob", "carol", "owner"} {
		feeds[u] = m.sse(u)
		waitEvent(t, feeds[u], 3*time.Second, func(s string) bool { return strings.HasPrefix(s, "hello") })
	}
	actor := m.id("owner").String()
	step := func(reason, personEvent string, r entResp) {
		t.Helper()
		if r.status/100 != 2 {
			t.Fatalf("%s: %d %s", reason, r.status, r.raw)
		}
		waitEvent(t, feeds["alice"], 5*time.Second, func(s string) bool {
			return strings.HasPrefix(s, "vault.access ") && strings.Contains(s, `"reason":"`+reason+`"`) && strings.Contains(s, actor)
		})
		seen := map[string]bool{}
		waitEvent(t, feeds["bob"], 5*time.Second, func(s string) bool {
			switch {
			case strings.HasPrefix(s, "notice ") && strings.Contains(s, `"reason":"`+reason+`"`) && strings.Contains(s, vault) && strings.Contains(s, actor):
				seen["notice"] = true
			case strings.HasPrefix(s, personEvent+" ") && strings.Contains(s, vault):
				if strings.Contains(s, reason) {
					t.Fatalf("the person got the Admins' notice: %s", s)
				}
				seen["access"] = true
			}
			return seen["notice"] && seen["access"]
		})
	}
	step("admin_member_add", "vault.access", m.put(m.lps, vault, "bob", editor))
	step("admin_member_role", "vault.access", m.put(m.lps, vault, "bob", viewer))
	step("admin_member_remove", "vault.revoked", m.del(m.lps, vault, "bob"))
	// Not a plain member, and not the actor.
	time.Sleep(300 * time.Millisecond)
	for _, u := range []string{"carol", "owner"} {
		for len(feeds[u]) > 0 {
			if s := <-feeds[u]; strings.Contains(s, "admin_member_") {
				t.Fatalf("%s heard %s", u, s)
			}
		}
	}
}

func TestAdminMembers_AuditHasNoPaths(t *testing.T) {
	m := newMemEnv(t)
	vault := m.book("alice", map[string]any{})
	if r := m.do("alice", "POST", "/api/vaults/"+vault+"/notes", map[string]any{"title": "Segredo", "body": "x\n"}); r.status != 201 {
		t.Fatalf("note: %d %s", r.status, r.raw)
	}
	viewer, editor := m.roleID("alice", vault, "Viewer"), m.roleID("alice", vault, "Editor")
	want(t, "add", m.put(m.lps, vault, "bob", viewer), 201, "")
	want(t, "change", m.put(m.lps, vault, "bob", editor), 200, "")
	want(t, "remove", m.del(m.lps, vault, "bob"), 204, "")
	keys := []string{
		"actor member_user_id role role_id token_id via",
		"actor member_user_id role_id_new role_id_old role_new role_old token_id via",
		"actor member_user_id role role_id token_id via",
	}
	rows := m.memberAudit(vault)
	if len(rows) != 3 {
		t.Fatalf("%d rows", len(rows))
	}
	for i, r := range rows {
		got := map[string]string{}
		for k, v := range r.payload {
			s, _ := v.(string)
			got[k] = s
		}
		var names []string
		for _, k := range strings.Fields("actor member_user_id role role_id role_id_new role_id_old role_new role_old token_id via") {
			if _, ok := got[k]; ok {
				names = append(names, k)
			}
		}
		if len(names) != len(got) || strings.Join(names, " ") != keys[i] {
			t.Fatalf("row %d: %s", i, r.raw)
		}
		if r.action != []string{"member.add", "member.role_change", "member.remove"}[i] || r.user == nil || *r.user != m.id("owner") ||
			got["actor"] != "admin" || got["via"] != "admin" || got["token_id"] == "" || got["member_user_id"] != m.id("bob").String() {
			t.Fatalf("row %d: %s %s", i, r.action, r.raw)
		}
	}
	if p := rows[1].payload; p["role_old"] != "Viewer" || p["role_new"] != "Editor" || p["role_id_old"] != viewer || p["role_id_new"] != editor {
		t.Fatalf("role change: %s", rows[1].raw)
	}
	// The book's own Admins read it.
	if r := m.do("alice", "GET", "/api/vaults/"+vault+"/audit", nil); r.status != 200 || strings.Count(r.raw, `"via":"admin"`) != 3 {
		t.Fatalf("book audit: %d %s", r.status, r.raw)
	}
	var by int
	if err := m.pool.QueryRow(m.ctx, `SELECT count(*) FROM access_history WHERE actor_id = $1`, m.id("owner")).Scan(&by); err != nil || by == 0 {
		t.Fatalf("access_history rows naming the admin: %d %v", by, err)
	}
}

func TestAdminMembers_DisabledAndArchived(t *testing.T) {
	m := newMemEnv(t)
	vault := m.book("alice", map[string]any{})
	viewer, editor := m.roleID("alice", vault, "Viewer"), m.roleID("alice", vault, "Editor")
	m.addMember(vault, "bob", editor)
	m.exec(`UPDATE users SET disabled_at = NOW() WHERE username IN ('bob', 'carol')`)
	if r := want(t, "add disabled", m.put(m.lps, vault, "carol", viewer), 409, "conflict"); r.str("detail") != "the account is disabled" {
		t.Fatalf("detail: %s", r.raw)
	}
	want(t, "narrow disabled", m.put(m.lps, vault, "bob", viewer), 200, "")
	want(t, "widen disabled", m.put(m.lps, vault, "bob", editor), 409, "conflict")
	want(t, "remove disabled", m.del(m.lps, vault, "bob"), 204, "")

	m.exec(`UPDATE users SET disabled_at = NULL`)
	m.addMember(vault, "bob", editor)
	m.exec(`UPDATE vaults SET archived_at = NOW() WHERE id = $1`, vault)
	want(t, "add on archived", m.put(m.fresh, vault, "carol", viewer), 423, "vault_archived")
	want(t, "narrow on archived", m.put(m.lps, vault, "bob", viewer), 423, "vault_archived")
	want(t, "remove on archived", m.del(m.lps, vault, "bob"), 204, "")
}

func TestAdminMembers_PendingInviteCleared(t *testing.T) {
	m := newMemEnv(t)
	vault, other := m.book("alice", map[string]any{}), m.book("alice", map[string]any{})
	for i, v := range []string{vault, other} {
		for _, u := range []string{"bob", "carol"} {
			m.exec(`INSERT INTO invites (token, vault_id, inviter_user_id, role_id, expires_at, invitee_user_id) VALUES ($1, $2, $3, $4, NOW() + INTERVAL '1 day', $5)`,
				fmt.Sprintf("tok-%d-%s", i, u), v, m.id("alice"), m.roleID("alice", v, "Viewer"), m.id(u))
		}
	}
	want(t, "add", m.put(m.lps, vault, "bob", m.roleID("alice", vault, "Editor")), 201, "")
	var left string
	if err := m.pool.QueryRow(m.ctx, `SELECT string_agg(token, ' ' ORDER BY token) FROM invites`).Scan(&left); err != nil || left != "tok-0-carol tok-1-bob tok-1-carol" {
		t.Fatalf("invites left: %q %v", left, err)
	}
	var by uuid.UUID
	if err := m.pool.QueryRow(m.ctx, `SELECT invited_by FROM vault_members WHERE vault_id = $1 AND user_id = $2`, vault, m.id("bob")).Scan(&by); err != nil || by != m.id("owner") {
		t.Fatalf("invited_by: %s %v", by, err)
	}
}

// ---- GET /admin/v1/users/{id}/books ------------------------------------------------------

func (m *memEnv) books(user, query string) (entResp, map[string]map[string]any) {
	m.t.Helper()
	r := want(m.t, "books of "+user, m.admin(m.lpa, "GET", "/admin/v1/users/"+m.id(user).String()+"/books"+query, nil), 200, "")
	out := map[string]map[string]any{}
	for _, x := range r.body["items"].([]any) {
		b := x.(map[string]any)
		out[b["vault"].(map[string]any)["slug"].(string)] = b
	}
	return r, out
}

func compact(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestAdminUserBooks_DirectGroupsOrg(t *testing.T) {
	m := newMemEnv(t)
	eng := m.group("eng", nil)
	web := m.group("web", &eng)
	m.join(eng, "alice", "owner")
	m.join(web, "bob", "member")
	team := m.book("alice", map[string]any{"slug": "b-team", "name": "Time", "kind": "group", "group_id": eng, "grant_role": "Editor"})
	wide := m.book("boss", map[string]any{"slug": "c-wide", "kind": "org"})
	plain := m.book("carol", map[string]any{"slug": "a-plain"})
	// A followed book, written straight to the stores: no resolver has
	// cached it before it follows. Home's document knows no bob, so his
	// local row gives nothing.
	followed := uuid.NewString()
	m.exec(`INSERT INTO vaults (id, slug, name, created_by, owner_user_id) VALUES ($1, 'd-followed', 'Followed', $2, $2)`, followed, m.id("bob"))
	if _, err := pg.NewRoleStore(m.pool).SeedForVault(m.ctx, uuid.MustParse(followed)); err != nil {
		t.Fatal(err)
	}
	m.exec(`INSERT INTO vault_members (vault_id, user_id, role_id, joined_at) SELECT $1, $2, id, NOW() FROM vault_roles WHERE vault_id = $1 AND name = 'Admin'`, followed, m.id("bob"))
	m.fed(followed, "follower", "replica", "active")
	m.exec(`INSERT INTO replicated_control_state (vault_id, seq, state) VALUES ($1, 1, '{"members":[],"roles":[]}')`, followed)
	m.addMember(team, "bob", m.roleID("alice", team, "Viewer"))
	m.addMember(plain, "bob", m.roleID("carol", plain, "Viewer"))
	m.exec(`UPDATE vaults SET read_only = TRUE WHERE id = $1`, team)
	want(t, "org grant", m.admin(m.lps, "PUT", "/admin/v1/vaults/"+wide+"/grants", map[string]any{"subject_kind": "org", "role_id": m.roleID("boss", wide, "Viewer")}), 201, "")

	r, got := m.books("bob", "")
	if len(got) != 4 || r.body["next_cursor"] != nil {
		t.Fatalf("books: %s", r.raw)
	}
	b := got["b-team"]
	ref := func(book, name string) string {
		return `{"id":"` + m.roleID(map[string]string{team: "alice", wide: "boss", plain: "carol"}[book], book, name) + `","name":"` + name + `"}`
	}
	if compact(b["direct"]) != ref(team, "Viewer") || b["level"] != "comment" || compact(b["via"]) != `["direct","group:eng"]` ||
		compact(b["ceilings"]) != `["read_only_book"]` || b["org"] != nil || b["managed"] != true || b["managed_reason"] != nil || b["owner"] != false ||
		compact(b["groups"]) != `[{"group":{"id":"`+eng.String()+`","name":"eng","slug":"eng"},"inherited":true,"role":`+ref(team, "Editor")+`}]` ||
		compact(b["vault"]) != `{"id":"`+team+`","kind":"group","name":"Time","slug":"b-team"}` {
		t.Fatalf("team: %s", compact(b))
	}
	if b = got["c-wide"]; compact(b["org"]) != `{"role":`+ref(wide, "Viewer")+`}` || b["direct"] != nil || compact(b["groups"]) != `[]` || compact(b["via"]) != `["org"]` {
		t.Fatalf("wide: %s", compact(b))
	}
	if b = got["a-plain"]; compact(b["direct"]) != ref(plain, "Viewer") || b["level"] != "read" || b["managed"] != true {
		t.Fatalf("plain: %s", compact(b))
	}
	if b = got["d-followed"]; b["managed"] != false || b["managed_reason"] != "federated" || b["level"] != "none" || compact(b["via"]) != `[]` {
		t.Fatalf("followed: %s", compact(b))
	}
	// The owner of the owning group reaches it as seed Admin.
	_, al := m.books("alice", "?q=TIM")
	if len(al) != 1 || al["b-team"]["level"] != "admin" || al["b-team"]["owner"] != true ||
		!strings.Contains(compact(al["b-team"]["groups"]), `"role":`+ref(team, "Admin")) {
		t.Fatalf("alice: %s", compact(al))
	}
	// Pages by slug.
	var order []string
	cursor := ""
	for range 5 {
		r, page := m.books("bob", "?limit=3&cursor="+url.QueryEscape(cursor))
		for _, x := range r.body["items"].([]any) {
			order = append(order, x.(map[string]any)["vault"].(map[string]any)["slug"].(string))
		}
		if len(page) > 3 {
			t.Fatalf("page of %d", len(page))
		}
		if cursor = r.str("next_cursor"); cursor == "" {
			break
		}
	}
	if s := strings.Join(order, " "); s != "a-plain b-team c-wide d-followed" {
		t.Fatalf("pages: %s", s)
	}
	base := "/admin/v1/users/" + m.id("bob").String() + "/books"
	want(t, "bad cursor", m.admin(m.lpa, "GET", base+"?cursor=x", nil), 400, "validation_failed")
	want(t, "bad limit", m.admin(m.lpa, "GET", base+"?limit=0", nil), 400, "validation_failed")
	want(t, "no token", m.admin("", "GET", base, nil), 401, "unauthorized")
	want(t, "unknown account", m.admin(m.lpa, "GET", "/admin/v1/users/"+uuid.NewString()+"/books", nil), 404, "not_found")
}

func TestAdminUserBooks_PersonalMetadataOnly(t *testing.T) {
	m := newMemEnv(t)
	diary := m.book("alice", map[string]any{"slug": "diary", "kind": "personal"})
	if r := m.do("alice", "POST", "/api/vaults/"+diary+"/notes", map[string]any{"title": "Segredo", "body": "x\n"}); r.status != 201 {
		t.Fatalf("note: %d %s", r.status, r.raw)
	}
	r, got := m.books("alice", "")
	if b := got["diary"]; b["managed_reason"] != "personal" || b["managed"] != false || b["owner"] != true || b["level"] != "admin" {
		t.Fatalf("own: %s", r.raw)
	}
	if strings.Contains(strings.ToLower(r.raw), "segredo") {
		t.Fatalf("content leaked: %s", r.raw)
	}
	// A stray member row does not show the book to anyone else.
	m.exec(`INSERT INTO vault_members (vault_id, user_id, role_id, joined_at) SELECT $1, $2, id, NOW() FROM vault_roles WHERE vault_id = $1 AND name = 'Viewer'`, diary, m.id("bob"))
	if r, got := m.books("bob", ""); len(got) != 0 {
		t.Fatalf("bob: %s", r.raw)
	}
}

func TestAdminUserBooks_NoOrg(t *testing.T) {
	e := newRegEnv(t, "invite-only")
	alice := e.public("", "POST", "/api/auth/login", map[string]string{"username": "alice", "password": entPassword}).str("token")
	if v := e.public(alice, "POST", "/api/vaults", map[string]string{"slug": "team", "name": "Team"}); v.status != 201 {
		t.Fatalf("book: %d %s", v.status, v.raw)
	}
	var id string
	if err := e.pool.QueryRow(e.ctx, `SELECT id::text FROM users WHERE username = 'alice'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	r := e.panel(e.login(), "GET", "/admin/v1/users/"+id+"/books", nil)
	items, _ := r.body["items"].([]any)
	if r.status != 200 || len(items) != 1 {
		t.Fatalf("books: %d %s", r.status, r.raw)
	}
	b := items[0].(map[string]any)
	direct, _ := b["direct"].(map[string]any)
	if b["owner"] != true || b["level"] != "admin" || direct["name"] != "Admin" || compact(b["groups"]) != `[]` || b["org"] != nil || b["managed"] != true {
		t.Fatalf("book: %s", compact(b))
	}
}

// TestOrg_SelfAddKeepsOwnerAndSoleAdmin: self-add can lower one's own
// role, so it keeps the guards of the member routes.
func TestOrg_SelfAddKeepsOwnerAndSoleAdmin(t *testing.T) {
	m := newMemEnv(t)
	vault := m.book("owner", map[string]any{"kind": "org"})
	m.stepUp("boss")
	self := func(role string) entResp {
		return m.admin(m.lps, "POST", "/admin/v1/vaults/"+vault+"/self-add", map[string]any{"role": role})
	}
	boss := func(role string) entResp {
		return m.do("boss", "POST", "/api/org/books/"+vault+"/self-add", map[string]any{"role": role})
	}
	audits := func() int {
		n := 0
		for _, a := range m.auditActions(vault) {
			if a == "org.self_add" {
				n++
			}
		}
		return n
	}
	want(t, "owner lowers itself", self("Viewer"), 409, "owner_protected")
	want(t, "owner, same role", self("Admin"), 204, "")
	if d := m.direct(vault, "owner"); d != "Admin" || audits() != 0 {
		t.Fatalf("owner is %q, %d audits", d, audits())
	}
	want(t, "unknown role", self("Nope"), 422, "unknown_role")
	for _, r := range []string{"Viewer", "Admin", "Viewer", "Admin"} {
		want(t, "boss to "+r, boss(r), 204, "")
	}
	if audits() != 4 {
		t.Fatalf("%d audits", audits())
	}
	m.exec(`DELETE FROM vault_members WHERE vault_id = $1 AND user_id = $2`, vault, m.id("owner"))
	want(t, "owner comes back too low", self("Viewer"), 409, "owner_protected")
	want(t, "only Admin lowers itself", boss("Viewer"), 409, "sole_admin")
	want(t, "owner comes back", self("Admin"), 204, "")
	var by *uuid.UUID
	if err := m.pool.QueryRow(m.ctx, `SELECT invited_by FROM vault_members WHERE vault_id = $1 AND user_id = $2`, vault, m.id("owner")).Scan(&by); err != nil || by != nil {
		t.Fatalf("invited_by %v %v", by, err)
	}

	m.exec(`UPDATE vaults SET archived_at = NOW() WHERE id = $1`, vault)
	want(t, "archived", boss("Viewer"), 423, "vault_archived")
	m.exec(`UPDATE vaults SET archived_at = NULL WHERE id = $1`, vault)
	m.fed(vault, "follower", "replica", "active")
	want(t, "follower", boss("Viewer"), 409, "federated")
	if m.direct(vault, "boss") != "Admin" {
		t.Fatal("a refused self-add changed the role")
	}
	std := m.book("alice", map[string]any{})
	want(t, "standard book", m.admin(m.lps, "POST", "/admin/v1/vaults/"+std+"/self-add", map[string]any{"role": "Viewer"}), 409, "book_kind")
}

// TestAdmin_BookAccessThroughGroupsNeedsStepUp: every way a book's
// access or ownership moves through a group asks for a fresh password.
func TestAdmin_BookAccessThroughGroupsNeedsStepUp(t *testing.T) {
	m := newMemEnv(t)
	g, g2, empty := m.group("eng", nil), m.group("ops", nil), m.group("none", nil)
	m.join(g, "alice", "owner")
	m.join(g, "bob", "owner")
	vault := m.book("alice", map[string]any{"kind": "group", "group_id": g})
	member := func(g uuid.UUID, user string) string {
		return "/admin/v1/groups/" + g.String() + "/members/" + m.id(user).String()
	}
	owner := map[string]any{"role": "owner"}
	feed := m.sse("alice")
	waitEvent(t, feed, 3*time.Second, func(s string) bool { return strings.HasPrefix(s, "hello") })

	// Group owners. A group without books asks nothing.
	want(t, "owner of an empty group", m.admin(m.fresh, "PUT", member(empty, "carol"), owner), 204, "")
	want(t, "plain member", m.admin(m.fresh, "PUT", member(g, "carol"), map[string]any{"role": "member"}), 204, "")
	want(t, "group owner", m.admin(m.fresh, "PUT", member(g, "carol"), owner), 428, "step_up_required")
	want(t, "group owner, stepped up", m.admin(m.lps, "PUT", member(g, "carol"), owner), 204, "")
	want(t, "group owner again", m.admin(m.fresh, "PUT", member(g, "carol"), owner), 204, "")
	pub := "/api/groups/" + g.String() + "/members/"
	want(t, "back to member", m.do("alice", "PUT", pub+m.id("carol").String(), map[string]any{"role": "member"}), 204, "")
	want(t, "group owner, public", m.do("alice", "PUT", pub+m.id("carol").String(), owner), 428, "step_up_required")

	// The owning group.
	path := "/admin/v1/vaults/" + vault
	move := func(to uuid.UUID, role string) map[string]any {
		b := map[string]any{"kind": "group", "group_id": to}
		if role != "" {
			b["grant_role"] = role
		}
		return b
	}
	want(t, "move the book", m.admin(m.fresh, "PATCH", path, move(g2, "")), 428, "step_up_required")
	want(t, "move the book, lpa_", m.admin(m.lpa, "PATCH", path, move(g2, "")), 403, "session_required")
	want(t, "to the organization, lpa_", m.admin(m.lpa, "PATCH", path, map[string]any{"kind": "org"}), 403, "session_required")
	want(t, "sensitive grant_role", m.admin(m.fresh, "PATCH", path, move(g2, "Admin")), 428, "step_up_required")
	var now uuid.UUID
	if err := m.pool.QueryRow(m.ctx, `SELECT owner_group_id FROM vaults WHERE id = $1`, vault).Scan(&now); err != nil || now != g {
		t.Fatalf("a refused move happened: %v %v", now, err)
	}
	if r := m.admin(m.lps, "PATCH", path, move(g2, "Admin")); r.status/100 != 2 {
		t.Fatalf("move, stepped up: %d %s", r.status, r.raw)
	}
	waitEvent(t, feed, 5*time.Second, func(s string) bool {
		return strings.HasPrefix(s, "vault.access ") && strings.Contains(s, `"reason":"book_group_change"`) && strings.Contains(s, vault)
	})
	if r := m.admin(m.lps, "PATCH", path, move(g, "")); r.status/100 != 2 {
		t.Fatalf("move back: %d %s", r.status, r.raw)
	}

	// Leaving a group that takes a book along.
	want(t, "remove who owns nothing", m.admin(m.fresh, "DELETE", member(g, "carol"), nil), 204, "")
	want(t, "remove the book's owner", m.admin(m.fresh, "DELETE", member(g, "alice"), nil), 428, "step_up_required")
	want(t, "remove the book's owner, public", m.do("bob", "DELETE", pub+m.id("alice").String(), nil), 428, "step_up_required")
	var rows int
	if err := m.pool.QueryRow(m.ctx, `SELECT count(*) FROM group_members gm JOIN vaults v ON v.owner_user_id = gm.user_id WHERE gm.group_id = $1 AND v.id = $2`, g, vault).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("a refused removal left %d rows (%v)", rows, err)
	}
	want(t, "remove the book's owner, stepped up", m.admin(m.lps, "DELETE", member(g, "alice"), nil), 204, "")
}

// TestGrants_SelfServingGrantsNotify: a grant to the organization or to a
// group of the actor tells the book's other Admins.
func TestGrants_SelfServingGrantsNotify(t *testing.T) {
	m := newMemEnv(t)
	top := m.group("top", nil)
	mine, other := m.group("mine", &top), m.group("other", nil)
	m.join(mine, "owner", "member")
	m.join(other, "alice", "owner")
	vault := m.book("alice", map[string]any{"kind": "group", "group_id": other})
	viewer := m.roleID("alice", vault, "Viewer")
	feed := m.sse("alice")
	waitEvent(t, feed, 3*time.Second, func(s string) bool { return strings.HasPrefix(s, "hello") })
	grant := func(body map[string]any) {
		t.Helper()
		body["role_id"] = viewer
		if r := m.admin(m.lps, "PUT", "/admin/v1/vaults/"+vault+"/grants", body); r.status/100 != 2 {
			t.Fatalf("grant: %d %s", r.status, r.raw)
		}
	}
	notice := func(s string) bool {
		return strings.HasPrefix(s, "vault.access ") && strings.Contains(s, `"reason":"grant_to_`)
	}
	third := m.group("third", nil)
	grant(map[string]any{"subject_kind": "group", "subject_id": third})                   // not the actor's: silent
	grant(map[string]any{"subject_kind": "group", "subject_id": top, "no_inherit": true}) // stops above it: silent
	for _, c := range []struct {
		body   map[string]any
		reason string
	}{
		{map[string]any{"subject_kind": "group", "subject_id": mine}, "grant_to_own_group"},
		{map[string]any{"subject_kind": "org"}, "grant_to_org"},
		{map[string]any{"subject_kind": "group", "subject_id": top}, "grant_to_own_group"},
	} {
		grant(c.body)
		if ev := waitEvent(t, feed, 5*time.Second, notice); !strings.Contains(ev, `"`+c.reason+`"`) {
			t.Fatalf("%v: %s", c.body, ev)
		}
	}
}

// TestAdmin_TokenCannotResetServerAdminMFA: like the password.
func TestAdmin_TokenCannotResetServerAdminMFA(t *testing.T) {
	t.Setenv("LUMI_SECRET_KEY", testSecretKey)
	m := newMemEnv(t)
	m.enrolTOTP("alice")
	m.exec(`UPDATE users SET server_admin = TRUE WHERE id = $1`, m.id("alice"))
	path := "/admin/v1/users/" + m.id("alice").String() + "/mfa/reset"
	body := map[string]string{"username": "alice"}
	want(t, "server admin, lpa_", m.admin(m.lpa, "POST", path, body), 403, "session_required")
	if r := m.login("alice"); r.str("token") != "" {
		t.Fatalf("the second factor is gone: %s", r.raw)
	}
	m.exec(`UPDATE users SET server_admin = FALSE WHERE id = $1`, m.id("alice"))
	want(t, "ordinary account, lpa_", m.admin(m.lpa, "POST", path, body), 200, "")
}
