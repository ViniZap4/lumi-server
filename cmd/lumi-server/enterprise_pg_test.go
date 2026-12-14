package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	fws "github.com/fasthttp/websocket"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"
	"golang.org/x/crypto/bcrypt"

	"github.com/ViniZap4/lumi-server/internal/access"
	"github.com/ViniZap4/lumi-server/internal/admin"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/groups"
	"github.com/ViniZap4/lumi-server/internal/orgs"
	"github.com/ViniZap4/lumi-server/internal/storage/fs"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
)

// End-to-end tests of wave E1 (docs/SPEC-ENTERPRISE.md §19) on Postgres.
// Each test gets its own database: the organization is a singleton.
// Needs LUMI_TEST_DATABASE_URL (a role that may CREATE DATABASE).

const entPassword = "e1-pass-correct-1"

type entEnv struct {
	t      *testing.T
	ctx    context.Context
	pool   *pgxpool.Pool
	pg     *pg.EnterpriseStore
	app    *fiber.App
	fsMgr  *fs.Manager
	base   string // real listener, for WS and SSE
	orgs   *orgs.Service
	groups *groups.Service
	sys    orgs.Actor // server admin standing (the admin API's actor)
	users  map[string]domain.User
	tokens map[string]string
	exec   func(sql string, args ...any)
	admin  func() (*fiber.App, string)
}

// freshDB creates a throwaway database next to the one in dsn.
func freshDB(t *testing.T, dsn string) string {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	name := "lumi_e1_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		_ = conn.Close(ctx)
		t.Skipf("cannot create a test database: %v", err)
	}
	_ = conn.Close(ctx)
	t.Cleanup(func() {
		c, err := pgx.Connect(context.Background(), dsn)
		if err != nil {
			return
		}
		defer c.Close(context.Background())
		_, _ = c.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

// newEnt builds the app on a fresh database with users owner (org owner),
// boss (org admin), alice, bob, carol (members) and gina (guest), and an
// organization.
func newEnt(t *testing.T) *entEnv {
	t.Helper()
	root := os.Getenv("LUMI_TEST_DATABASE_URL")
	if root == "" {
		t.Skip("LUMI_TEST_DATABASE_URL not set")
	}
	dsn := freshDB(t, root)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := pg.Migrate(ctx, dsn, "../../migrations"); err != nil {
		t.Fatal(err)
	}
	pool, err := pg.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	fsMgr, err := fs.NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config{publicBaseURL: "https://e1.test", registration: "invite-only", auditRetentionDays: 30, faviconCacheDir: t.TempDir()}
	app, drain, shutdown, err := buildApp(ctx, cfg, zerolog.Nop(), pool, fsMgr)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.Listener(ln) }()
	t.Cleanup(func() {
		drain()
		_ = shutdown(context.Background())
		_ = app.Shutdown()
		cancel()
		pool.Close()
	})

	store := pg.NewEnterpriseStore(pool)
	osvc := orgs.NewService(store, pg.NewVaultStore(pool), access.NewResolver(store), orgs.NewStepUps())
	e := &entEnv{
		t: t, ctx: ctx, pool: pool, pg: store, app: app, fsMgr: fsMgr, base: "http://" + ln.Addr().String(),
		orgs: osvc, groups: groups.NewService(store, osvc),
		users: map[string]domain.User{}, tokens: map[string]string{},
	}
	e.exec = func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte(entPassword), 4)
	us := pg.NewUserStore(pool)
	for _, n := range []string{"owner", "boss", "alice", "bob", "carol", "gina"} {
		u := domain.User{ID: uuid.New(), Username: n, DisplayName: n, PasswordHash: string(hash), CreatedAt: time.Now()}
		if err := us.Create(ctx, u); err != nil {
			t.Fatal(err)
		}
		e.users[n] = u
	}
	e.sys = orgs.Actor{UserID: e.users["owner"].ID, ServerAdmin: true, StepUp: true}
	if _, err := osvc.CreateOrg(ctx, e.sys, orgs.CreateOrgInput{Name: "Acme", Slug: "acme", DefaultRole: "member",
		AuditRetentionDays: 365, Owners: []uuid.UUID{e.users["owner"].ID}}); err != nil {
		t.Fatal(err)
	}
	if err := osvc.SetMemberRole(ctx, e.sys, e.users["boss"].ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := osvc.SetMemberRole(ctx, e.sys, e.users["gina"].ID, "guest"); err != nil {
		t.Fatal(err)
	}
	for n := range e.users {
		r := e.do(n, "POST", "/api/auth/login", map[string]string{"username": n, "password": entPassword})
		e.tokens[n] = r.str("token")
		if e.tokens[n] == "" {
			t.Fatalf("login %s: %d %v", n, r.status, r.body)
		}
	}
	e.admin = func() (*fiber.App, string) {
		svc, err := buildCLIAdmin(ctx, cfg, zerolog.Nop(), pool, fsMgr)
		if err != nil {
			t.Fatal(err)
		}
		secret, _, err := svc.CreateToken(ctx, admin.Actor{}, "e1", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		h := &admin.HTTP{Service: svc, StartedAt: time.Now(),
			Enterprise: &admin.Enterprise{Orgs: osvc, Groups: e.groups, Store: store}}
		return h.App(), secret
	}
	return e
}

type entResp struct {
	status int
	body   map[string]any
	raw    string
}

func (r entResp) str(k string) string { s, _ := r.body[k].(string); return s }

func (e *entEnv) do(user, method, path string, body any) entResp {
	e.t.Helper()
	return e.call(e.app, "Bearer "+e.tokens[user], method, path, body)
}

func (e *entEnv) call(app *fiber.App, authz, method, path string, body any) entResp {
	e.t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rdr)
	req.Header.Set("Content-Type", "application/json")
	if authz != "Bearer " && authz != "" {
		req.Header.Set("Authorization", authz)
	}
	resp, err := app.Test(req, -1)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := entResp{status: resp.StatusCode, raw: string(raw)}
	_ = json.Unmarshal(raw, &out.body)
	return out
}

func (e *entEnv) stepUp(user string) {
	e.t.Helper()
	if r := e.do(user, "POST", "/api/auth/step-up", map[string]string{"password": entPassword}); r.status/100 != 2 {
		e.t.Fatalf("step-up %s: %d %v", user, r.status, r.body)
	}
}

func (e *entEnv) id(n string) uuid.UUID { return e.users[n].ID }

func (e *entEnv) actor(n string) orgs.Actor { return orgs.Actor{UserID: e.id(n), StepUp: true} }

func (e *entEnv) group(slug string, parent *uuid.UUID) uuid.UUID {
	e.t.Helper()
	g, err := e.groups.Create(e.ctx, e.sys, groups.CreateInput{Slug: slug, Name: slug, ParentID: parent})
	if err != nil {
		e.t.Fatalf("group %s: %v", slug, err)
	}
	return g.ID
}

func (e *entEnv) join(g uuid.UUID, user, role string) {
	e.t.Helper()
	if err := e.groups.SetMember(e.ctx, e.sys, g, e.id(user), role); err != nil {
		e.t.Fatalf("join %s: %v", user, err)
	}
}

// book creates a book as user through the public API.
func (e *entEnv) book(user string, body map[string]any) string {
	e.t.Helper()
	if body["slug"] == nil {
		body["slug"] = "b-" + uuid.NewString()[:8]
	}
	if body["name"] == nil {
		body["name"] = body["slug"]
	}
	r := e.do(user, "POST", "/api/vaults", body)
	if r.status != 201 {
		e.t.Fatalf("create book %v: %d %v", body, r.status, r.body)
	}
	return r.str("id")
}

func (e *entEnv) roleID(user, vault, name string) string {
	e.t.Helper()
	r := e.do(user, "GET", "/api/vaults/"+vault+"/roles", nil)
	list, _ := r.body["roles"].([]any)
	for _, x := range list {
		m, _ := x.(map[string]any)
		if m["name"] == name {
			return m["id"].(string)
		}
	}
	e.t.Fatalf("role %s on %s not found: %d %v", name, vault, r.status, r.body)
	return ""
}

// eventually retries fn until it holds or the deadline passes.
func eventually(t *testing.T, within time.Duration, what string, fn func() bool) {
	t.Helper()
	defer func() {
		if t.Failed() && lastResp != nil {
			t.Logf("last response: %d %s", lastResp.status, lastResp.raw)
		}
	}()
	deadline := time.Now().Add(within)
	for !fn() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within %s", what, within)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// wsOpen mints a ticket and opens a note socket; it returns the conn once
// the server's first frame (SyncStep1) arrived.
func (e *entEnv) wsOpen(user, vault, note, mode string) *fws.Conn {
	e.t.Helper()
	r := e.do(user, "POST", "/api/vaults/"+vault+"/notes/"+note+"/ws-ticket", map[string]string{"mode": mode})
	if r.status != 201 {
		e.t.Fatalf("ticket %s: %d %v", user, r.status, r.body)
	}
	u := strings.Replace(e.base, "http", "ws", 1) + "/api/vaults/" + vault + "/notes/" + note + "/sync?ticket=" + url.QueryEscape(r.str("ticket"))
	conn, _, err := (&fws.Dialer{HandshakeTimeout: 2 * time.Second}).Dial(u, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := conn.ReadMessage(); err != nil {
		e.t.Fatalf("first frame: %v", err)
	}
	return conn
}

// wsClose waits for the socket's close code (0 on timeout).
func wsClose(conn *fws.Conn, within time.Duration) (int, time.Duration) {
	start := time.Now()
	_ = conn.SetReadDeadline(start.Add(within))
	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			var ce *fws.CloseError
			if errors.As(err, &ce) {
				return ce.Code, time.Since(start)
			}
			return 0, time.Since(start)
		}
	}
}

// sse opens the account feed and returns a channel of "event: data" lines.
func (e *entEnv) sse(user string) <-chan string {
	e.t.Helper()
	ctx, cancel := context.WithCancel(e.ctx)
	e.t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, "GET", e.base+"/api/events", nil)
	req.Header.Set("Authorization", "Bearer "+e.tokens[user])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		e.t.Fatalf("events %s: %d", user, resp.StatusCode)
	}
	out := make(chan string, 64)
	go func() {
		defer resp.Body.Close()
		sc := bufio.NewScanner(resp.Body)
		var ev string
		for sc.Scan() {
			line := sc.Text()
			switch {
			case strings.HasPrefix(line, "event:"):
				ev = strings.TrimSpace(line[6:])
			case strings.HasPrefix(line, "data:"):
				select {
				case out <- ev + " " + strings.TrimSpace(line[5:]):
				default:
				}
			}
		}
	}()
	return out
}

func waitEvent(t *testing.T, ch <-chan string, within time.Duration, match func(string) bool) string {
	t.Helper()
	deadline := time.After(within)
	var seen []string
	for {
		select {
		case s := <-ch:
			if match(s) {
				return s
			}
			seen = append(seen, s)
		case <-deadline:
			t.Fatalf("no matching event within %s; saw %q", within, seen)
			return ""
		}
	}
}

func (e *entEnv) auditActions(vault string) []string {
	rows, err := e.pool.Query(e.ctx, `SELECT action FROM audit_log WHERE vault_id = $1 ORDER BY id`, vault)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		_ = rows.Scan(&a)
		out = append(out, a)
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- tests ---

// §19 acceptance: an Editor grant on a group reaches its sub-group; a
// Viewer grant refuses REST writes (403) and closes the edit socket 4403.
func TestE1_SubGroupEditorThenViewer(t *testing.T) {
	e := newEnt(t)
	eng := e.group("eng", nil)
	web := e.group("web", &eng)
	e.join(eng, "alice", "owner")
	e.join(web, "bob", "member")
	vault := e.book("alice", map[string]any{"kind": "group", "group_id": eng, "grant_role": "Editor"})

	var note string
	eventually(t, 5*time.Second, "sub-group editor can write", func() bool {
		r := e.do("bob", "POST", "/api/vaults/"+vault+"/notes", map[string]any{"title": "Plan", "body": "x\n"})
		note = r.str("id")
		return r.status == 201
	})
	r := e.do("bob", "GET", "/api/vaults/"+vault, nil)
	acc, _ := r.body["access"].(map[string]any)
	if r.status != 200 || acc["level"] != "edit" || !strings.Contains(fmt.Sprint(acc["via"]), "group:eng") {
		t.Fatalf("access summary: %d %v", r.status, r.body)
	}
	conn := e.wsOpen("bob", vault, note, "edit")
	defer conn.Close()

	viewer := e.roleID("alice", vault, "Viewer")
	if r := e.do("alice", "PUT", "/api/vaults/"+vault+"/grants", map[string]any{"subject_kind": "group", "subject_id": eng, "role_id": viewer}); r.status/100 != 2 {
		t.Fatalf("downgrade grant: %d %v", r.status, r.body)
	}
	if code, took := wsClose(conn, 5*time.Second); code != 4403 {
		t.Fatalf("edit socket after downgrade: close %d after %s, want 4403 within 5s", code, took)
	}
	if r := e.do("bob", "POST", "/api/vaults/"+vault+"/notes", map[string]any{"title": "No"}); r.status != 403 {
		t.Fatalf("viewer write: %d %v", r.status, r.body)
	}
	if r := e.do("bob", "POST", "/api/vaults/"+vault+"/notes/"+note+"/ws-ticket", map[string]string{"mode": "edit"}); r.status != 403 {
		t.Fatalf("viewer edit ticket: %d %v", r.status, r.body)
	}
	if r := e.do("bob", "GET", "/api/vaults/"+vault+"/notes/"+note+"/content", nil); r.status != 200 {
		t.Fatalf("viewer read: %d %v", r.status, r.body)
	}
}

// §6.7: removing a member from the group closes their socket within 5 s
// and the feed tells them (vault.access / vault.revoked).
func TestRevocation_GroupRemovalClosesWSWithin5s(t *testing.T) {
	e := newEnt(t)
	g := e.group("ops", nil)
	e.join(g, "alice", "owner")
	e.join(g, "bob", "member")
	vault := e.book("alice", map[string]any{"kind": "group", "group_id": g, "grant_role": "Editor"})
	var note string
	eventually(t, 5*time.Second, "member writes", func() bool {
		r := e.do("bob", "POST", "/api/vaults/"+vault+"/notes", map[string]any{"title": "Run", "body": "x\n"})
		note = r.str("id")
		return r.status == 201
	})
	feed := e.sse("bob")
	waitEvent(t, feed, 3*time.Second, func(s string) bool { return strings.HasPrefix(s, "hello") })
	conn := e.wsOpen("bob", vault, note, "edit")
	defer conn.Close()

	start := time.Now()
	if err := e.groups.RemoveMember(e.ctx, e.sys, g, e.id("bob")); err != nil {
		t.Fatal(err)
	}
	code, took := wsClose(conn, 5*time.Second)
	if code < 4400 || code > 4404 {
		t.Fatalf("socket after removal: close %d after %s, want 440x within 5s", code, took)
	}
	ev := waitEvent(t, feed, 5*time.Second-time.Since(start)+time.Second, func(s string) bool {
		return (strings.HasPrefix(s, "vault.access") || strings.HasPrefix(s, "vault.revoked")) && strings.Contains(s, vault)
	})
	t.Logf("closed %d after %s; feed: %s", code, took, ev)
	if r := e.do("bob", "GET", "/api/vaults/"+vault, nil); r.status != 404 {
		t.Fatalf("book after removal: %d %v", r.status, r.body)
	}
}

func (e *entEnv) addMember(vault, user, roleID string) {
	e.t.Helper()
	if err := pg.NewMemberStore(e.pool).Add(e.ctx, domain.Member{VaultID: uuid.MustParse(vault), UserID: e.id(user),
		RoleID: uuid.MustParse(roleID), JoinedAt: time.Now()}); err != nil {
		e.t.Fatal(err)
	}
}

// §6.5: a grant never hands out more than the granter holds, and a
// granter may not touch a grant above their own role.
func TestGrants_NoEscalation(t *testing.T) {
	e := newEnt(t)
	g := e.group("sales", nil)
	vault := e.book("alice", map[string]any{})
	r := e.do("alice", "POST", "/api/vaults/"+vault+"/roles", map[string]any{"name": "Steward",
		"capabilities": []string{"note.read", "note.create", "note.edit", "members.manage"}})
	if r.status != 201 {
		t.Fatalf("role: %d %v", r.status, r.body)
	}
	e.addMember(vault, "carol", r.str("id"))
	e.stepUp("carol")
	adminRole, editor, viewer := e.roleID("alice", vault, "Admin"), e.roleID("alice", vault, "Editor"), e.roleID("alice", vault, "Viewer")
	eventually(t, 5*time.Second, "steward sees grants", func() bool {
		return e.do("carol", "GET", "/api/vaults/"+vault+"/grants", nil).status == 200
	})
	if r := e.do("carol", "PUT", "/api/vaults/"+vault+"/grants", map[string]any{"subject_kind": "group", "subject_id": g, "role_id": adminRole}); r.status != 403 {
		t.Fatalf("grant Admin by a steward: %d %v", r.status, r.body)
	}
	// Editor holds note.delete/move/comment, which the steward lacks.
	if r := e.do("carol", "PUT", "/api/vaults/"+vault+"/grants", map[string]any{"subject_kind": "group", "subject_id": g, "role_id": editor}); r.status != 403 {
		t.Fatalf("grant Editor by a steward: %d %v", r.status, r.body)
	}
	r = e.do("carol", "PUT", "/api/vaults/"+vault+"/grants", map[string]any{"subject_kind": "group", "subject_id": g, "role_id": viewer})
	if r.status/100 != 2 {
		t.Fatalf("grant Viewer by a steward: %d %v", r.status, r.body)
	}
	// The owner raises it to Admin; the steward may no longer change or drop it.
	r = e.do("alice", "PUT", "/api/vaults/"+vault+"/grants", map[string]any{"subject_kind": "group", "subject_id": g, "role_id": adminRole})
	if r.status == 428 {
		e.stepUp("alice")
		r = e.do("alice", "PUT", "/api/vaults/"+vault+"/grants", map[string]any{"subject_kind": "group", "subject_id": g, "role_id": adminRole})
	}
	if r.status/100 != 2 {
		t.Fatalf("owner grants Admin: %d %v", r.status, r.body)
	}
	gid, _ := r.body["id"].(string)
	if r := e.do("carol", "PUT", "/api/vaults/"+vault+"/grants", map[string]any{"subject_kind": "group", "subject_id": g, "role_id": viewer}); r.status != 403 {
		t.Fatalf("steward lowers an Admin grant: %d %v", r.status, r.body)
	}
	if gid != "" {
		if r := e.do("carol", "DELETE", "/api/vaults/"+vault+"/grants/"+gid, nil); r.status != 403 {
			t.Fatalf("steward drops an Admin grant: %d %v", r.status, r.body)
		}
	}
	// A plain member (no members.manage) grants nothing.
	e.addMember(vault, "bob", editor)
	if r := e.do("bob", "PUT", "/api/vaults/"+vault+"/grants", map[string]any{"subject_kind": "org", "role_id": viewer}); r.status != 403 {
		t.Fatalf("editor grants: %d %v", r.status, r.body)
	}
}

// §4.3: a maintainer manages members, never the tree.
func TestGroups_MaintainerCannotReparent(t *testing.T) {
	e := newEnt(t)
	a := e.group("a", nil)
	b := e.group("b", nil)
	e.join(b, "alice", "maintainer")
	e.stepUp("alice")
	r := e.do("alice", "POST", "/api/groups/"+b.String()+"/parent", map[string]any{"parent_id": a})
	if r.status != 403 {
		t.Fatalf("maintainer reparent: %d %v", r.status, r.body)
	}
	// Owners of the group cannot either: moving the tree is an org admin's.
	e.join(b, "carol", "owner")
	e.stepUp("carol")
	if r := e.do("carol", "POST", "/api/groups/"+b.String()+"/parent", map[string]any{"parent_id": a}); r.status != 403 {
		t.Fatalf("group owner reparent: %d %v", r.status, r.body)
	}
	e.stepUp("boss")
	if r := e.do("boss", "POST", "/api/groups/"+b.String()+"/parent", map[string]any{"parent_id": a}); r.status/100 != 2 {
		t.Fatalf("org admin reparent: %d %v", r.status, r.body)
	}
}

func TestGroups_CycleRefused(t *testing.T) {
	e := newEnt(t)
	a := e.group("a", nil)
	b := e.group("b", &a)
	c := e.group("c", &b)
	if err := e.groups.Reparent(e.ctx, e.sys, a, &c); !errors.Is(err, domain.ErrGroupCycle) {
		t.Fatalf("a under its grandchild: %v", err)
	}
	if err := e.groups.Reparent(e.ctx, e.sys, a, &a); !errors.Is(err, domain.ErrGroupCycle) {
		t.Fatalf("a under itself: %v", err)
	}
	e.stepUp("boss")
	if r := e.do("boss", "POST", "/api/groups/"+a.String()+"/parent", map[string]any{"parent_id": c}); r.status != 409 || r.str("error") != "group_cycle" {
		t.Fatalf("HTTP cycle: %d %v", r.status, r.body)
	}
}

func TestGroups_DepthCap(t *testing.T) {
	e := newEnt(t)
	var parent *uuid.UUID
	var chain []uuid.UUID
	for i := 1; i <= access.MaxDepth; i++ {
		id := e.group(fmt.Sprintf("d%d", i), parent)
		chain = append(chain, id)
		parent = &chain[len(chain)-1]
	}
	if _, err := e.groups.Create(e.ctx, e.sys, groups.CreateInput{Slug: "too-deep", Name: "x", ParentID: parent}); !errors.Is(err, domain.ErrGroupDepth) {
		t.Fatalf("depth %d+1: %v", access.MaxDepth, err)
	}
	// Moving a subtree that would end too deep is refused as well.
	top := e.group("top", nil)
	_ = e.group("leaf", &top)
	if err := e.groups.Reparent(e.ctx, e.sys, top, parent); !errors.Is(err, domain.ErrGroupDepth) {
		t.Fatalf("reparent too deep: %v", err)
	}
}

// §7: an org admin never self-adds to a personal book.
func TestOrg_SelfAddRefusedOnPersonal(t *testing.T) {
	e := newEnt(t)
	vault := e.book("alice", map[string]any{"kind": "personal"})
	e.stepUp("boss")
	r := e.do("boss", "POST", "/api/org/books/"+vault+"/self-add", map[string]any{"role": "Admin"})
	if r.status/100 == 2 || r.str("error") != "book_kind" {
		t.Fatalf("self-add on personal: %d %v", r.status, r.body)
	}
	if r := e.do("boss", "GET", "/api/vaults/"+vault, nil); r.status != 404 {
		t.Fatalf("admin reads personal book: %d %v", r.status, r.body)
	}
	// The org books list shows it as metadata only.
	r = e.do("boss", "GET", "/api/org/books?kind=personal", nil)
	if r.status != 200 || strings.Contains(r.raw, `"members":[`) {
		t.Fatalf("org books: %d %s", r.status, r.raw)
	}
}

func TestOrg_SelfAddAuditedAndNotified(t *testing.T) {
	e := newEnt(t)
	vault := e.book("owner", map[string]any{"kind": "org"})
	feed := e.sse("owner")
	waitEvent(t, feed, 3*time.Second, func(s string) bool { return strings.HasPrefix(s, "hello") })
	if r := e.do("boss", "POST", "/api/org/books/"+vault+"/self-add", map[string]any{"role": "Admin"}); r.status != 428 {
		t.Fatalf("self-add without step-up: %d %v", r.status, r.body)
	}
	e.stepUp("boss")
	if r := e.do("boss", "POST", "/api/org/books/"+vault+"/self-add", map[string]any{"role": "Admin"}); r.status/100 != 2 {
		t.Fatalf("self-add: %d %v", r.status, r.body)
	}
	if !contains(e.auditActions(vault), domain.ActionOrgSelfAdd) {
		t.Fatalf("audit: %v", e.auditActions(vault))
	}
	// The book's admins hear it on the feed: vault.access with the reason
	// and the actor (their own access is unchanged).
	ev := waitEvent(t, feed, 5*time.Second, func(s string) bool {
		return strings.Contains(s, vault) && strings.Contains(s, `"reason":"org_self_add"`)
	})
	if !strings.Contains(ev, e.id("boss").String()) {
		t.Fatalf("notice names no actor: %s", ev)
	}
	if r := e.do("boss", "GET", "/api/vaults/"+vault, nil); r.status != 200 {
		t.Fatalf("admin after self-add: %d %v", r.status, r.body)
	}
}

func TestGroups_AdminSelfJoinAuditedAndNotified(t *testing.T) {
	e := newEnt(t)
	g := e.group("legal", nil)
	e.join(g, "alice", "owner")
	feed := e.sse("alice")
	waitEvent(t, feed, 3*time.Second, func(s string) bool { return strings.HasPrefix(s, "hello") })
	path := "/api/groups/" + g.String() + "/members/" + e.id("boss").String()
	if r := e.do("boss", "PUT", path, map[string]string{"role": "member"}); r.status != 428 {
		t.Fatalf("self-join without step-up: %d %v", r.status, r.body)
	}
	e.stepUp("boss")
	if r := e.do("boss", "PUT", path, map[string]string{"role": "member"}); r.status/100 != 2 {
		t.Fatalf("self-join: %d %v", r.status, r.body)
	}
	var n int
	if err := e.pool.QueryRow(e.ctx, `SELECT count(*) FROM audit_log WHERE action = $1 AND user_id = $2`, domain.ActionGroupSelfJoin, e.id("boss")).Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit group.self_join: %d %v", n, err)
	}
	waitEvent(t, feed, 5*time.Second, func(s string) bool { return strings.HasPrefix(s, "notice") && strings.Contains(s, g.String()) })
	// A plain member cannot join a group by themselves.
	e.stepUp("carol")
	if r := e.do("carol", "PUT", "/api/groups/"+g.String()+"/members/"+e.id("carol").String(), map[string]string{"role": "member"}); r.status != 403 {
		t.Fatalf("member self-join: %d %v", r.status, r.body)
	}
}

// §7: the admin API shows a personal book's metadata, never its people
// beyond the owner, nor its notes.
func TestAdmin_PersonalBookMetadataOnly(t *testing.T) {
	e := newEnt(t)
	vault := e.book("alice", map[string]any{"kind": "personal", "name": "Diário"})
	if r := e.do("alice", "POST", "/api/vaults/"+vault+"/notes", map[string]any{"title": "Segredo íntimo", "body": "x\n"}); r.status != 201 {
		t.Fatalf("note: %d %v", r.status, r.body)
	}
	e.addMember(vault, "bob", e.roleID("alice", vault, "Viewer"))
	app, tok := e.admin()
	r := e.call(app, "Bearer "+tok, "GET", "/admin/v1/vaults/"+vault+"/members", nil)
	if r.status != 200 || strings.Contains(r.raw, e.id("bob").String()) || !strings.Contains(r.raw, e.id("alice").String()) {
		t.Fatalf("personal members: %d %s", r.status, r.raw)
	}
	r = e.call(app, "Bearer "+tok, "GET", "/admin/v1/vaults/"+vault, nil)
	if r.status != 200 || strings.Contains(r.raw, "Segredo") {
		t.Fatalf("personal vault: %d %s", r.status, r.raw)
	}
	r = e.call(app, "Bearer "+tok, "GET", "/admin/v1/vaults/"+vault+"/grants", nil)
	if r.status/100 == 2 && strings.Contains(r.raw, e.id("bob").String()) {
		t.Fatalf("personal grants: %d %s", r.status, r.raw)
	}
	r = e.call(app, "Bearer "+tok, "POST", "/admin/v1/vaults/"+vault+"/self-add", map[string]any{"role": "Admin"})
	if r.status/100 == 2 {
		t.Fatalf("admin self-add on personal: %d %s", r.status, r.raw)
	}
}

// §7, §16.1: the admin audit never carries note paths, titles or ids.
func TestAdmin_AuditPayloadHasNoPaths(t *testing.T) {
	e := newEnt(t)
	vault := e.book("alice", map[string]any{})
	r := e.do("alice", "POST", "/api/vaults/"+vault+"/notes", map[string]any{"title": "Fusão Confidencial", "body": "x\n"})
	if r.status != 201 {
		t.Fatalf("note: %d %v", r.status, r.body)
	}
	note := r.str("id")
	if r := e.do("alice", "PATCH", "/api/vaults/"+vault+"/notes/"+note, map[string]any{"path": "pasta-secreta/fusao.md"}); r.status/100 != 2 {
		t.Logf("move: %d %v", r.status, r.body)
	}
	if r := e.do("alice", "DELETE", "/api/vaults/"+vault+"/notes/"+note, nil); r.status/100 != 2 {
		t.Fatalf("delete: %d %v", r.status, r.body)
	}
	app, tok := e.admin()
	for _, q := range []string{"/admin/v1/audit?vault=" + vault, "/admin/v1/audit?limit=100"} {
		r := e.call(app, "Bearer "+tok, "GET", q, nil)
		if r.status != 200 {
			t.Fatalf("%s: %d %s", q, r.status, r.raw)
		}
		for _, leak := range []string{note, "Fusão", "Fus\\u00e3o", "pasta-secreta", "fusao.md", ".md\""} {
			if strings.Contains(r.raw, leak) {
				t.Fatalf("%s leaks %q: %s", q, leak, r.raw)
			}
		}
	}
	// The book's own audit (members with audit.read) still has them.
	if r := e.do("alice", "GET", "/api/vaults/"+vault+"/audit?action=note.*", nil); r.status != 200 || !strings.Contains(r.raw, note) {
		t.Fatalf("book audit: %d %s", r.status, r.raw)
	}
}

// §7: an org admin (even owner) cannot open a socket on a personal book.
func TestWS_AdminCannotJoinPersonalBook(t *testing.T) {
	e := newEnt(t)
	vault := e.book("alice", map[string]any{"kind": "personal"})
	r := e.do("alice", "POST", "/api/vaults/"+vault+"/notes", map[string]any{"title": "Mine", "body": "x\n"})
	note := r.str("id")
	for _, who := range []string{"owner", "boss"} {
		e.stepUp(who)
		for _, mode := range []string{"edit", "read"} {
			if r := e.do(who, "POST", "/api/vaults/"+vault+"/notes/"+note+"/ws-ticket", map[string]string{"mode": mode}); r.status/100 == 2 {
				t.Fatalf("%s %s ticket on personal: %d %v", who, mode, r.status, r.body)
			}
		}
		u := strings.Replace(e.base, "http", "ws", 1) + "/api/vaults/" + vault + "/notes/" + note + "/sync?token=" + url.QueryEscape(e.tokens[who])
		conn, _, err := (&fws.Dialer{HandshakeTimeout: 2 * time.Second}).Dial(u, nil)
		if err != nil {
			continue // refused before the upgrade: fine
		}
		code, _ := wsClose(conn, 3*time.Second)
		conn.Close()
		if code < 4400 || code > 4404 {
			t.Fatalf("%s socket on personal: close %d", who, code)
		}
	}
}

// Route lint (§7, threat T1): every /api route that names a book, called
// by the org owner and an org admin (step-up fresh) on someone's personal
// book, never answers 2xx.
func TestRoutes_PersonalBookClosedToOrgAdmins(t *testing.T) {
	e := newEnt(t)
	vault := e.book("alice", map[string]any{"kind": "personal"})
	r := e.do("alice", "POST", "/api/vaults/"+vault+"/notes", map[string]any{"title": "Mine", "body": "x\n"})
	note := r.str("id")
	viewer := e.roleID("alice", vault, "Viewer")
	params := strings.NewReplacer(":vault", vault, ":id", note, ":user", e.id("boss").String(), ":role", viewer,
		":token", "sometoken", "*", "a.png")
	body := map[string]any{"title": "x", "body": "y", "name": "renamed", "path": "moved.md", "user_id": e.id("boss"),
		"role_id": viewer, "role": "Admin", "subject_kind": "org", "kind": "org", "mode": "edit", "text": "y",
		"capabilities": []string{"note.read"}, "max_uses": 1, "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	seen := map[string]bool{}
	n := 0
	for _, who := range []string{"owner", "boss"} {
		e.stepUp(who)
		for _, rt := range e.app.GetRoutes(true) {
			if !strings.HasPrefix(rt.Path, "/api/") || !strings.Contains(rt.Path, ":vault") || rt.Method == fiber.MethodHead || rt.Method == fiber.MethodOptions {
				continue
			}
			if strings.HasSuffix(rt.Path, "/sync") {
				continue // WS: TestWS_AdminCannotJoinPersonalBook
			}
			key := who + " " + rt.Method + " " + rt.Path
			if seen[key] {
				continue
			}
			seen[key] = true
			n++
			r := e.do(who, rt.Method, params.Replace(rt.Path), body)
			if r.status/100 == 2 {
				t.Errorf("%s on a personal book: %d %s", key, r.status, r.raw)
			}
		}
	}
	t.Logf("checked %d route calls", n)
	// The owner still reaches the book.
	if r := e.do("alice", "GET", "/api/vaults/"+vault, nil); r.status != 200 {
		t.Fatalf("owner: %d", r.status)
	}
}

// §15.2: org role changes need a fresh step-up; a wrong password is 401.
func TestStepUp_RequiredForOrgRoleChange(t *testing.T) {
	e := newEnt(t)
	path := "/api/org/members/" + e.id("carol").String()
	if r := e.do("owner", "PATCH", path, map[string]string{"role": "admin"}); r.status != 428 || r.str("error") != "step_up_required" {
		t.Fatalf("without step-up: %d %v", r.status, r.body)
	}
	if r := e.do("owner", "POST", "/api/auth/step-up", map[string]string{"password": "wrong-password-1"}); r.status != 401 {
		t.Fatalf("wrong password: %d %v", r.status, r.body)
	}
	e.stepUp("owner")
	if r := e.do("owner", "PATCH", path, map[string]string{"role": "admin"}); r.status/100 != 2 {
		t.Fatalf("with step-up: %d %v", r.status, r.body)
	}
	// A fresh step-up on one session does not carry to another.
	first := e.tokens["owner"]
	e.tokens["owner"] = e.do("", "POST", "/api/auth/login", map[string]string{"username": "owner", "password": entPassword}).str("token")
	if r := e.do("owner", "PATCH", "/api/org/members/"+e.id("bob").String(), map[string]string{"role": "admin"}); r.status != 428 {
		t.Fatalf("other session: %d %v", r.status, r.body)
	}
	e.tokens["owner"] = first
	// member ↔ guest needs no step-up (§15.2 names owner/admin changes).
	if r := e.do("boss", "PATCH", "/api/org/members/"+e.id("bob").String(), map[string]string{"role": "guest"}); r.status/100 != 2 {
		t.Fatalf("member to guest: %d %v", r.status, r.body)
	}
	// The last owner cannot step down.
	if r := e.do("owner", "PATCH", "/api/org/members/"+e.id("owner").String(), map[string]string{"role": "member"}); r.status != 409 {
		t.Fatalf("last owner: %d %v", r.status, r.body)
	}
}

// agentEnv mints an lpk_ for user with the given scope after consenting.
func (e *entEnv) agentToken(user string, scope []string) string {
	e.t.Helper()
	if r := e.do(user, "PUT", "/api/ai/consents", map[string]any{"provider": "anthropic", "scope": "always"}); r.status/100 != 2 {
		e.t.Fatalf("consent: %d %v", r.status, r.body)
	}
	r := e.do(user, "POST", "/api/agent-tokens", map[string]any{"name": "Agent", "runtime": "mcp", "provider": "anthropic", "books": "*", "scope": scope})
	if r.status != 201 {
		e.t.Fatalf("mint: %d %v", r.status, r.body)
	}
	return r.str("token")
}

var lastResp *entResp

func (e *entEnv) agentCall(secret, method, path string, body any) entResp {
	e.t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rdr)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Lumi-Agent-Run", "run-"+uuid.NewString()[:8])
	resp, err := e.app.Test(req, -1)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := entResp{status: resp.StatusCode, raw: string(raw)}
	_ = json.Unmarshal(raw, &out.body)
	lastResp = &out
	return out
}

// SPEC-AI × §6: an agent gets role-from-group ∩ token scope ∩ ai_policy.
func TestAgent_GroupGrantIntersection(t *testing.T) {
	e := newEnt(t)
	g := e.group("research", nil)
	e.join(g, "alice", "owner")
	e.join(g, "bob", "member")
	vault := e.book("alice", map[string]any{"kind": "group", "group_id": g, "grant_role": "Viewer"})
	e.exec(`UPDATE vaults SET ai_policy = 'allowed' WHERE id = $1`, vault)
	r := e.do("alice", "POST", "/api/vaults/"+vault+"/notes", map[string]any{"title": "Data", "body": "- [ ] a\n"})
	note := r.str("id")
	write := e.agentToken("bob", []string{"write"})
	read := "/api/vaults/" + vault + "/notes/" + note
	ops := "/api/vaults/" + vault + "/ops"
	n := 0
	addTask := func(secret string) entResp {
		n++
		return e.agentCall(secret, "POST", ops, map[string]any{"ops": []any{map[string]any{
			"op": "task.add", "note": note, "args": map[string]any{"text": fmt.Sprintf("agent-%d", n)}}}})
	}
	body := func() string {
		return e.do("alice", "GET", "/api/vaults/"+vault+"/notes/"+note+"/content", nil).str("body")
	}
	eventually(t, 5*time.Second, "agent reads through the group", func() bool { return e.agentCall(write, "GET", read, nil).status == 200 })
	if r := addTask(write); r.status == 200 || strings.Contains(body(), "agent-") {
		t.Fatalf("viewer grant ∩ write scope wrote: %d %v / %q", r.status, r.body, body())
	}
	editor := e.roleID("alice", vault, "Editor")
	if r := e.do("alice", "PUT", "/api/vaults/"+vault+"/grants", map[string]any{"subject_kind": "group", "subject_id": g, "role_id": editor}); r.status/100 != 2 {
		t.Fatalf("editor grant: %d %v", r.status, r.body)
	}
	eventually(t, 5*time.Second, "agent writes with an editor grant", func() bool {
		return addTask(write).status == 200 && strings.Contains(body(), "agent-")
	})
	before := body()
	readOnly := e.agentToken("bob", []string{"read"})
	if r := addTask(readOnly); r.status == 200 || body() != before {
		t.Fatalf("editor grant ∩ read scope wrote: %d %v", r.status, r.body)
	}
	// An agent never manages grants, whatever the role.
	if r := e.agentCall(write, "PUT", "/api/vaults/"+vault+"/grants", map[string]any{"subject_kind": "org", "role_id": editor}); r.status/100 == 2 {
		t.Fatalf("agent managed grants: %d %v", r.status, r.body)
	}
}

func TestAgent_LosesGroupLosesBook(t *testing.T) {
	e := newEnt(t)
	g := e.group("finance", nil)
	e.join(g, "alice", "owner")
	e.join(g, "bob", "member")
	vault := e.book("alice", map[string]any{"kind": "group", "group_id": g, "grant_role": "Editor"})
	e.exec(`UPDATE vaults SET ai_policy = 'allowed' WHERE id = $1`, vault)
	r := e.do("alice", "POST", "/api/vaults/"+vault+"/notes", map[string]any{"title": "Ledger", "body": "x\n"})
	note := r.str("id")
	secret := e.agentToken("bob", []string{"write"})
	path := "/api/vaults/" + vault + "/notes/" + note
	eventually(t, 5*time.Second, "agent reads", func() bool { return e.agentCall(secret, "GET", path, nil).status == 200 })
	if err := e.groups.RemoveMember(e.ctx, e.sys, g, e.id("bob")); err != nil {
		t.Fatal(err)
	}
	eventually(t, 5*time.Second, "agent loses the book", func() bool {
		s := e.agentCall(secret, "GET", path, nil).status
		return s == 403 || s == 404
	})
	if r := e.agentCall(secret, "GET", "/api/agent-tokens/self", nil); strings.Contains(r.raw, vault) {
		t.Fatalf("self still lists the book: %s", r.raw)
	}
}

// T4/T5: a server admin never takes a user's standard book: no kind
// change, no grant; group membership and grants need a person (lps_).
func TestAdmin_CannotTakeStandardBook(t *testing.T) {
	e := newEnt(t)
	g := e.group("it", nil)
	vault := e.book("alice", map[string]any{})
	app, tok := e.admin()
	if r := e.call(app, "Bearer "+tok, "PATCH", "/admin/v1/vaults/"+vault, map[string]any{"kind": "group", "group_id": g}); r.status/100 == 2 {
		t.Fatalf("admin turned a standard book into a group book: %d %s", r.status, r.raw)
	}
	if r := e.call(app, "Bearer "+tok, "PUT", "/admin/v1/vaults/"+vault+"/grants", map[string]any{"subject_kind": "org", "role_id": e.roleID("alice", vault, "Admin")}); r.status/100 == 2 {
		t.Fatalf("admin granted on a standard book: %d %s", r.status, r.raw)
	}
	if r := e.call(app, "Bearer "+tok, "PUT", "/admin/v1/groups/"+g.String()+"/members/"+e.id("bob").String(), map[string]any{"role": "owner"}); r.status != 403 || r.str("error") != "session_required" {
		t.Fatalf("lpa_ token set a group member: %d %s", r.status, r.raw)
	}
	// The last org owner cannot be disabled.
	if r := e.call(app, "Bearer "+tok, "POST", "/admin/v1/users/"+e.id("owner").String()+"/disable", nil); r.status != 409 || r.str("error") != "last_org_owner" {
		t.Fatalf("disable last owner: %d %s", r.status, r.raw)
	}
}

// §6.5 through a kind change: a book Admin who is not its owner cannot
// hand a wildcard role to a whole group by making the book a group book.
func TestGrants_KindChangeNoEscalation(t *testing.T) {
	e := newEnt(t)
	g := e.group("devs", nil)
	e.join(g, "bob", "maintainer")
	vault := e.book("alice", map[string]any{})
	e.addMember(vault, "bob", e.roleID("alice", vault, "Admin"))
	e.stepUp("bob")
	r := e.do("bob", "PATCH", "/api/vaults/"+vault, map[string]any{"kind": "group", "group_id": g, "grant_role": "Admin"})
	if r.status/100 == 2 {
		t.Fatalf("non-owner admin granted * to a group: %d %v", r.status, r.body)
	}
	if v := e.do("alice", "GET", "/api/vaults/"+vault, nil); v.str("kind") != "standard" && v.str("kind") != "" {
		t.Fatalf("kind changed despite the refusal: %v", v.body)
	}
	// Editor is fine for a book Admin.
	if r := e.do("bob", "PATCH", "/api/vaults/"+vault, map[string]any{"kind": "group", "group_id": g, "grant_role": "Editor"}); r.status/100 != 2 {
		t.Fatalf("group book with an Editor grant: %d %v", r.status, r.body)
	}
}

// LUMI-26: an invite by username answers the same whether or not the
// account exists, and the invite list does not reveal it either.
func TestInvites_ByUsernameNoEnumeration(t *testing.T) {
	e := newEnt(t)
	vault := e.book("alice", map[string]any{})
	viewer := e.roleID("alice", vault, "Viewer")
	before := e.do("alice", "GET", "/api/vaults/"+vault+"/invites", nil).raw
	a := e.do("alice", "POST", "/api/vaults/"+vault+"/invites", map[string]any{"user": "bob", "role_id": viewer})
	b := e.do("alice", "POST", "/api/vaults/"+vault+"/invites", map[string]any{"user": "nobody-here", "role_id": viewer})
	if a.status != b.status || a.raw != b.raw {
		t.Fatalf("answers differ: %d %s / %d %s", a.status, a.raw, b.status, b.raw)
	}
	if after := e.do("alice", "GET", "/api/vaults/"+vault+"/invites", nil).raw; after != before {
		t.Fatalf("invite list changed: %s -> %s", before, after)
	}
	r := e.do("bob", "GET", "/api/users/me/invites", nil)
	if r.status != 200 || !strings.Contains(r.raw, vault) {
		t.Fatalf("invitee does not see the invite: %d %s", r.status, r.raw)
	}
}

// §5.3: when a group book's ownership moves away from its creator, the
// creator's direct Admin row goes; they keep only what grants give them.
func TestGroups_OwnerLeavesLosesDirectAdmin(t *testing.T) {
	e := newEnt(t)
	g := e.group("press", nil)
	e.join(g, "alice", "owner")
	e.join(g, "carol", "owner")
	vault := e.book("alice", map[string]any{"kind": "group", "group_id": g, "grant_role": "Editor"})
	viewer := e.roleID("alice", vault, "Viewer")
	e.stepUp("owner")
	if r := e.do("owner", "POST", "/api/org/books/"+vault+"/self-add", map[string]any{"role": "Admin"}); r.status/100 != 2 {
		t.Fatalf("self-add: %d %v", r.status, r.body)
	}
	if r := e.do("owner", "PUT", "/api/vaults/"+vault+"/grants", map[string]any{"subject_kind": "org", "role_id": viewer}); r.status/100 != 2 {
		t.Fatalf("org grant: %d %v", r.status, r.body)
	}
	if err := e.groups.RemoveMember(e.ctx, e.sys, g, e.id("alice")); err != nil {
		t.Fatal(err)
	}
	var owner uuid.UUID
	if err := e.pool.QueryRow(e.ctx, `SELECT owner_user_id FROM vaults WHERE id = $1`, vault).Scan(&owner); err != nil || owner != e.id("carol") {
		t.Fatalf("owner after leaving: %v %v", owner, err)
	}
	var rows int
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM vault_members WHERE vault_id = $1 AND user_id = $2`, vault, e.id("alice")).Scan(&rows)
	if rows != 0 {
		t.Fatalf("former owner keeps a direct row")
	}
	eventually(t, 5*time.Second, "former owner falls back to the org grant", func() bool {
		r := e.do("alice", "GET", "/api/vaults/"+vault, nil)
		acc, _ := r.body["access"].(map[string]any)
		return r.status == 200 && acc["level"] == "read"
	})
	if r := e.do("alice", "POST", "/api/vaults/"+vault+"/notes", map[string]any{"title": "x"}); r.status != 403 {
		t.Fatalf("former owner writes: %d %v", r.status, r.body)
	}
}

// §3.1 bootstrap: the organization can be set up from the host.
func TestOrgCLI_CreateAndShow(t *testing.T) {
	root := os.Getenv("LUMI_TEST_DATABASE_URL")
	if root == "" {
		t.Skip("LUMI_TEST_DATABASE_URL not set")
	}
	dsn := freshDB(t, root)
	ctx := context.Background()
	if err := pg.Migrate(ctx, dsn, "../../migrations"); err != nil {
		t.Fatal(err)
	}
	pool, err := pg.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	fsMgr, _ := fs.NewManager(t.TempDir())
	svc, err := buildCLIAdmin(ctx, config{publicBaseURL: "https://e1.test"}, zerolog.Nop(), pool, fsMgr)
	if err != nil {
		t.Fatal(err)
	}
	us := pg.NewUserStore(pool)
	for _, n := range []string{"root", "ana"} {
		if err := us.Create(ctx, domain.User{ID: uuid.New(), Username: n, DisplayName: n, PasswordHash: "x", CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	cli := func(args ...string) (string, string, int) {
		var out, errb bytes.Buffer
		env := &cliEnv{in: strings.NewReader(""), out: &out, err: &errb,
			open: func(context.Context) (*admin.Service, func(), error) { return svc, func() {}, nil }}
		code := env.run(ctx, args)
		return out.String(), errb.String(), code
	}
	if out, _, code := cli("org", "show"); code != 0 || !strings.Contains(out, "no organization") {
		t.Fatalf("show without org: %d %q", code, out)
	}
	if _, _, code := cli("org", "create", "--name", "Acme", "--slug", "acme"); code == 0 {
		t.Fatal("create without an owner must fail")
	}
	if _, errs, code := cli("org", "create", "--name", "Acme", "--slug", "acme", "--owner", "nobody"); code == 0 {
		t.Fatalf("unknown owner accepted: %s", errs)
	}
	if out, errs, code := cli("org", "create", "--name", "Acme", "--slug", "acme", "--owner", "root", "--retention-days", "400"); code != 0 {
		t.Fatalf("create: %d %s %s", code, out, errs)
	}
	if _, errs, code := cli("org", "create", "--name", "B", "--slug", "b", "--owner", "ana"); code == 0 || !strings.Contains(errs, "org_exists") && !strings.Contains(errs, "exists") {
		t.Fatalf("second org: %d %s", code, errs)
	}
	out, _, code := cli("org", "show", "--json")
	var v struct {
		Slug      string         `json:"slug"`
		Retention int            `json:"audit_retention_days"`
		Owners    []string       `json:"owners"`
		Members   map[string]int `json:"members"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || v.Slug != "acme" || v.Retention != 400 ||
		len(v.Owners) != 1 || v.Owners[0] != "root" || v.Members["member"] != 1 {
		t.Fatalf("show: %d %s", code, out)
	}
	var n int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'org.create'`).Scan(&n)
	if n != 1 {
		t.Fatalf("org.create audit rows: %d", n)
	}
}
