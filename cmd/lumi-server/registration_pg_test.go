package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"
	"golang.org/x/crypto/bcrypt"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/storage/fs"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
)

// The live registration policy (docs/SPEC-ADMIN.md §3.9) on Postgres,
// through the real public app and the real admin listener of one running
// server, with no organization, no provider and no LUMI_SECRET_KEY.

type regEnv struct {
	t     *testing.T
	ctx   context.Context
	pool  *pgxpool.Pool
	app   *fiber.App
	admin string // base URL of the admin listener
}

func newRegEnv(t *testing.T, registration string) *regEnv {
	t.Helper()
	root := os.Getenv("LUMI_TEST_DATABASE_URL")
	if root == "" {
		t.Skip("LUMI_TEST_DATABASE_URL not set")
	}
	for _, k := range []string{"LUMI_SECRET_KEY", "LUMI_SECRET_KEY_FILE", "LUMI_SECRET_KEY_PREVIOUS", "LUMI_MFA_POLICY"} {
		t.Setenv(k, "")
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
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	cfg := config{publicBaseURL: "https://reg.test", registration: registration, auditRetentionDays: 30,
		faviconCacheDir: t.TempDir(), admin: adminConfig{addr: addr}}
	app, drain, shutdown, err := buildApp(ctx, cfg, zerolog.Nop(), pool, fsMgr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		drain()
		_ = shutdown(context.Background())
		cancel()
		pool.Close()
	})
	hash, _ := bcrypt.GenerateFromPassword([]byte(entPassword), 4)
	us := pg.NewUserStore(pool)
	for _, n := range []string{"boss", "alice"} {
		if err := us.Create(ctx, domain.User{ID: uuid.New(), Username: n, DisplayName: n, PasswordHash: string(hash), CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	e := &regEnv{t: t, ctx: ctx, pool: pool, app: app, admin: "http://" + addr}
	e.exec(`UPDATE users SET server_admin = TRUE WHERE username = 'boss'`)
	return e
}

func (e *regEnv) exec(sql string) {
	e.t.Helper()
	if _, err := e.pool.Exec(e.ctx, sql); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
}

func (e *regEnv) read(res *http.Response, err error) entResp {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	out := entResp{status: res.StatusCode, raw: string(raw)}
	_ = json.Unmarshal(raw, &out.body)
	return out
}

func (e *regEnv) request(base, token, method, path string, body any) *http.Request {
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(method, base+path, bytes.NewReader(b))
	req.RequestURI = ""
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req
}

func (e *regEnv) public(token, method, path string, body any) entResp {
	e.t.Helper()
	return e.read(e.app.Test(e.request("", token, method, path, body), -1))
}

func (e *regEnv) panel(token, method, path string, body any) entResp {
	e.t.Helper()
	return e.read(http.DefaultClient.Do(e.request(e.admin, token, method, path, body)))
}

func (e *regEnv) set(token, value string) entResp {
	e.t.Helper()
	return e.panel(token, "PUT", "/admin/v1/policies/registration", map[string]string{"value": value})
}

func (e *regEnv) login() string {
	e.t.Helper()
	r := e.panel("", "POST", "/admin/v1/session", map[string]string{"username": "boss", "password": entPassword})
	if r.status != 201 {
		e.t.Fatalf("panel login: %d %s", r.status, r.raw)
	}
	return r.str("token")
}

// expect checks what /api/info says and what a signup gets.
func (e *regEnv) expect(when, policy string) {
	e.t.Helper()
	if r := e.public("", "GET", "/api/info", nil); r.status != 200 || r.str("registration") != policy {
		e.t.Fatalf("%s: /api/info %d %s, want %s", when, r.status, r.raw, policy)
	}
	name := "u" + strings.ReplaceAll(uuid.NewString(), "-", "")[:10]
	r := e.public("", "POST", "/api/auth/register", map[string]string{"username": name, "password": "newbie-pass-123"})
	var n int
	if err := e.pool.QueryRow(e.ctx, `SELECT count(*) FROM users WHERE username = $1`, name).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	if policy == "open" && (r.status != 201 || n != 1) || policy != "open" && (r.status != 403 || r.str("error") != "registration_closed" || n != 0) {
		e.t.Fatalf("%s: register %d %s (%d accounts), policy %s", when, r.status, r.raw, n, policy)
	}
}

// TestRegistration_PanelFlipsLive: one running server follows the panel
// both ways, without a restart, on the signup route and on /api/info.
func TestRegistration_PanelFlipsLive(t *testing.T) {
	e := newRegEnv(t, "invite-only")
	e.expect("env default", "invite-only")
	sess := e.login()
	if r := e.set(sess, "open"); r.status != 428 || r.str("error") != "step_up_required" {
		t.Fatalf("open without step-up: %d %s", r.status, r.raw)
	}
	e.expect("after the refusal", "invite-only")
	if r := e.panel(sess, "POST", "/admin/v1/step-up", map[string]string{"password": entPassword}); r.status != 200 {
		t.Fatalf("step-up: %d %s", r.status, r.raw)
	}
	if r := e.set(sess, "open"); r.status != 200 || r.str("registration") != "open" || r.str("registration_source") != "panel" {
		t.Fatalf("open: %d %s", r.status, r.raw)
	}
	e.expect("opened", "open")
	// A session that never stepped up closes it.
	if r := e.set(e.login(), "invite-only"); r.status != 200 || r.str("registration") != "invite-only" {
		t.Fatalf("close without step-up: %d %s", r.status, r.raw)
	}
	e.expect("closed", "invite-only")

	rows, err := e.pool.Query(e.ctx, `SELECT a.payload->>'old', a.payload->>'new', u.username FROM audit_log a JOIN users u ON u.id = a.user_id
		WHERE a.action = 'policy.set' AND a.payload->>'key' = 'registration' ORDER BY a.id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var from, to, by string
		if err := rows.Scan(&from, &to, &by); err != nil {
			t.Fatal(err)
		}
		got = append(got, by+":"+from+">"+to)
	}
	if s := strings.Join(got, " "); s != "boss:invite-only>open boss:open>invite-only" {
		t.Fatalf("audit: %s", s)
	}
}

// TestRegistration_FallbackAndFailClosed: LUMI_REGISTRATION=open rules
// without a valid row; a row closes it; an unreadable store refuses
// signups whatever the env and the row say.
func TestRegistration_FallbackAndFailClosed(t *testing.T) {
	e := newRegEnv(t, "open")
	e.expect("env default", "open")
	e.exec(`INSERT INTO server_settings (key, value) VALUES ('registration', '"invite-only"')`)
	e.expect("row closes an open env", "invite-only")
	for _, bad := range []string{`"closed"`, `true`, `{"a":1}`, `null`} {
		e.exec(`UPDATE server_settings SET value = '` + bad + `' WHERE key = 'registration'`)
		e.expect("invalid row "+bad, "open")
	}
	e.exec(`UPDATE server_settings SET value = '"open"' WHERE key = 'registration'`)
	e.exec(`ALTER TABLE server_settings RENAME TO server_settings_gone`)
	e.expect("unreadable store", "invite-only")
	e.exec(`ALTER TABLE server_settings_gone RENAME TO server_settings`)
	e.expect("store back", "open")
}

// TestRegistration_InviteSignupWhileClosed: an invite still creates an
// account while the panel keeps registration closed.
func TestRegistration_InviteSignupWhileClosed(t *testing.T) {
	e := newRegEnv(t, "open")
	if r := e.set(e.login(), "invite-only"); r.status != 200 {
		t.Fatalf("close: %d %s", r.status, r.raw)
	}
	e.expect("closed", "invite-only")
	alice := e.public("", "POST", "/api/auth/login", map[string]string{"username": "alice", "password": entPassword}).str("token")
	v := e.public(alice, "POST", "/api/vaults", map[string]string{"slug": "shared", "name": "Shared"})
	if v.status != 201 {
		t.Fatalf("book: %d %s", v.status, v.raw)
	}
	var role string
	if err := e.pool.QueryRow(e.ctx, `SELECT id::text FROM vault_roles WHERE vault_id = $1 AND name = 'Viewer'`, v.str("id")).Scan(&role); err != nil {
		t.Fatal(err)
	}
	inv := e.public(alice, "POST", "/api/vaults/"+v.str("id")+"/invites", map[string]any{"role_id": role, "max_uses": 1,
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	if inv.status != 201 {
		t.Fatalf("invite: %d %s", inv.status, inv.raw)
	}
	s := e.public("", "POST", "/api/invites/"+inv.str("token")+"/accept", map[string]any{"username": "newbie", "password": "newbie-pass-123",
		"consent": map[string]any{"tos_version": "1", "privacy_version": "1", "accepted_at": time.Now().UTC().Format(time.RFC3339)}})
	if s.status != 201 || s.str("token") == "" {
		t.Fatalf("invite signup: %d %s", s.status, s.raw)
	}
}

// TestRegistration_UnauthorisedCallers: no token, a user session and an
// account without server_admin cannot change the policy, and the public
// listener has no such route.
func TestRegistration_UnauthorisedCallers(t *testing.T) {
	e := newRegEnv(t, "invite-only")
	alice := e.public("", "POST", "/api/auth/login", map[string]string{"username": "alice", "password": entPassword}).str("token")
	if alice == "" {
		t.Fatal("alice cannot sign in")
	}
	for _, tok := range []string{"", alice} {
		for _, v := range []string{"open", "invite-only"} {
			if r := e.set(tok, v); r.status != 401 {
				t.Fatalf("set %s: %d %s", v, r.status, r.raw)
			}
		}
	}
	if r := e.panel("", "POST", "/admin/v1/session", map[string]string{"username": "alice", "password": entPassword}); r.status != 401 {
		t.Fatalf("panel login without server_admin: %d %s", r.status, r.raw)
	}
	if r := e.public(alice, "PUT", "/admin/v1/policies/registration", map[string]string{"value": "open"}); r.status != 404 && r.status != 405 {
		t.Fatalf("public listener: %d %s", r.status, r.raw)
	}
	var n int
	if err := e.pool.QueryRow(e.ctx, `SELECT count(*) FROM server_settings`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("settings rows: %d %v", n, err)
	}
	e.expect("untouched", "invite-only")
}

// TestCLI_PolicyRegistration: the host break-glass sets the policy of the
// running server, refuses unknown values and is audited.
func TestCLI_PolicyRegistration(t *testing.T) {
	e := newRegEnv(t, "invite-only")
	run := func(args ...string) (string, int) {
		var out, errw bytes.Buffer
		code := runSSOCLI(e.ctx, e.pool, nil, auth.PolicyInviteOnly, args, &out, &errw)
		return out.String() + errw.String(), code
	}
	if out, code := run("policy", "show"); code != 0 || !strings.Contains(out, "registration\tinvite-only (env)") {
		t.Fatalf("show: %d %s", code, out)
	}
	if out, code := run("policy", "set", "registration", "open"); code != 0 {
		t.Fatalf("open: %s", out)
	}
	e.expect("opened from the CLI", "open")
	if _, code := run("policy", "set", "registration", "closed"); code == 0 {
		t.Fatal("bad value accepted")
	}
	if out, code := run("policy", "set", "registration", "invite-only"); code != 0 {
		t.Fatalf("close: %s", out)
	}
	if out, _ := run("policy", "show"); !strings.Contains(out, "registration\tinvite-only (panel)") {
		t.Fatalf("show: %s", out)
	}
	e.expect("closed from the CLI", "invite-only")
	var first string
	if err := e.pool.QueryRow(e.ctx, `SELECT payload->>'old' FROM audit_log WHERE action = 'cli.policy_set' ORDER BY id LIMIT 1`).Scan(&first); err != nil || first != "invite-only" {
		t.Fatalf("audited old value: %q %v", first, err)
	}
	e.exec(`ALTER TABLE server_settings RENAME TO server_settings_gone`)
	if out, code := run("policy", "show"); code == 0 || strings.Contains(out, "registration\t") {
		t.Fatalf("show without a store: %d %s", code, out)
	}
	e.exec(`ALTER TABLE server_settings_gone RENAME TO server_settings`)
	var n int
	if err := e.pool.QueryRow(e.ctx, `SELECT count(*) FROM audit_log WHERE action = 'cli.policy_set' AND payload->>'key' = 'registration'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("audit rows: %d %v", n, err)
	}
}

// TestRegistration_StalledDatabaseFailsClosed: with the settings and the
// provider tables locked, a signup is refused and /api/info answers, both
// in bounded time; the panel gets an error, not a value.
func TestRegistration_StalledDatabaseFailsClosed(t *testing.T) {
	e := newRegEnv(t, "open")
	sess := e.login()
	tx, err := e.pool.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(e.ctx) }()
	if _, err := tx.Exec(e.ctx, `LOCK TABLE server_settings, identity_providers IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	e.expect("stalled", "invite-only")
	if r := e.panel(sess, "GET", "/admin/v1/policies", nil); r.status != 500 {
		t.Fatalf("policies while stalled: %d %s", r.status, r.raw)
	}
	// password_login cannot be read either: only server admins get in.
	login := func(user string) int {
		return e.public("", "POST", "/api/auth/login", map[string]string{"username": user, "password": entPassword}).status
	}
	if a, b := login("alice"), login("boss"); a != 401 || b != 200 {
		t.Fatalf("logins while stalled: alice %d, boss %d", a, b)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("took %s", d)
	}
	if err := tx.Rollback(e.ctx); err != nil {
		t.Fatal(err)
	}
	e.expect("released", "open")
	if a := login("alice"); a != 200 {
		t.Fatalf("alice after the release: %d", a)
	}
}

// TestRegistration_StaleStepUpRefused: a mark older than 5 minutes does
// not open registration.
func TestRegistration_StaleStepUpRefused(t *testing.T) {
	e := newRegEnv(t, "invite-only")
	sess := e.login()
	if r := e.panel(sess, "POST", "/admin/v1/step-up", map[string]string{"password": entPassword}); r.status != 200 {
		t.Fatalf("step-up: %d %s", r.status, r.raw)
	}
	e.exec(`UPDATE admin_tokens SET step_up_at = NOW() - INTERVAL '5 minutes 1 second' WHERE step_up_at IS NOT NULL`)
	if r := e.set(sess, "open"); r.status != 428 || r.str("error") != "step_up_required" {
		t.Fatalf("stale mark: %d %s", r.status, r.raw)
	}
	e.expect("after the refusal", "invite-only")
}

// TestRegistration_BootstrapWhileClosed: a stored invite-only row does
// not stop the first account of an empty database.
func TestRegistration_BootstrapWhileClosed(t *testing.T) {
	root := os.Getenv("LUMI_TEST_DATABASE_URL")
	if root == "" {
		t.Skip("LUMI_TEST_DATABASE_URL not set")
	}
	dsn := freshDB(t, root)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := pg.Migrate(ctx, dsn, "../../migrations"); err != nil {
		t.Fatal(err)
	}
	pool, err := pg.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `INSERT INTO server_settings (key, value) VALUES ('registration', '"invite-only"')`); err != nil {
		t.Fatal(err)
	}
	fsMgr, err := fs.NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config{publicBaseURL: "https://boot.test", registration: "invite-only", auditRetentionDays: 30,
		faviconCacheDir: t.TempDir(), adminUsername: "first", adminPassword: entPassword}
	_, drain, shutdown, err := buildApp(ctx, cfg, zerolog.Nop(), pool, fsMgr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { drain(); _ = shutdown(context.Background()) }()
	var ok bool
	if err := pool.QueryRow(ctx, `SELECT server_admin FROM users WHERE username = 'first'`).Scan(&ok); err != nil || !ok {
		t.Fatalf("first account: %v %v", ok, err)
	}
}

// TestPolicy_ConcurrentWritesAuditChain: each audit row's old value is
// the previous row's new one, whatever the interleaving.
func TestPolicy_ConcurrentWritesAuditChain(t *testing.T) {
	e := newRegEnv(t, "invite-only")
	sess := e.login()
	if r := e.panel(sess, "POST", "/admin/v1/step-up", map[string]string{"password": entPassword}); r.status != 200 {
		t.Fatalf("step-up: %d %s", r.status, r.raw)
	}
	codes := make(chan int, 12)
	for i := range cap(codes) {
		go func() {
			v := "open"
			if i%2 == 1 {
				v = "invite-only"
			}
			res, err := http.DefaultClient.Do(e.request(e.admin, sess, "PUT", "/admin/v1/policies/registration", map[string]string{"value": v}))
			if err != nil {
				codes <- 0
				return
			}
			_ = res.Body.Close()
			codes <- res.StatusCode
		}()
	}
	for range cap(codes) {
		if c := <-codes; c != 200 {
			t.Fatalf("write: %d", c)
		}
	}
	rows, err := e.pool.Query(e.ctx, `SELECT payload->>'old', payload->>'new' FROM audit_log WHERE action = 'policy.set' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	last, n := "invite-only", 0
	for rows.Next() {
		var from, to string
		if err := rows.Scan(&from, &to); err != nil {
			t.Fatal(err)
		}
		if from != last {
			t.Fatalf("row %d: old %s after new %s", n, from, last)
		}
		last, n = to, n+1
	}
	if n != cap(codes) {
		t.Fatalf("%d audit rows", n)
	}
}
