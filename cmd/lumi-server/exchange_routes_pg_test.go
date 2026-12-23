package main

// Token-exchange sessions against the real route table
// (docs/SPEC-ENTERPRISE.md §9.12.5, T34): a default-deny allow-list.

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
)

// exchangePublic are routes outside the session-authenticated surface:
// they never bind a session (login, invites, federation, publish, the
// WS upgrade that authenticates its ticket, health). An exchange
// session presented there acts as nobody.
var exchangePublic = map[string]bool{
	"GET /healthz": true, "GET /readyz": true, "GET /api/info": true,
	"POST /api/auth/login": true, "POST /api/auth/register": true,
	"POST /api/auth/device/code": true, "POST /api/auth/device/token": true,
	"POST /api/auth/device-links/redeem": true, "POST /api/auth/mfa/verify": true,
	"GET /api/auth/sso/providers": true, "GET /api/auth/sso/:id/start": true, "GET /api/auth/sso/:id/callback": true,
	"POST /api/auth/sso/link/confirm": true, "POST /api/auth/sso/mfa": true,
	"GET /api/invites/:token": true, "POST /api/invites/:token/accept": true,
	"POST /api/federation/accept": true, "GET /api/federation/identity": true, "POST /api/federation/join": true,
	"POST /api/federation/revoked": true, "POST /api/federation/rotate": true, "POST /api/federation/sync-challenge": true, "GET /api/federation/vaults/:vault/sync": true,
	"GET /api/public/books/:slug": true, "GET /api/public/books/:slug/notes/:id": true,
	"GET /api/calendars/:file": true, "GET /api/vaults/:vault/notes/:id/sync": true,
	"POST /api/auth/exchange": true,
}

// exchangeSession stores an exchange session of user (as the exchange
// issues it) without going through a provider.
func exchangeSession(t *testing.T, e *entEnv, user string) string {
	t.Helper()
	var pid, cid uuid.UUID
	if err := e.pool.QueryRow(e.ctx, `INSERT INTO identity_providers (slug, display_name, kind, issuer, client_id, enabled)
VALUES ('exp' || left(gen_random_uuid()::text, 8), 'Exp', 'oidc', 'https://idp.example', 'lumi', TRUE) RETURNING id`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if err := e.pool.QueryRow(e.ctx, `INSERT INTO exchange_clients (slug, provider_id, display_name, allowed_azp, required_scope, jwks)
VALUES ('portal' || left(gen_random_uuid()::text, 8), $1, 'Portal', '{portal-app}', 'lumi.exchange', '{"keys":[]}') RETURNING id`, pid).Scan(&cid); err != nil {
		t.Fatal(err)
	}
	tok, _ := auth.IssueToken()
	now := time.Now().UTC()
	exp := now.Add(time.Hour)
	if err := pg.NewSessionStore(e.pool).Create(e.ctx, domain.Session{Token: tok, UserID: e.users[user].ID, CreatedAt: now, ExpiresAt: exp,
		LastUsedAt: now, Client: domain.ClientExchange, AuthMethod: "exchange:portal", RootExpiresAt: &exp, ExchangeClientID: &cid}); err != nil {
		t.Fatal(err)
	}
	return tok
}

// TestExchange_RouteAllowlistLint and the deny matrix: every registered
// route is either allow-listed (never refused by the gate), public
// (binds no session) or refused with 403 exchange_forbidden. A new
// route fails here until it is placed.
func TestExchange_RouteAllowlistLint(t *testing.T) {
	e := newEnt(t)
	e.exec(`INSERT INTO server_settings (key, value) VALUES ('password_login', '"disabled"')`) // opens the device routes
	tok := exchangeSession(t, e, "alice")
	vault := uuid.NewString()
	seen := map[string]bool{}
	allowed := map[string]bool{}
	for _, r := range auth.ExchangeAllowedRoutes {
		allowed[r] = true
	}
	found := map[string]bool{}
	for _, rt := range e.app.GetRoutes(true) {
		key := rt.Method + " " + rt.Path
		if rt.Method == http.MethodHead || rt.Method == "USE" || seen[key] {
			continue
		}
		seen[key] = true
		found[key] = true
		path := strings.NewReplacer(":vault", vault, ":id", uuid.NewString(), ":user", uuid.NewString(), ":role", uuid.NewString(),
			":slug", "s", ":token", "t", ":host", "example.com", ":group", uuid.NewString(), ":file", "f.ics", "*", "a.png").Replace(rt.Path)
		if key == "GET /api/events" || key == "POST /api/auth/logout" {
			// An open SSE stream, and the logout that would end the
			// session: the gate is checked without calling them.
			if !auth.ExchangeAllowed(rt.Method, path) {
				t.Errorf("%s: not allowed", key)
			}
			continue
		}
		r := e.call(e.app, "Bearer "+tok, rt.Method, path, map[string]any{})
		forbidden := r.status == http.StatusForbidden && r.str("error") == "exchange_forbidden"
		switch {
		case allowed[key]:
			if forbidden || !auth.ExchangeAllowed(rt.Method, path) {
				t.Errorf("%s: allow-listed route refused: %d %s", key, r.status, r.raw)
			}
		case exchangePublic[key]:
			if r.status == http.StatusOK && strings.Contains(r.raw, e.users["alice"].ID.String()) {
				t.Errorf("%s: a public route acted as the exchange user: %s", key, r.raw)
			}
		default:
			if !forbidden {
				t.Errorf("%s: an exchange session got %d %s (want 403 exchange_forbidden; place the route in the allow-list or the public list)", key, r.status, r.raw)
			}
		}
	}
	for k := range allowed {
		if !found[k] {
			t.Errorf("allow-listed %s is not a route of the server", k)
		}
	}
	if len(seen) < 120 {
		t.Fatalf("only %d routes", len(seen))
	}
}

// TestExchange_DeniedRoutesMatrix pins every denied surface of §9.12.5.
func TestExchange_DeniedRoutesMatrix(t *testing.T) {
	e := newEnt(t)
	e.exec(`INSERT INTO server_settings (key, value) VALUES ('password_login', '"disabled"')`)
	tok := exchangeSession(t, e, "alice")
	v := uuid.NewString()
	for _, c := range []struct{ method, path string }{
		{"POST", "/api/auth/device/approve"}, {"POST", "/api/auth/device/deny"}, {"POST", "/api/auth/device/verify"},
		{"POST", "/api/auth/device-links"},
		{"GET", "/api/auth/mfa"}, {"POST", "/api/auth/mfa/totp"}, {"POST", "/api/auth/mfa/recovery-codes"}, {"POST", "/api/auth/step-up"},
		{"POST", "/api/users/me/password"}, {"POST", "/api/auth/sso/" + uuid.NewString() + "/link-start"}, {"POST", "/api/auth/sso/link/complete"},
		{"DELETE", "/api/users/me/identities/" + uuid.NewString()},
		{"POST", "/api/agent-tokens"}, {"GET", "/api/agent-tokens"},
		{"POST", "/api/calendars"},
		{"POST", "/api/ai/confirmations/" + uuid.NewString() + "/approve"}, {"PUT", "/api/ai/consents"},
		{"PATCH", "/api/org/members/" + uuid.NewString()}, {"POST", "/api/groups"}, {"POST", "/api/org/books/" + v + "/self-add"},
		{"PUT", "/api/vaults/" + v + "/grants"},
		{"POST", "/api/vaults/" + v + "/federation-invites"}, {"DELETE", "/api/vaults/" + v + "/federations/x"},
		{"GET", "/api/users/me/export"}, {"DELETE", "/api/users/me"},
		{"PUT", "/api/vaults/" + v + "/folders"}, {"PATCH", "/api/vaults/" + v + "/folders"}, {"DELETE", "/api/vaults/" + v + "/folders"},
		{"PATCH", "/api/vaults/" + v + "/folders/" + v}, {"DELETE", "/api/vaults/" + v + "/folders/" + v}, {"GET", "/api/vaults/" + v + "/folders/" + v},
		{"POST", "/api/vaults/" + v + "/folders/rename"},
		{"PATCH", "/api/vaults/" + v}, {"DELETE", "/api/vaults/" + v}, {"POST", "/api/vaults/" + v + "/transfer-ownership"},
		{"POST", "/api/auth/logout/../device-links"},
	} {
		r := e.call(e.app, "Bearer "+tok, c.method, c.path, map[string]any{})
		if r.status != http.StatusForbidden || r.str("error") != "exchange_forbidden" {
			t.Errorf("%s %s: %d %s", c.method, c.path, r.status, r.raw)
		}
	}
	// Logout of its own session works; scope device does not.
	if r := e.call(e.app, "Bearer "+tok, "POST", "/api/auth/logout", map[string]any{"scope": "device"}); r.status != 403 || r.str("error") != "exchange_forbidden" {
		t.Fatalf("logout device: %d %s", r.status, r.raw)
	}
	if r := e.call(e.app, "Bearer "+tok, "GET", "/api/users/me", nil); r.status != 200 {
		t.Fatalf("me: %d %s", r.status, r.raw)
	}
	if r := e.call(e.app, "Bearer "+tok, "POST", "/api/auth/logout", nil); r.status != 204 {
		t.Fatalf("logout: %d %s", r.status, r.raw)
	}
	if r := e.call(e.app, "Bearer "+tok, "GET", "/api/users/me", nil); r.status != 401 {
		t.Fatalf("after logout: %d", r.status)
	}
}

func TestExchange_CannotApproveDevice(t *testing.T) {
	e := newEnt(t)
	e.exec(`INSERT INTO server_settings (key, value) VALUES ('password_login', '"disabled"')`)
	code := e.call(e.app, "", "POST", "/api/auth/device/code", map[string]string{"client": "tui", "label": "x"})
	if code.status != 200 {
		t.Fatalf("code: %d %s", code.status, code.raw)
	}
	tok := exchangeSession(t, e, "alice")
	for _, p := range []string{"verify", "approve", "deny"} {
		r := e.call(e.app, "Bearer "+tok, "POST", "/api/auth/device/"+p, map[string]string{"user_code": code.str("user_code")})
		if r.status != 403 {
			t.Fatalf("%s: %d %s", p, r.status, r.raw)
		}
	}
}

func TestExchange_CannotIssueDeviceLink(t *testing.T) {
	e := newEnt(t)
	tok := exchangeSession(t, e, "alice")
	r := e.call(e.app, "Bearer "+tok, "POST", "/api/auth/device-links", map[string]string{"challenge": strings.Repeat("A", 43)})
	if r.status != 403 || r.str("error") != "exchange_forbidden" {
		t.Fatalf("device link: %d %s", r.status, r.raw)
	}
}

func TestExchange_CannotMintAgentToken(t *testing.T) {
	e := newEnt(t)
	tok := exchangeSession(t, e, "alice")
	r := e.call(e.app, "Bearer "+tok, "POST", "/api/agent-tokens", map[string]any{"name": "x", "runtime": "mcp", "all_books": true})
	if r.status != 403 || r.str("error") != "exchange_forbidden" {
		t.Fatalf("agent token: %d %s", r.status, r.raw)
	}
}

func TestExchange_CannotConfirmAIWrite(t *testing.T) {
	e := newEnt(t)
	tok := exchangeSession(t, e, "alice")
	r := e.call(e.app, "Bearer "+tok, "POST", "/api/ai/confirmations/"+uuid.NewString()+"/approve", nil)
	if r.status != 403 || r.str("error") != "exchange_forbidden" {
		t.Fatalf("confirm: %d %s", r.status, r.raw)
	}
}

// TestExchange_OffIs404: without LUMI_TOKEN_EXCHANGE the route does not
// exist and the admin routes answer 404 (§9.12.1, no feature oracle).
func TestExchange_OffIs404(t *testing.T) {
	e := newEnt(t)
	r := e.call(e.app, "", "POST", "/api/auth/exchange", map[string]string{"grant_type": "x"})
	if r.status != 404 {
		t.Fatalf("exchange while off: %d %s", r.status, r.raw)
	}
}

// TestExchange_ReadsFolderRulesAsThePerson: an exchange session reads
// exactly what the person's own session reads, allow-lists only with
// folder.manage; a folder the person cannot see is not named; and it
// changes no rule, even for someone who may.
func TestExchange_ReadsFolderRulesAsThePerson(t *testing.T) {
	fb := newFolderBook(t)
	e := fb.e
	as := map[string]string{}
	for _, u := range []string{"alice", "bob", "boss", "carol"} {
		as[u] = "Bearer " + exchangeSession(t, e, u)
		own, ex := e.do(u, "GET", fb.url("/folders"), nil), e.call(e.app, as[u], "GET", fb.url("/folders"), nil)
		if own.status != 200 || ex.status != 200 || ex.raw != own.raw {
			t.Fatalf("%s: exchange %d %s, own session %d %s", u, ex.status, ex.raw, own.status, own.raw)
		}
		if sees := u == "alice" || u == "carol"; strings.Contains(ex.raw, "RH/") != sees || strings.Contains(ex.raw, fb.rule) != sees {
			t.Errorf("%s: %s", u, ex.raw)
		}
		if strings.Contains(ex.raw, `"acl"`) != (u == "alice") {
			t.Errorf("%s: allow-list: %s", u, ex.raw)
		}
	}
	for _, c := range []struct{ method, path string }{
		{"PUT", "/folders"}, {"PATCH", "/folders"}, {"DELETE", "/folders"}, {"PATCH", "/folders/" + fb.rule}, {"DELETE", "/folders/" + fb.rule}, {"POST", "/folders/rename"},
	} {
		r := e.call(e.app, as["alice"], c.method, fb.url(c.path), map[string]any{"id": fb.rule, "prefix": "RH/", "acl": []any{}})
		if r.status != 403 || r.str("error") != "exchange_forbidden" {
			t.Errorf("%s %s: %d %s", c.method, c.path, r.status, r.raw)
		}
	}
	if r := e.call(e.app, as["alice"], "GET", fb.url("/folders"), nil); !strings.Contains(r.raw, fb.rule) {
		t.Fatalf("rule changed: %s", r.raw)
	}
	// Not a member: as for an ordinary session.
	other := e.book("bob", map[string]any{})
	own, ex := e.do("carol", "GET", "/api/vaults/"+other+"/folders", nil), e.call(e.app, as["carol"], "GET", "/api/vaults/"+other+"/folders", nil)
	if ex.status != own.status || ex.raw != own.raw || ex.status/100 == 2 {
		t.Fatalf("not a member: exchange %d %s, own %d %s", ex.status, ex.raw, own.status, own.raw)
	}
}
