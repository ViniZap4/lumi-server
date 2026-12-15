package agent_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/agent"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

func TestAgent_TokenOnlyAsBearer(t *testing.T) {
	f := newFixture(t)
	f.consentAll("anthropic")
	secret, _ := f.mint(agent.MintInput{AllBooks: true, Scope: []string{"read"}})
	path := "/api/vaults/" + f.personal.String() + "/notes/a"

	if r := f.req("GET", path, nil, agentHdr(secret, "r1")); r.status != 200 {
		t.Fatalf("bearer: %d %v", r.status, r.body)
	}
	if r := f.req("GET", path, nil, map[string]string{"X-Lumi-Token": secret, agent.HeaderRun: "r1"}); r.status != 401 {
		t.Fatalf("X-Lumi-Token must not carry an lpk_: %d", r.status)
	}
	if r := f.req("GET", path+"?token="+secret, nil, map[string]string{agent.HeaderRun: "r1"}); r.status != 401 {
		t.Fatalf("?token= must not carry an lpk_: %d", r.status)
	}
	if r := f.req("GET", path, nil, agentHdr("lpk_"+secret[4:10], "r1")); r.status != 401 {
		t.Fatalf("malformed token: %d", r.status)
	}
}

func TestAgent_RevokedAndExpired(t *testing.T) {
	f := newFixture(t)
	f.consentAll("anthropic")
	secret, tok := f.mint(agent.MintInput{AllBooks: true, Scope: []string{"read"}})
	path := "/api/vaults/" + f.personal.String() + "/notes/a"
	f.store.SetExpiry(tok.ID, f.now.Add(-time.Second))
	if r := f.req("GET", path, nil, agentHdr(secret, "r1")); r.status != 401 || r.code() != "token_expired" {
		t.Fatalf("expired: %d %v", r.status, r.body)
	}
	f.store.SetExpiry(tok.ID, f.now.Add(time.Hour))
	if r := f.req("DELETE", "/api/agent-tokens/"+tok.ID.String(), nil, sessHdr("web")); r.status != 204 {
		t.Fatalf("revoke: %d %v", r.status, r.body)
	}
	if r := f.req("GET", path, nil, agentHdr(secret, "r1")); r.status != 401 || r.code() != "unauthorized" {
		t.Fatalf("revoked: %d %v", r.status, r.body)
	}
	if !slices.Contains(f.audit.actions(), domain.ActionAgentTokenRevoke) || !slices.Contains(f.audit.actions(), domain.ActionAgentTokenCreate) {
		t.Fatalf("audit: %v", f.audit.actions())
	}
}

// Every route outside the allowlist, and every hard-floor capability, is
// refused before its handler runs — whatever the token's scope.
func TestAgent_HardFloorAndAllowlistDenials(t *testing.T) {
	f := newFixture(t)
	f.consentAll("anthropic")
	secret, tok := f.mint(agent.MintInput{AllBooks: true, Scope: []string{"destructive"}})
	h := agentHdr(secret, "r1")
	v := f.personal.String() // the user is Admin ("*") here
	denied := []struct{ method, path, handler string }{
		{"PATCH", "/api/vaults/" + v + "/members/" + f.other.String(), "members.patch"},
		{"GET", "/api/vaults/" + v + "/members", "members.list"},
		{"POST", "/api/vaults/" + v + "/roles", "roles.create"},
		{"POST", "/api/vaults/" + v + "/invites", "invites.create"},
		{"PATCH", "/api/vaults/" + v, "vault.patch"},
		{"DELETE", "/api/vaults/" + v, "vault.delete"},
		{"GET", "/api/vaults/" + v + "/audit", "audit"},
		{"POST", "/api/vaults/" + v + "/notes/a/ws-ticket", "ws-ticket"},
		{"GET", "/api/events", "events"},
		{"DELETE", "/api/users/me", "users.delete"},
		{"POST", "/api/auth/logout", "logout"},
		{"POST", "/api/auth/device-links", "device-links"},
		// The AI layer's own people-only routes.
		{"POST", "/api/agent-tokens", ""},
		{"GET", "/api/agent-tokens", ""},
		{"DELETE", "/api/agent-tokens/" + tok.ID.String(), ""},
		{"PUT", "/api/vaults/" + v + "/ai-policy", ""},
		{"GET", "/api/ai/consents", ""},
		{"PUT", "/api/ai/consents", ""},
		{"DELETE", "/api/ai/consents", ""},
		{"GET", "/api/ai/consents/export", ""},
		{"GET", "/api/ai/confirmations", ""},
		{"POST", "/api/ai/confirmations/lcf_x/approve", ""},
		{"POST", "/api/ai/confirmations/lcf_x/deny", ""},
		// Case and trailing-slash variants of a denied route.
		{"GET", "/API/Vaults/" + v + "/Members/", "members.list"},
		// Unknown routes.
		{"GET", "/api/admin/v1/users", ""},
		{"GET", "/api/vaults/" + v + "/notes/a/snapshot", ""},
		{"POST", "/api/vaults/" + v + "/notes/a/diff", ""},
		{"POST", "/api/vaults/" + v + "/notes", ""},
	}
	for _, d := range denied {
		f.resetRan()
		r := f.req(d.method, d.path, map[string]any{}, h)
		if r.status != http.StatusForbidden || r.code() != "agent_forbidden" {
			t.Errorf("%s %s: %d %v", d.method, d.path, r.status, r.body)
		}
		if d.handler != "" && f.ran(d.handler) {
			t.Errorf("%s %s: handler ran", d.method, d.path)
		}
	}
}

func TestAgent_RunHeaderRequired(t *testing.T) {
	f := newFixture(t)
	f.consentAll("anthropic")
	secret, _ := f.mint(agent.MintInput{AllBooks: true, Scope: []string{"read"}})
	path := "/api/vaults/" + f.personal.String() + "/notes/a"
	if r := f.req("GET", path, nil, agentHdr(secret, "")); r.status != 400 || r.code() != "agent_run_required" {
		t.Fatalf("no run: %d %v", r.status, r.body)
	}
	if r := f.req("GET", path, nil, agentHdr(secret, "bad run")); r.status != 400 {
		t.Fatalf("bad run: %d", r.status)
	}
	// Introspection works without a run.
	if r := f.req("GET", "/api/agent-tokens/self", nil, agentHdr(secret, "")); r.status != 200 {
		t.Fatalf("self: %d %v", r.status, r.body)
	}
}

func TestAgent_BookScopePolicyAndConsent(t *testing.T) {
	f := newFixture(t)
	secret, _ := f.mint(agent.MintInput{Books: []uuid.UUID{f.personal, f.shared}, Scope: []string{"write"}})
	h := agentHdr(secret, "r1")
	get := func(v uuid.UUID) resp { return f.req("GET", "/api/vaults/"+v.String()+"/notes/a", nil, h) }

	// No consent yet.
	if r := get(f.personal); r.status != 403 || r.code() != "ai_consent_required" {
		t.Fatalf("consent required: %d %v", r.status, r.body)
	}
	f.consentAll("anthropic")
	if r := get(f.personal); r.status != 200 {
		t.Fatalf("personal default allowed: %d %v", r.status, r.body)
	}
	// Shared book: off by default.
	if r := get(f.shared); r.status != 403 || r.code() != "ai_policy_off" {
		t.Fatalf("shared default off: %d %v", r.status, r.body)
	}
	// A book outside the token scope (even one the user may read).
	if r := get(f.foreign); r.status != 403 || r.reason() != "book_out_of_scope" {
		t.Fatalf("out of scope: %d %v", r.status, r.body)
	}
	// Only a book admin (vault.manage) can turn a shared book on, from a session.
	if r := f.req("PUT", "/api/vaults/"+f.shared.String()+"/ai-policy", map[string]any{"policy": "read"}, sessHdr("web")); r.status != 403 {
		t.Fatalf("editor set policy: %d %v", r.status, r.body)
	}
	if r := f.req("PUT", "/api/vaults/"+f.shared.String()+"/ai-policy", map[string]any{"policy": "read"}, map[string]string{"X-Lumi-Token": "sess-other"}); r.status != 200 || r.body["effective"] != "read" || r.body["set_by"] == nil {
		t.Fatalf("admin set policy: %d %v", r.status, r.body)
	}
	if !slices.Contains(f.feed.updated, "ai_policy") {
		t.Fatal("vault.updated ai_policy not published")
	}
	if r := get(f.shared); r.status != 200 {
		t.Fatalf("shared read: %d %v", r.status, r.body)
	}
	// Read policy: a write is refused even with a write scope and an Editor role.
	if r := f.req("POST", "/api/vaults/"+f.shared.String()+"/ops", map[string]any{}, h); r.status != 403 {
		t.Fatalf("read-only write: %d %v", r.status, r.body)
	}
	// Per-book never beats the all-books always.
	if _, err := f.svc.SetConsent(context.Background(), f.user, "anthropic", &f.personal, "never"); err != nil {
		t.Fatal(err)
	}
	if r := get(f.personal); r.status != 403 || r.code() != "ai_consent_denied" {
		t.Fatalf("never: %d %v", r.status, r.body)
	}
	// Once: valid for an hour.
	if _, err := f.svc.SetConsent(context.Background(), f.user, "anthropic", &f.personal, "once"); err != nil {
		t.Fatal(err)
	}
	if r := get(f.personal); r.status != 200 {
		t.Fatalf("once: %d %v", r.status, r.body)
	}
	f.now = f.now.Add(2 * time.Hour)
	f.store.SetExpiry(mustToken(t, f).ID, f.now.Add(time.Hour))
	if r := get(f.personal); r.status != 200 {
		// The expired once falls back to the all-books always.
		t.Fatalf("expired once → all-books always: %d %v", r.status, r.body)
	}
}

func mustToken(t *testing.T, f *fixture) domain.AgentToken {
	t.Helper()
	ts, _ := f.svc.List(context.Background(), f.user)
	if len(ts) == 0 {
		t.Fatal("no token")
	}
	return ts[0]
}

func TestAgent_IntersectionThroughCapguard(t *testing.T) {
	f := newFixture(t)
	f.consentAll("anthropic")
	read, _ := f.mint(agent.MintInput{AllBooks: true, Scope: []string{"read"}})
	write, _ := f.mint(agent.MintInput{AllBooks: true, Scope: []string{"write"}, Name: "w"})
	ops := "/api/vaults/" + f.personal.String() + "/ops"
	// Admin role ∩ read scope → no note.edit.
	if r := f.req("POST", ops, map[string]any{}, agentHdr(read, "r1")); r.status != 403 || r.code() != "capability_missing" {
		t.Fatalf("read scope write: %d %v", r.status, r.body)
	}
	if r := f.req("POST", ops, map[string]any{}, agentHdr(write, "r1")); r.status != 200 {
		t.Fatalf("write scope: %d %v", r.status, r.body)
	}
	// Viewer role ∩ write scope → no note.edit.
	f.roles.Set(f.personal, f.user, domain.CapNoteRead)
	if r := f.req("POST", ops, map[string]any{}, agentHdr(write, "r1")); r.status != 403 {
		t.Fatalf("viewer role write: %d %v", r.status, r.body)
	}
}

func TestAgent_MintValidation(t *testing.T) {
	f := newFixture(t)
	ok := map[string]any{"name": "Claude", "runtime": "mcp", "books": "*", "scope": []string{"read"}}
	r := f.req("POST", "/api/agent-tokens", ok, sessHdr("web"))
	if r.status != 201 {
		t.Fatalf("mint: %d %v", r.status, r.body)
	}
	secret, _ := r.body["token"].(string)
	view, _ := r.body["agent_token"].(map[string]any)
	if len(secret) != 47 || secret[:4] != "lpk_" || view["origin"] != "ai:mcp" || view["provider"] != "anthropic" || view["books"] != "*" {
		t.Fatalf("mint body: %v", r.body)
	}
	// The secret is never listed again.
	l := f.req("GET", "/api/agent-tokens", nil, sessHdr("web"))
	if l.status != 200 {
		t.Fatal(l.status)
	}
	for _, x := range l.body["agent_tokens"].([]any) {
		m := x.(map[string]any)
		if _, has := m["token"]; has {
			t.Fatal("secret listed")
		}
	}
	bad := []map[string]any{
		{"name": "", "runtime": "mcp", "books": "*", "scope": []string{"read"}},
		{"name": "x", "runtime": "web", "books": "*", "scope": []string{"read"}},
		{"name": "x", "runtime": "mac", "books": "*", "scope": []string{"read"}}, // provider required
		{"name": "x", "runtime": "mcp", "books": "all", "scope": []string{"read"}},
		{"name": "x", "runtime": "mcp", "books": []string{f.foreign.String()}, "scope": []string{"read"}}, // not a member
		{"name": "x", "runtime": "mcp", "books": "*", "scope": []string{"members"}},
		{"name": "x", "runtime": "mcp", "books": "*", "scope": []string{"read"}, "expires_in_days": 400},
		{"name": "x", "runtime": "mcp", "books": "*", "scope": []string{"read"}, "origin": "op:web"},
	}
	for i, b := range bad {
		if r := f.req("POST", "/api/agent-tokens", b, sessHdr("web")); r.status != 400 {
			t.Errorf("bad %d: %d %v", i, r.status, r.body)
		}
	}
	// At most 20 active tokens.
	for i := 0; i < domain.AgentTokensPerUser-1; i++ {
		f.mint(agent.MintInput{AllBooks: true, Scope: []string{"read"}})
	}
	if r := f.req("POST", "/api/agent-tokens", ok, sessHdr("web")); r.status != 409 {
		t.Fatalf("21st token: %d", r.status)
	}
}

func TestAgent_Self(t *testing.T) {
	f := newFixture(t)
	f.consentAll("anthropic")
	secret, _ := f.mint(agent.MintInput{AllBooks: true, Scope: []string{"destructive"}})
	r := f.req("GET", "/api/agent-tokens/self", nil, agentHdr(secret, "r9"))
	if r.status != 200 {
		t.Fatalf("%d %v", r.status, r.body)
	}
	books := r.body["books"].([]any)
	if len(books) != 2 {
		t.Fatalf("books: %v", books)
	}
	for _, b := range books {
		m := b.(map[string]any)
		switch m["vault_id"] {
		case f.personal.String():
			if m["ai_policy"] != "allowed" || len(m["scope"].([]any)) != 3 {
				t.Errorf("personal: %v", m)
			}
		case f.shared.String():
			if m["error"] != "ai_policy_off" {
				t.Errorf("shared: %v", m)
			}
		}
	}
	// A session asking for "self" is not an agent.
	if r := f.req("GET", "/api/agent-tokens/self", nil, sessHdr("web")); r.status != 400 {
		t.Fatalf("session self: %d", r.status)
	}
}

func TestAgent_TaintBySharedReadAndHeader(t *testing.T) {
	f := newFixture(t)
	f.consentAll("anthropic")
	secret, tok := f.mint(agent.MintInput{AllBooks: true, Scope: []string{"write"}})
	// Admin of the shared book turns AI on.
	if r := f.req("PUT", "/api/vaults/"+f.shared.String()+"/ai-policy", map[string]any{"policy": "allowed"}, map[string]string{"X-Lumi-Token": "sess-other"}); r.status != 200 {
		t.Fatal(r.status)
	}
	// A personal read does not taint.
	f.req("GET", "/api/vaults/"+f.personal.String()+"/notes/a", nil, agentHdr(secret, "r1"))
	if run, _ := f.store.Run(tok.ID, "r1"); run.TaintedAt != nil {
		t.Fatal("personal read tainted the run")
	}
	// A refused request on a shared book carries no content: no taint.
	f.roles.Set(f.shared, f.user, domain.CapNoteRead)
	f.req("POST", "/api/vaults/"+f.shared.String()+"/ops", map[string]any{}, agentHdr(secret, "r1"))
	if run, _ := f.store.Run(tok.ID, "r1"); run.TaintedAt != nil {
		t.Fatal("a 403 tainted the run")
	}
	// A shared read taints this run only.
	f.req("GET", "/api/vaults/"+f.shared.String()+"/notes/a", nil, agentHdr(secret, "r1"))
	if run, _ := f.store.Run(tok.ID, "r1"); run.TaintedAt == nil || run.TaintReason != domain.TaintSharedRead {
		t.Fatalf("shared read did not taint: %+v", run)
	}
	if run, _ := f.store.Run(tok.ID, "r2"); run.TaintedAt != nil {
		t.Fatal("taint leaked to another run")
	}
	// The harness can declare external content.
	h := agentHdr(secret, "r3")
	h[agent.HeaderTaint] = "external"
	f.req("GET", "/api/vaults/"+f.personal.String()+"/notes/a", nil, h)
	if run, _ := f.store.Run(tok.ID, "r3"); run.TaintedAt == nil || run.TaintReason != domain.TaintExternal {
		t.Fatalf("external taint: %+v", run)
	}
	// Taint never clears within the run.
	f.req("GET", "/api/vaults/"+f.personal.String()+"/notes/a", nil, agentHdr(secret, "r3"))
	if run, _ := f.store.Run(tok.ID, "r3"); run.TaintedAt == nil {
		t.Fatal("taint cleared")
	}
	// A run idle for longer than its TTL starts over.
	f.now = f.now.Add(domain.AgentRunTTL + time.Minute)
	f.store.SetExpiry(tok.ID, f.now.Add(time.Hour))
	f.req("GET", "/api/vaults/"+f.personal.String()+"/notes/a", nil, agentHdr(secret, "r3"))
	if run, _ := f.store.Run(tok.ID, "r3"); run.TaintedAt != nil {
		t.Fatal("an expired run kept its taint")
	}
}

// The confirmation is decided only by a person: a session of a client
// with a human UI. Never the lpk_, never a cli session.
func TestAgent_ConfirmationHumanOnlySingleUseExpiry(t *testing.T) {
	f := newFixture(t)
	f.consentAll("anthropic")
	secret, tok := f.mint(agent.MintInput{AllBooks: true, Scope: []string{"destructive"}})
	_, tok2 := f.mint(agent.MintInput{AllBooks: true, Scope: []string{"destructive"}, Name: "other"})
	ctx := context.Background()
	a, d := f.svc.GateVault(ctx, &domain.AgentContext{Token: tok, RunID: "r1"}, f.personal)
	if d != nil {
		t.Fatal(d.Code)
	}
	hash := "1111111111111111111111111111111111111111111111111111111111111111"
	ticket, err := f.svc.RequestConfirmation(ctx, a, f.personal, hash, []string{"destructive"}, agent.ConfirmSummary{Ops: []string{"card.delete"}, Notes: []string{"board"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.feed.confirms) != 1 || f.feed.confirms[0]["confirmation_id"] != ticket.ID {
		t.Fatalf("ai.confirm not published: %v", f.feed.confirms)
	}
	// Pending: not redeemable.
	if st, _ := f.svc.RedeemConfirmation(ctx, a, ticket.Token, hash); st != domain.ConfirmPending {
		t.Fatalf("pending redeem: %s", st)
	}
	// The token cannot approve itself (route denied for lpk_).
	if r := f.req("POST", "/api/ai/confirmations/"+ticket.ID+"/approve", nil, agentHdr(secret, "r1")); r.status != 403 || r.code() != "agent_forbidden" {
		t.Fatalf("lpk_ approve: %d %v", r.status, r.body)
	}
	// It can poll its status.
	if r := f.req("GET", "/api/ai/confirmations/"+ticket.ID, nil, agentHdr(secret, "")); r.status != 200 || r.body["status"] != "pending" {
		t.Fatalf("poll: %d %v", r.status, r.body)
	}
	// A cli session is a script, not a person.
	if r := f.req("POST", "/api/ai/confirmations/"+ticket.ID+"/approve", nil, sessHdr("cli")); r.status != 403 || r.code() != "confirmation_needs_app" {
		t.Fatalf("cli approve: %d %v", r.status, r.body)
	}
	// Someone else's session cannot see or decide it.
	if r := f.req("POST", "/api/ai/confirmations/"+ticket.ID+"/approve", nil, map[string]string{"X-Lumi-Token": "sess-other"}); r.status != 404 {
		t.Fatalf("other user approve: %d %v", r.status, r.body)
	}
	// The pending list shows it to the user's app.
	if r := f.req("GET", "/api/ai/confirmations", nil, sessHdr("apple")); r.status != 200 || len(r.body["confirmations"].([]any)) != 1 {
		t.Fatalf("pending list: %d %v", r.status, r.body)
	}
	// The TUI (a person at a terminal) approves.
	if r := f.req("POST", "/api/ai/confirmations/"+ticket.ID+"/approve", nil, sessHdr("tui")); r.status != 200 || r.body["status"] != "approved" || r.body["decided_by_client"] != "tui" {
		t.Fatalf("tui approve: %d %v", r.status, r.body)
	}
	// Another token cannot redeem it; nor can another request.
	a2, _ := f.svc.GateVault(ctx, &domain.AgentContext{Token: tok2, RunID: "r1"}, f.personal)
	if st, _ := f.svc.RedeemConfirmation(ctx, a2, ticket.Token, hash); st != agent.RedeemInvalid {
		t.Fatalf("other token: %s", st)
	}
	if st, _ := f.svc.RedeemConfirmation(ctx, a, ticket.Token, "2222222222222222222222222222222222222222222222222222222222222222"); st != agent.RedeemInvalid {
		t.Fatalf("other request: %s", st)
	}
	// Single use.
	if st, _ := f.svc.RedeemConfirmation(ctx, a, ticket.Token, hash); st != agent.RedeemOK {
		t.Fatalf("redeem: %s", st)
	}
	if st, _ := f.svc.RedeemConfirmation(ctx, a, ticket.Token, hash); st != domain.ConfirmUsed {
		t.Fatalf("second redeem: %s", st)
	}
	// Deciding twice is refused.
	if r := f.req("POST", "/api/ai/confirmations/"+ticket.ID+"/deny", nil, sessHdr("web")); r.status != 404 {
		t.Fatalf("decide twice: %d", r.status)
	}

	// Expiry: 120 s to decide and redeem.
	t2, _ := f.svc.RequestConfirmation(ctx, a, f.personal, hash, []string{"tainted"}, agent.ConfirmSummary{})
	if r := f.req("POST", "/api/ai/confirmations/"+t2.ID+"/approve", nil, sessHdr("web")); r.status != 200 {
		t.Fatal(r.status)
	}
	f.now = f.now.Add(domain.AIConfirmationTTL + time.Second)
	f.store.SetExpiry(tok.ID, f.now.Add(time.Hour))
	if st, _ := f.svc.RedeemConfirmation(ctx, a, t2.Token, hash); st != domain.ConfirmExpired {
		t.Fatalf("expired redeem: %s", st)
	}
	t3, _ := f.svc.RequestConfirmation(ctx, a, f.personal, hash, []string{"tainted"}, agent.ConfirmSummary{})
	f.now = f.now.Add(domain.AIConfirmationTTL + time.Second)
	if r := f.req("POST", "/api/ai/confirmations/"+t3.ID+"/approve", nil, sessHdr("web")); r.status != 404 {
		t.Fatalf("approve after expiry: %d", r.status)
	}
	// Denied stays denied.
	f.store.SetExpiry(tok.ID, f.now.Add(time.Hour))
	t4, _ := f.svc.RequestConfirmation(ctx, a, f.personal, hash, []string{"destructive"}, agent.ConfirmSummary{})
	if r := f.req("POST", "/api/ai/confirmations/"+t4.ID+"/deny", nil, sessHdr("web")); r.status != 200 || r.body["status"] != "denied" {
		t.Fatalf("deny: %d %v", r.status, r.body)
	}
	if st, _ := f.svc.RedeemConfirmation(ctx, a, t4.Token, hash); st != domain.ConfirmDenied {
		t.Fatalf("denied redeem: %s", st)
	}
	for _, want := range []string{domain.ActionAIConfirmRequest, domain.ActionAIConfirmApprove, domain.ActionAIConfirmDeny} {
		if !slices.Contains(f.audit.actions(), want) {
			t.Errorf("audit missing %s", want)
		}
	}
}

func TestAgent_ConsentsEraseExport(t *testing.T) {
	f := newFixture(t)
	f.mint(agent.MintInput{AllBooks: true, Scope: []string{"read"}})
	if r := f.req("PUT", "/api/ai/consents", map[string]any{"provider": "anthropic", "vault_id": nil, "scope": "always"}, sessHdr("web")); r.status != 200 {
		t.Fatalf("set: %d %v", r.status, r.body)
	}
	if r := f.req("PUT", "/api/ai/consents", map[string]any{"provider": "ollama", "vault_id": f.personal, "scope": "once"}, sessHdr("web")); r.status != 200 || r.body["expires_at"] == nil {
		t.Fatalf("set once: %d %v", r.status, r.body)
	}
	if r := f.req("PUT", "/api/ai/consents", map[string]any{"provider": "anthropic", "vault_id": f.foreign, "scope": "always"}, sessHdr("web")); r.status != 400 {
		t.Fatalf("foreign book consent: %d", r.status)
	}
	if r := f.req("PUT", "/api/ai/consents", map[string]any{"provider": "openai", "scope": "always"}, sessHdr("web")); r.status != 400 {
		t.Fatalf("unknown provider: %d", r.status)
	}
	exp := f.req("GET", "/api/ai/consents/export", nil, sessHdr("web"))
	if exp.status != 200 || len(exp.body["ai_consents"].([]any)) != 2 || len(exp.body["agent_tokens"].([]any)) != 1 {
		t.Fatalf("export: %d %v", exp.status, exp.body)
	}
	for _, tk := range exp.body["agent_tokens"].([]any) {
		if _, has := tk.(map[string]any)["token"]; has {
			t.Fatal("export carries a secret")
		}
	}
	l := f.req("GET", "/api/ai/consents", nil, sessHdr("web"))
	first := l.body["ai_consents"].([]any)[0].(map[string]any)
	if r := f.req("DELETE", "/api/ai/consents/"+first["id"].(string), nil, map[string]string{"X-Lumi-Token": "sess-other"}); r.status != 404 {
		t.Fatalf("other user delete: %d", r.status)
	}
	if r := f.req("DELETE", "/api/ai/consents/"+first["id"].(string), nil, sessHdr("web")); r.status != 204 {
		t.Fatalf("delete: %d", r.status)
	}
	if r := f.req("DELETE", "/api/ai/consents", nil, sessHdr("web")); r.status != 200 || r.body["erased"].(float64) != 1 {
		t.Fatalf("erase: %d %v", r.status, r.body)
	}
	if l := f.req("GET", "/api/ai/consents", nil, sessHdr("web")); len(l.body["ai_consents"].([]any)) != 0 {
		t.Fatal("erase left rows")
	}
	if !slices.Contains(f.audit.actions(), domain.ActionAIConsentErase) {
		t.Fatal("erase not audited")
	}
}

func TestAgent_PolicyGetAndValidation(t *testing.T) {
	f := newFixture(t)
	r := f.req("GET", "/api/vaults/"+f.shared.String()+"/ai-policy", nil, sessHdr("web"))
	if r.status != 200 || r.body["effective"] != "off" || r.body["shared"] != true || r.body["policy"] != nil {
		t.Fatalf("shared default: %v", r.body)
	}
	if r := f.req("GET", "/api/vaults/"+f.foreign.String()+"/ai-policy", nil, sessHdr("web")); r.status != 403 {
		t.Fatalf("non-member: %d", r.status)
	}
	h := map[string]string{"X-Lumi-Token": "sess-other"}
	if r := f.req("PUT", "/api/vaults/"+f.shared.String()+"/ai-policy", map[string]any{"policy": "everything"}, h); r.status != 400 {
		t.Fatalf("bad policy: %d", r.status)
	}
	if r := f.req("PUT", "/api/vaults/"+f.shared.String()+"/ai-policy", map[string]any{"policy": nil}, h); r.status != 200 || r.body["effective"] != "off" {
		t.Fatalf("reset: %d %v", r.status, r.body)
	}
}

// docs/SPEC-ENTERPRISE.md §8.5: confirmation summaries and ai.confirm
// events name only notes the owner can see now.
func TestAgent_ConfirmationSummaryFolderFilter(t *testing.T) {
	f := newFixture(t)
	f.consentAll("anthropic")
	_, tok := f.mint(agent.MintInput{AllBooks: true, Scope: []string{"destructive"}})
	ctx := context.Background()
	a, d := f.svc.GateVault(ctx, &domain.AgentContext{Token: tok, RunID: "r1"}, f.personal)
	if d != nil {
		t.Fatal(d.Code)
	}
	hidden := map[string]bool{"nsecret": true}
	f.svc.SetNoteFilter(func(_ context.Context, _, _ uuid.UUID, ids []string) []string {
		var out []string
		for _, id := range ids {
			if !hidden[id] {
				out = append(out, id)
			}
		}
		return out
	})
	hash := "2222222222222222222222222222222222222222222222222222222222222222"
	if _, err := f.svc.RequestConfirmation(ctx, a, f.personal, hash, []string{"destructive"},
		agent.ConfirmSummary{Ops: []string{"note.delete"}, Notes: []string{"board", "nsecret"}}); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(f.feed.confirms[0]["notes"]) != "[board]" {
		t.Fatalf("ai.confirm names a hidden note: %v", f.feed.confirms[0]["notes"])
	}
	list, err := f.svc.PendingConfirmations(ctx, tok.UserID)
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	if s := string(list[0].Summary); strings.Contains(s, "nsecret") || !strings.Contains(s, "board") {
		t.Fatalf("summary: %s", s)
	}
}
