package notes

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// fakeAgentLayer is internal/agent's executor surface in memory: the gate
// returns the fixture's ceiling; confirmations are stored and approved by
// the test (standing in for a person's session).
type fakeAgentLayer struct {
	mu       sync.Mutex
	policy   string
	shared   bool
	deny     *domain.AgentDenied
	confirms map[string]*fakeConfirm // by secret
}

type fakeConfirm struct {
	id, hash string
	tokenID  uuid.UUID
	reasons  []string
	ops      []string
	urls     bool
	status   string
	used     bool
	expires  time.Time
}

func (l *fakeAgentLayer) GateVault(_ context.Context, a *domain.AgentContext, vaultID uuid.UUID) (*domain.AgentContext, *domain.AgentDenied) {
	if l.deny != nil {
		return nil, l.deny
	}
	out := *a
	out.VaultID, out.Policy, out.Shared = vaultID, l.policy, l.shared
	out.Ceiling = domain.AgentCeiling(a.Token.Scope, l.policy)
	return &out, nil
}

func (l *fakeAgentLayer) RequestConfirm(_ context.Context, a *domain.AgentContext, _ uuid.UUID, sha string, reasons, ops, _ []string, urls bool) (AgentConfirmTicket, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	secret := "lct_" + uuid.NewString()
	c := &fakeConfirm{id: "lcf_" + uuid.NewString(), hash: sha, tokenID: a.Token.ID, reasons: reasons, ops: ops, urls: urls, status: "pending", expires: time.Now().Add(domain.AIConfirmationTTL)}
	l.confirms[secret] = c
	return AgentConfirmTicket{ID: c.id, Token: secret, ExpiresAt: c.expires}, nil
}

func (l *fakeAgentLayer) RedeemConfirm(_ context.Context, a *domain.AgentContext, secret, sha string) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	c, ok := l.confirms[secret]
	if !ok || c.tokenID != a.Token.ID || c.hash != sha {
		return "invalid", nil
	}
	switch {
	case c.used:
		return "used", nil
	case !time.Now().Before(c.expires):
		return "expired", nil
	case c.status != "approved":
		return c.status, nil
	}
	c.used = true
	return "ok", nil
}

func (l *fakeAgentLayer) decide(secret, status string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.confirms[secret].status = status
}

type fakeAIFeed struct {
	mu     sync.Mutex
	events []map[string]any
}

func (f *fakeAIFeed) AIChangeset(_ uuid.UUID, data any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, data.(map[string]any))
}

func (f *fakeAIFeed) last() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.events) == 0 {
		return nil
	}
	return f.events[len(f.events)-1]
}

type agentOpsFixture struct {
	*opsFixture
	layer  *fakeAgentLayer
	feed   *fakeAIFeed
	tokens map[string]domain.AgentToken // by test header value
	taint  map[string]bool              // by run id
}

// newAgentOpsFixture is newOpsFixture whose requests carry an agent
// context when X-Test-Agent names a token (what the auth middleware and
// internal/agent set for a Bearer lpk_).
func newAgentOpsFixture(t *testing.T, policy string) *agentOpsFixture {
	f := &agentOpsFixture{opsFixture: newOpsFixture(t), layer: &fakeAgentLayer{policy: policy, confirms: map[string]*fakeConfirm{}},
		feed: &fakeAIFeed{}, tokens: map[string]domain.AgentToken{}, taint: map[string]bool{}}
	f.svc.SetAgentLayer(f.layer, f.feed)
	f.res.set(f.user, domain.Role{Name: "Admin", Capabilities: domain.SeedRoles()["Admin"]})
	for name, scope := range map[string][]string{"read": {"read"}, "write": {"read", "write"}, "destr": {"read", "write", "destructive"}, "destr2": {"read", "write", "destructive"}} {
		f.tokens[name] = domain.AgentToken{ID: uuid.New(), UserID: f.user, Name: "Claude " + name, Runtime: "mcp", Provider: "anthropic", AllBooks: true, Scope: scope}
	}
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		capguard.SetUserID(c, f.user)
		if name := c.Get("X-Test-Agent"); name != "" {
			run := c.Get("X-Test-Run")
			a := &domain.AgentContext{Token: f.tokens[name], RunID: run, Tainted: f.taint[run]}
			scoped, d := f.layer.GateVault(c.UserContext(), a, f.vault.ID)
			if d != nil {
				return c.Status(d.Status).JSON(fiber.Map{"error": d.Code})
			}
			capguard.SetAgent(c, scoped)
			return c.Next()
		}
		c.Locals("auth.session", &domain.Session{UserID: f.user, Client: f.client})
		return c.Next()
	})
	NewHandlers(f.svc).RegisterOps(app.Group("/api"))
	f.app = app
	return f
}

func (f *agentOpsFixture) agentOps(token, run string, req map[string]any) httpResp {
	f.t.Helper()
	return f.do("POST", "/api/vaults/"+f.vault.ID.String()+"/ops", req, map[string]string{"X-Test-Agent": token, "X-Test-Run": run})
}

func (f *agentOpsFixture) agentRevert(token, id string) httpResp {
	f.t.Helper()
	return f.do("POST", "/api/changesets/"+id+"/revert", nil, map[string]string{"X-Test-Agent": token, "X-Test-Run": "r1"})
}

func TestAgentOps_OriginChangesetAndFeed(t *testing.T) {
	f := newAgentOpsFixture(t, domain.AIPolicyAllowed)
	m := f.note("Inbox", "markdown", "# Hoje\n")
	r := f.agentOps("write", "r1", map[string]any{"ops": []any{op("task.add", m.ID, map[string]any{"text": "b"})}})
	if r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	rows := f.yjs.opRows(m.ID)
	if len(rows) == 0 || rows[len(rows)-1].OriginKind != "ai:mcp" || rows[len(rows)-1].ChangesetID != r.body.ChangesetID {
		t.Fatalf("log rows: %+v", rows)
	}
	cs, err := f.store.GetChangeset(context.Background(), r.body.ChangesetID)
	if err != nil || cs.Origin != "ai:mcp" || cs.AgentTokenID == nil || *cs.AgentTokenID != f.tokens["write"].ID || cs.RunID != "r1" {
		t.Fatalf("changeset: %+v %v", cs, err)
	}
	ev := f.feed.last()
	if ev == nil || ev["changeset_id"] != r.body.ChangesetID || ev["origin"] != "ai:mcp" || ev["token_name"] != "Claude write" || fmt.Sprint(ev["ops"]) != "[task.add]" {
		t.Fatalf("ai.changeset: %v", ev)
	}
	// A session write is op:* and publishes no ai.changeset.
	before := len(f.feed.events)
	r = f.ops(map[string]any{"ops": []any{op("task.add", m.ID, map[string]any{"text": "c"})}})
	if r.status != 200 || len(f.feed.events) != before {
		t.Fatalf("session write: %d, events %d", r.status, len(f.feed.events))
	}
	if rows := f.yjs.opRows(m.ID); rows[len(rows)-1].OriginKind != "op:tui" {
		t.Fatalf("session origin %q", rows[len(rows)-1].OriginKind)
	}
}

func TestAgentOps_Intersection(t *testing.T) {
	f := newAgentOpsFixture(t, domain.AIPolicyAllowed)
	m := f.note("Inbox", "markdown", "# Hoje\n\n- [ ] a\n")
	write := map[string]any{"ops": []any{op("task.add", m.ID, map[string]any{"text": "b"})}}
	read := map[string]any{"ops": []any{op("note.read", m.ID, map[string]any{})}}
	destr := map[string]any{"ops": []any{op("task.delete", m.ID, map[string]any{"task": task("- [ ] a", 0)})}}

	if r := f.agentOps("read", "r1", read); r.status != 200 {
		t.Fatalf("read scope read: %d %s", r.status, r.raw)
	}
	if r := f.agentOps("read", "r1", write); r.status != 403 || errCode(r) != "forbidden" || r.body.Error.Details["reason"] != "token_scope" {
		t.Fatalf("read scope write: %d %s", r.status, r.raw)
	}
	if r := f.agentOps("write", "r1", destr); r.status != 403 || r.body.Error.Details["capability"] != "destructive" {
		t.Fatalf("write scope destructive: %d %s", r.status, r.raw)
	}
	// Role cuts the scope: a Viewer's destructive token cannot write.
	f.res.set(f.user, domain.Role{Name: "Viewer", Capabilities: domain.SeedRoles()["Viewer"]})
	if r := f.agentOps("destr", "r1", write); r.status != 403 || r.body.Error.Details["capability"] != "note.edit" {
		t.Fatalf("viewer write: %d %s", r.status, r.raw)
	}
	f.res.set(f.user, domain.Role{Name: "Admin", Capabilities: domain.SeedRoles()["Admin"]})
	// Policy read: writes are ai_policy_read_only, reads pass.
	f.layer.policy = domain.AIPolicyRead
	if r := f.agentOps("destr", "r1", write); r.status != 403 || errCode(r) != "ai_policy_read_only" {
		t.Fatalf("read policy: %d %s", r.status, r.raw)
	}
	if r := f.agentOps("destr", "r1", read); r.status != 200 {
		t.Fatalf("read policy read: %d %s", r.status, r.raw)
	}
	if got := f.text(m.ID); got != "# Hoje\n\n- [ ] a\n" {
		t.Fatalf("a refused op changed the text: %q", got)
	}
}

func TestAgentOps_DestructiveNeedsHumanConfirmation(t *testing.T) {
	f := newAgentOpsFixture(t, domain.AIPolicyAllowed)
	m := f.note("Inbox", "markdown", "# Hoje\n\n- [ ] a\n- [ ] b\n")
	req := map[string]any{"idempotency_key": "k1", "ops": []any{op("task.delete", m.ID, map[string]any{"task": task("- [ ] a", 0)})}}

	r := f.agentOps("destr", "r1", req)
	if r.status != http.StatusConflict || errCode(r) != "needs_confirmation" {
		t.Fatalf("first: %d %s", r.status, r.raw)
	}
	d := r.body.Error.Details
	secret, _ := d["confirm_token"].(string)
	if secret == "" || d["confirmation_id"] == nil || d["approve"] != "session" || fmt.Sprint(d["reasons"]) != "[destructive]" {
		t.Fatalf("details: %v", d)
	}
	if got := f.text(m.ID); got != "# Hoje\n\n- [ ] a\n- [ ] b\n" {
		t.Fatalf("applied before confirmation: %q", got)
	}
	// Retry before a person decided.
	req["confirm_token"] = secret
	if r := f.agentOps("destr", "r1", req); r.status != http.StatusConflict || errCode(r) != "confirmation_pending" {
		t.Fatalf("pending: %d %s", r.status, r.raw)
	}
	f.layer.decide(secret, "approved")
	// Another token cannot use it; another request asks again.
	if r := f.agentOps("destr2", "r1", req); r.status != http.StatusConflict || errCode(r) != "needs_confirmation" {
		t.Fatalf("other token: %d %s", r.status, r.raw)
	}
	other := map[string]any{"confirm_token": secret, "ops": []any{op("task.delete", m.ID, map[string]any{"task": task("- [ ] b", 0)})}}
	if r := f.agentOps("destr", "r1", other); r.status != http.StatusConflict || errCode(r) != "needs_confirmation" {
		t.Fatalf("other request: %d %s", r.status, r.raw)
	}
	// The approved, identical request runs once.
	if r := f.agentOps("destr", "r1", req); r.status != http.StatusOK {
		t.Fatalf("approved: %d %s", r.status, r.raw)
	}
	if got := f.text(m.ID); got != "# Hoje\n\n- [ ] b\n" {
		t.Fatalf("after: %q", got)
	}
	// Same key + token again: the idempotent replay, not a second apply.
	if r := f.agentOps("destr", "r1", req); r.status != http.StatusOK || r.header.Get("Idempotent-Replayed") != "true" {
		t.Fatalf("replay: %d %s", r.status, r.raw)
	}
	// Without the key, the used token is not accepted again.
	delete(req, "idempotency_key")
	if r := f.agentOps("destr", "r1", req); r.status != http.StatusConflict || errCode(r) != "needs_confirmation" {
		t.Fatalf("reuse: %d %s", r.status, r.raw)
	}
	// Denied.
	req2 := map[string]any{"ops": []any{op("task.delete", m.ID, map[string]any{"task": task("- [ ] b", 0)})}}
	r = f.agentOps("destr", "r1", req2)
	s2 := r.body.Error.Details["confirm_token"].(string)
	f.layer.decide(s2, "denied")
	req2["confirm_token"] = s2
	if r := f.agentOps("destr", "r1", req2); r.status != http.StatusForbidden || errCode(r) != "confirmation_denied" {
		t.Fatalf("denied: %d %s", r.status, r.raw)
	}
	// A session never needs a confirmation for the same op.
	if r := f.ops(map[string]any{"ops": []any{op("task.delete", m.ID, map[string]any{"task": task("- [ ] b", 0)})}}); r.status != http.StatusOK {
		t.Fatalf("session destructive: %d %s", r.status, r.raw)
	}
}

func TestAgentOps_TaintedRunConfirmsEveryWrite(t *testing.T) {
	f := newAgentOpsFixture(t, domain.AIPolicyAllowed)
	m := f.note("Inbox", "markdown", "# Hoje\n")
	f.taint["r-t"] = true
	add := map[string]any{"ops": []any{op("task.add", m.ID, map[string]any{"text": "veja https://exemplo.com/x.png"})}}
	r := f.agentOps("write", "r-t", add)
	if r.status != http.StatusConflict || errCode(r) != "needs_confirmation" || fmt.Sprint(r.body.Error.Details["reasons"]) != "[tainted]" || r.body.Error.Details["adds_remote_urls"] != true {
		t.Fatalf("tainted: %d %s", r.status, r.raw)
	}
	// Reads and dry runs apply nothing: no confirmation.
	if r := f.agentOps("write", "r-t", map[string]any{"ops": []any{op("note.read", m.ID, map[string]any{})}}); r.status != 200 {
		t.Fatalf("tainted read: %d %s", r.status, r.raw)
	}
	if r := f.agentOps("write", "r-t", map[string]any{"dry_run": true, "ops": add["ops"]}); r.status != 200 {
		t.Fatalf("tainted dry run: %d %s", r.status, r.raw)
	}
	// An untainted run writes without one, and no URL flag without a URL.
	if r := f.agentOps("write", "r-clean", map[string]any{"ops": []any{op("task.add", m.ID, map[string]any{"text": "b"})}}); r.status != 200 {
		t.Fatalf("clean: %d %s", r.status, r.raw)
	}
}

func TestAgentOps_PerTokenWriteLimit(t *testing.T) {
	f := newAgentOpsFixture(t, domain.AIPolicyAllowed)
	// A frozen clock: the bucket refills with time, and a slow runner (the
	// deploy gate) took >5 s for the 60-op batch, refilling the 61st slot.
	frozen := time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC)
	f.svc.now = func() time.Time { return frozen }
	m := f.note("Inbox", "markdown", "# Hoje\n")
	batch := func(n int) map[string]any {
		ops := make([]any, n)
		for i := range ops {
			ops[i] = op("task.add", m.ID, map[string]any{"text": fmt.Sprintf("t%d", i)})
		}
		return map[string]any{"ops": ops}
	}
	if r := f.agentOps("write", "r1", batch(domain.AgentWritesPerMinute)); r.status != 200 {
		t.Fatalf("60 writes: %d %s", r.status, r.raw)
	}
	r := f.agentOps("write", "r1", batch(1))
	if r.status != http.StatusTooManyRequests || r.body.Error.Details["limit"] != "agent_token" || r.header.Get("Retry-After") == "" {
		t.Fatalf("61st: %d %s", r.status, r.raw)
	}
	// Reads are not writes; another token has its own bucket.
	if r := f.agentOps("write", "r1", map[string]any{"ops": []any{op("note.read", m.ID, map[string]any{})}}); r.status != 200 {
		t.Fatalf("read after limit: %d %s", r.status, r.raw)
	}
	if r := f.agentOps("destr", "r1", batch(1)); r.status != 200 {
		t.Fatalf("other token: %d %s", r.status, r.raw)
	}
}

func TestAgentOps_RevertOwnOnly(t *testing.T) {
	f := newAgentOpsFixture(t, domain.AIPolicyAllowed)
	m := f.note("Inbox", "markdown", "# Hoje\n")
	a := f.agentOps("write", "r1", map[string]any{"ops": []any{op("task.add", m.ID, map[string]any{"text": "a"})}})
	b := f.agentOps("destr", "r1", map[string]any{"ops": []any{op("task.add", m.ID, map[string]any{"text": "b"})}})
	s := f.ops(map[string]any{"ops": []any{op("task.add", m.ID, map[string]any{"text": "s"})}})
	if a.status != 200 || b.status != 200 || s.status != 200 {
		t.Fatal(a.status, b.status, s.status)
	}
	// Another token's changeset and a person's changeset are "not found".
	if r := f.agentRevert("write", b.body.ChangesetID); r.status != 404 {
		t.Fatalf("other token's: %d %s", r.status, r.raw)
	}
	if r := f.agentRevert("write", s.body.ChangesetID); r.status != 404 {
		t.Fatalf("session's: %d %s", r.status, r.raw)
	}
	// "Desfazer alteração da IA": the person reverts the other agent's
	// change (the later one first: offsets are those of the write).
	if r := f.revert(b.body.ChangesetID); r.status != 200 {
		t.Fatalf("human revert: %d %s", r.status, r.raw)
	}
	if ev := f.feed.last(); ev["reverts"] != b.body.ChangesetID || ev["origin"] != "ai:mcp:revert" {
		t.Fatalf("human revert event: %v", ev)
	}
	// Its own: reverted, no confirmation, ai.changeset with reverts.
	if r := f.agentRevert("write", a.body.ChangesetID); r.status != 200 {
		t.Fatalf("own: %d %s", r.status, r.raw)
	}
	if ev := f.feed.last(); ev["reverts"] != a.body.ChangesetID || ev["origin"] != "ai:mcp:revert" || ev["token_name"] != "Claude write" {
		t.Fatalf("revert event: %v", ev)
	}
	if got := f.text(m.ID); strings.Contains(got, "- [ ] a") || strings.Contains(got, "- [ ] b") || !strings.Contains(got, "- [ ] s") {
		t.Fatalf("text %q", got)
	}
	// Policy switched off since: the agent cannot even revert.
	c := f.agentOps("write", "r1", map[string]any{"ops": []any{op("task.add", m.ID, map[string]any{"text": "c"})}})
	f.layer.deny = &domain.AgentDenied{Status: 403, Code: "ai_policy_off"}
	if r := f.agentRevert("write", c.body.ChangesetID); r.status != 403 || errCode(r) != "ai_policy_off" {
		t.Fatalf("revert under off: %d %s", r.status, r.raw)
	}
}

// The executor refuses an agent context scoped to another book (a wiring
// error must fail closed).
func TestAgentOps_WrongBookFailsClosed(t *testing.T) {
	f := newAgentOpsFixture(t, domain.AIPolicyAllowed)
	m := f.note("Inbox", "markdown", "# Hoje\n")
	caller := OpsCaller{UserID: f.user, Origin: "ai:mcp", Agent: &domain.AgentContext{Token: f.tokens["write"], VaultID: uuid.New(), Ceiling: domain.AgentCeiling([]string{"read", "write"}, "allowed")}}
	st, resp := f.svc.ExecOps(context.Background(), f.vault.ID, caller, OpsRequest{Ops: []OpCall{{Op: "note.read", Note: m.ID, Args: []byte(`{}`)}}}, map[string]string{})
	if st != http.StatusForbidden || resp.Error == nil || resp.Error.Code != "agent_forbidden" {
		t.Fatalf("%d %+v", st, resp.Error)
	}
}

// User property keys (registry 1.11.0, SPEC-PROPRIEDADES §5): an agent
// writes them only where the policy and its scope allow note.meta.set,
// and never lumi's namespace or the protected keys.
func TestAgentOps_UserPropertyKeys(t *testing.T) {
	f := newAgentOpsFixture(t, domain.AIPolicyAllowed)
	m := f.note("Cliente", "markdown", "corpo\n")
	set := func(args map[string]any) map[string]any {
		return map[string]any{"ops": []any{op("note.meta.set", m.ID, args)}}
	}
	r := f.agentOps("write", "r1", set(map[string]any{"set": map[string]any{"cliente": "Acme", "areas": []any{"web", "mac"}}}))
	if r.status != 200 || resultCodes(r)[0] != "ok" {
		t.Fatalf("user keys: %d %s", r.status, r.raw)
	}
	if front, _ := f.disk(m); front["cliente"] != "Acme" {
		t.Fatalf("on disk %v", front)
	}
	// lumi's namespace, non-ASCII keys and maps stay invalid_args for agents
	for _, bad := range []map[string]any{
		{"set": map[string]any{"lumi-segredo": "x"}},
		{"set": map[string]any{"lumi_x": "x"}},
		{"set": map[string]any{"LUMI.x": "x"}},
		{"unset": []any{"lumi-x"}},
		{"set": map[string]any{"revisão": "x"}},
		{"set": map[string]any{"extra": map[string]any{"a": 1}}},
		// lumi derives updated_at: an agent cannot forge or drop it
		{"set": map[string]any{"updated_at": "2020-01-01T00:00:00Z"}},
		{"unset": []any{"updated_at"}},
	} {
		r := f.agentOps("write", "r1", set(bad))
		if r.status == 200 && resultCodes(r)[0] == "ok" {
			t.Fatalf("agent wrote %v: %s", bad, r.raw)
		}
		if c := errCode(r); c != "invalid_args" && (len(r.body.Results) == 0 || r.body.Results[0].Error == nil || r.body.Results[0].Error.Code != "invalid_args") {
			t.Fatalf("%v: %d %s", bad, r.status, r.raw)
		}
	}
	// the protected keys stay a person's
	// (`carried` is op-owned since registry 1.13.0: only cycle.close writes it)
	for _, k := range []string{"trail", "carried"} {
		if r := f.agentOps("write", "r1", set(map[string]any{"set": map[string]any{k: []any{"x"}}})); r.status != 403 || r.body.Error.Details["reason"] != "protected_key" {
			t.Fatalf("protected %s: %d %s", k, r.status, r.raw)
		}
	}
	// a read-scope token and a read policy cannot write a user key
	if r := f.agentOps("read", "r1", set(map[string]any{"set": map[string]any{"cliente": "Globex"}})); r.status != 403 || r.body.Error.Details["reason"] != "token_scope" {
		t.Fatalf("read scope: %d %s", r.status, r.raw)
	}
	f.layer.policy = domain.AIPolicyRead
	if r := f.agentOps("destr", "r1", set(map[string]any{"set": map[string]any{"cliente": "Globex"}})); r.status != 403 || errCode(r) != "ai_policy_read_only" {
		t.Fatalf("read policy: %d %s", r.status, r.raw)
	}
	if front, _ := f.disk(m); front["cliente"] != "Acme" || strings.HasPrefix(fmt.Sprint(front["updated_at"]), "2020") {
		t.Fatalf("a refused write changed the note: %v", front)
	}
}
