package admin

import (
	"context"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/sso"
	"github.com/ViniZap4/lumi-server/internal/sso/ssotest"
)

// providerStore knows at most one provider and counts every call, so a
// refused write can prove it touched nothing.
type providerStore struct {
	sso.Store
	p     sso.ProviderRow
	calls int
}

func (s *providerStore) GetProvider(_ context.Context, id uuid.UUID) (sso.ProviderRow, error) {
	s.calls++
	if id != s.p.ID {
		return sso.ProviderRow{}, domain.ErrNotFound
	}
	return s.p, nil
}

func (s *providerStore) IdentitiesOfUser(context.Context, uuid.UUID) ([]sso.IdentityRow, error) {
	s.calls++
	return nil, nil
}

func (s *providerStore) DeleteIdentity(context.Context, uuid.UUID, uuid.UUID) error {
	s.calls++
	return domain.ErrNotFound
}

type stepUpRoute struct {
	method, path, body string
	passed             int // the answer once past the gate
}

// checkStepUp runs the routes with a session that never confirmed its
// password, one that just did, and one whose confirmation expired.
func checkStepUp(t *testing.T, h *harness, routes []stepUpRoute, untouched func() bool) {
	t.Helper()
	sess := h.login(t, "alice", "correct horse 9").json(t)["token"].(string)
	refused := func(when string) {
		t.Helper()
		for _, r := range routes {
			got := h.do(t, r.method, r.path, sess, r.body)
			if got.status != 428 || got.json(t)["error"] != "step_up_required" {
				t.Errorf("%s: %s %s: %d %s", when, r.method, r.path, got.status, got.body)
			}
		}
	}
	refused("never confirmed")
	if !untouched() {
		t.Error("a refused write reached the store")
	}
	h.markStepUp()
	real := h.svc.now
	now := h.svc.clock()
	h.svc.now = func() time.Time { return now.Add(StepUpTTL + time.Second) }
	refused("confirmation expired")
	h.svc.now = real
	for _, r := range routes {
		if got := h.do(t, r.method, r.path, sess, r.body); got.status != r.passed {
			t.Errorf("confirmed: %s %s: %d %s, want %d", r.method, r.path, got.status, got.body, r.passed)
		}
	}
}

// TestAdmin_ProviderRoutesNeedStepUp (SPEC-ENTERPRISE §15.2): a stolen
// panel session cannot bring its own provider, mapping or identity link.
func TestAdmin_ProviderRoutesNeedStepUp(t *testing.T) {
	h, _, _ := newSessionHarness(t)
	st := &providerStore{}
	secrets, err := sso.NewSecrets(make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	h.api.Providers = sso.NewService(st, nil, nil, sso.Options{Secrets: secrets})
	id, other := uuid.NewString(), uuid.NewString()
	routes := []stepUpRoute{
		{"POST", "/admin/v1/providers", `{}`, 422},
		{"PATCH", "/admin/v1/providers/" + id, `{"enabled":true}`, 404},
		{"PATCH", "/admin/v1/providers/" + id, `{"enabled":false}`, 404},
		{"PATCH", "/admin/v1/providers/" + id, `{"config":{"exchange_audiences":["x"]}}`, 404},
		{"DELETE", "/admin/v1/providers/" + id, "", 404},
		{"PUT", "/admin/v1/providers/" + id + "/mappings", `{"value":"eng","group_id":"` + other + `"}`, 404},
		{"DELETE", "/admin/v1/providers/" + id + "/mappings/" + other, "", 404},
		{"POST", "/admin/v1/users/" + id + "/identities", `{"provider_id":"` + other + `","subject":"s"}`, 404},
		{"DELETE", "/admin/v1/users/" + id + "/identities/" + other, "", 404},
	}
	checkStepUp(t, h, routes, func() bool { return st.calls == 0 })
	for _, r := range routes {
		if got := h.do(t, r.method, r.path, h.token, r.body); got.status != r.passed {
			t.Errorf("lpa_: %s %s: %d %s, want %d", r.method, r.path, got.status, got.body, r.passed)
		}
	}
}

// TestAdmin_AccountTakeoverRoutesNeedStepUp (§7.4): without these a
// stolen session could make an administrator, sign in as it and pass
// every other step-up.
func TestAdmin_AccountTakeoverRoutesNeedStepUp(t *testing.T) {
	h, _, _ := newSessionHarness(t)
	bob, _ := h.store.GetUserByUsername(context.Background(), "bob")
	audits := len(h.store.audit)
	base := "/admin/v1/users/" + bob.ID.String()
	checkStepUp(t, h, []stepUpRoute{
		{"POST", base + "/password", `{"password":"another pass 7"}`, 204},
		{"POST", base + "/server-admin", `{"enabled":true}`, 204},
		{"POST", base + "/server-admin", `{"enabled":false}`, 204},
	}, func() bool {
		for _, a := range h.store.audit[audits:] {
			if a.Action == ActionUserPassword || a.Action == ActionUserServerAdmin {
				return false
			}
		}
		return true
	})
}

// TestAdmin_TokenCannotBecomeServerAdmin: an lpa_ token cannot turn into
// a person who passes step-up, neither by granting the flag nor by taking
// over an account that has it.
func TestAdmin_TokenCannotBecomeServerAdmin(t *testing.T) {
	h, _, alice := newSessionHarness(t)
	bob, _ := h.store.GetUserByUsername(context.Background(), "bob")
	path := func(id uuid.UUID, op string) string { return "/admin/v1/users/" + id.String() + "/" + op }
	refused := func(what string, r resp) {
		t.Helper()
		if r.status != 403 || r.json(t)["error"] != "session_required" {
			t.Fatalf("%s: %d %s", what, r.status, r.body)
		}
	}
	const pw = `{"password":"another pass 7"}`
	refused("grant", h.do(t, "POST", path(bob.ID, "server-admin"), h.token, `{"enabled":true}`))
	refused("server admin's password", h.do(t, "POST", path(alice.ID, "password"), h.token, pw))
	now := time.Now()
	alice.DisabledAt = &now
	refused("disabled server admin's password", h.do(t, "POST", path(alice.ID, "password"), h.token, pw))
	alice.DisabledAt = nil
	// Promoted between the check and the write: the write itself refuses.
	h.store.onSetPassword = func() { h.store.users[bob.ID].ServerAdmin = true }
	refused("promoted meanwhile", h.do(t, "POST", path(bob.ID, "password"), h.token, pw))
	h.store.onSetPassword, h.store.users[bob.ID].ServerAdmin = nil, false
	h.login(t, "alice", "correct horse 9") // unchanged
	if r := h.do(t, "POST", path(bob.ID, "password"), h.token, pw); r.status != 204 {
		t.Fatalf("ordinary account: %d %s", r.status, r.body)
	}
	if r := h.do(t, "POST", path(uuid.New(), "password"), h.token, pw); r.status != 404 {
		t.Fatalf("unknown account: %d %s", r.status, r.body)
	}
	// Creating an account cannot carry the flag.
	if r := h.do(t, "POST", "/admin/v1/users", h.token, `{"username":"mallory","password":"another pass 7","server_admin":true}`); r.status != 400 {
		t.Fatalf("create with the flag: %d %s", r.status, r.body)
	}
}

// TestAdmin_ProviderTestRoute: works for a disabled provider, asks no
// step-up, and answers 200 with stable codes.
func TestAdmin_ProviderTestRoute(t *testing.T) {
	idp := ssotest.New()
	defer idp.Close()
	h, _, _ := newSessionHarness(t)
	st := &providerStore{p: sso.ProviderRow{ID: uuid.New(), Kind: "oidc", Issuer: idp.Issuer()}}
	service := func(n sso.NetPolicy) *sso.Service {
		n.RootCAs = idp.Pool()
		return sso.NewService(st, nil, nil, sso.Options{Net: n})
	}
	sess := h.login(t, "alice", "correct horse 9").json(t)["token"].(string)
	path := "/admin/v1/providers/" + st.p.ID.String() + "/test"

	h.api.Providers = service(sso.NetPolicy{AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	want := func(token, body string) {
		t.Helper()
		if r := h.do(t, http.MethodPost, path, token, ""); r.status != 200 || r.body != body {
			t.Fatalf("%d %s\nwant %s", r.status, r.body, body)
		}
	}
	good := `{"ok":true,"checks":[{"id":"discovery","ok":true,"code":null},{"id":"issuer","ok":true,"code":null},{"id":"jwks","ok":true,"code":null}]}`
	want(sess, good)
	want(h.token, good)
	if r := h.do(t, http.MethodPost, "/admin/v1/providers/"+uuid.NewString()+"/test", h.token, ""); r.status != 404 {
		t.Fatalf("unknown provider: %d %s", r.status, r.body)
	}
	if r := h.do(t, http.MethodPost, path, "", ""); r.status != 401 {
		t.Fatalf("no token: %d", r.status)
	}
	// The panel asks with GET whether the route exists.
	if r := h.do(t, http.MethodGet, path, sess, ""); r.status != 405 || r.json(t)["error"] != "method_not_allowed" || r.header.Get("Allow") != "POST" {
		t.Fatalf("GET: %d %s", r.status, r.body)
	}
	if r := h.do(t, http.MethodGet, path, "", ""); r.status != 401 {
		t.Fatalf("GET without token: %d", r.status)
	}
	st.p.Kind, st.p.Issuer = "github", idp.GitHubBase()
	want(sess, `{"ok":true,"checks":[{"id":"discovery","ok":true,"code":null}]}`)

	h.api.Providers = service(sso.NetPolicy{})
	want(sess, `{"ok":false,"checks":[{"id":"discovery","ok":false,"code":"address_blocked"}]}`)
	for range 9 {
		h.do(t, http.MethodPost, path, sess, "")
	}
	r := h.do(t, http.MethodPost, path, sess, "")
	if r.status != 429 || r.json(t)["error"] != "rate_limited" || r.header.Get("Retry-After") == "" {
		t.Fatalf("over the budget: %d %s", r.status, r.body)
	}
}
