package admin

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/sso"
)

type requestStore struct {
	providerStore
	filter sso.RequestFilter
}

func (s *requestStore) GetRequest(context.Context, uuid.UUID) (sso.AccessRequest, error) {
	s.calls++
	return sso.AccessRequest{}, domain.ErrNotFound
}

func (s *requestStore) ExpireRequestLinks(context.Context) error { return nil }

func (s *requestStore) ListRequests(_ context.Context, f sso.RequestFilter) ([]sso.AccessRequest, bool, int, error) {
	s.filter = f
	return nil, false, 7, nil
}

func requestHarness(t *testing.T) (*harness, *requestStore) {
	h, _, _ := newSessionHarness(t)
	st := &requestStore{}
	secrets, err := sso.NewSecrets(make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	h.api.Providers = sso.NewService(st, nil, nil, sso.Options{Secrets: secrets})
	return h, st
}

// TestAdmin_AccessRequestRoutesNeedStepUp: a stolen panel session cannot
// let anybody in, nor hide or unblock a request.
func TestAdmin_AccessRequestRoutesNeedStepUp(t *testing.T) {
	h, st := requestHarness(t)
	base := "/admin/v1/sso/requests/" + uuid.NewString()
	link := `{"user_id":"` + uuid.NewString() + `"}`
	checkStepUp(t, h, []stepUpRoute{
		{"POST", base + "/approve", `{}`, 404}, {"POST", base + "/approve", ``, 404},
		{"POST", base + "/approve", `{"group_ids":["` + uuid.NewString() + `"]}`, 404},
		{"POST", base + "/link", link, 404}, {"POST", base + "/block", "", 404},
		{"POST", base + "/unblock", "", 404}, {"DELETE", base, "", 404},
	}, func() bool { return st.calls == 0 })
}

// TestAdmin_AccessRequestTokenLimits: an lpa_ token approves without
// groups, blocks and deletes; groups and links need a person.
func TestAdmin_AccessRequestTokenLimits(t *testing.T) {
	h, st := requestHarness(t)
	base := "/admin/v1/sso/requests/" + uuid.NewString()
	for _, r := range []struct {
		method, path, body string
		status             int
		code               string
	}{
		{"POST", base + "/approve", `{"username":"ana"}`, 404, "not_found"},
		{"POST", base + "/approve", `{"group_ids":["` + uuid.NewString() + `"]}`, 403, "session_required"},
		{"POST", base + "/link", `{"user_id":"` + uuid.NewString() + `"}`, 403, "session_required"},
		{"POST", base + "/block", "", 404, "not_found"},
		{"POST", base + "/approve", `{"server_admin":true}`, 400, "validation_failed"},
		{"POST", "/admin/v1/sso/requests/x/approve", `{}`, 404, "not_found"},
		{"GET", "/admin/v1/sso/requests?state=other", "", 400, "validation_failed"},
		{"GET", "/admin/v1/sso/requests?cursor=x", "", 400, "validation_failed"},
	} {
		if got := h.do(t, r.method, r.path, h.token, r.body); got.status != r.status || got.json(t)["error"] != r.code {
			t.Errorf("%s %s: %d %s", r.method, r.path, got.status, got.body)
		}
	}
	p := uuid.New()
	r := h.do(t, "GET", "/admin/v1/sso/requests?state=linking&limit=5&q=ana&provider_id="+p.String(), h.token, "")
	if r.status != 200 || r.body != `{"items":[],"next_cursor":null,"pending_total":7}` {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if st.filter.State != "linking" || st.filter.Limit != 5 || st.filter.Query != "ana" || st.filter.ProviderID == nil || *st.filter.ProviderID != p {
		t.Fatalf("%+v", st.filter)
	}
	if r := h.do(t, "GET", "/admin/v1/sso/requests", "", ""); r.status != 401 {
		t.Fatalf("no token: %d", r.status)
	}
}

// TestAdmin_BodyLimitPerRoute: only a provider, which can carry 200
// rules, may send more than BodyLimit.
func TestAdmin_BodyLimitPerRoute(t *testing.T) {
	h, _ := requestHarness(t)
	big := `{"display_name":"` + strings.Repeat("x", BodyLimit) + `"}`
	if r := h.do(t, "PATCH", "/admin/v1/providers/"+uuid.NewString(), h.token, big); r.status != 404 {
		t.Errorf("provider: %d %s", r.status, r.body)
	}
	for _, path := range []string{"/admin/v1/users", "/admin/v1/sso/requests/" + uuid.NewString() + "/approve"} {
		if r := h.do(t, "POST", path, h.token, big); r.status != 413 {
			t.Errorf("%s: %d %s", path, r.status, r.body)
		}
	}
}
