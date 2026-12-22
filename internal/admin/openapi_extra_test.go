package admin

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/retention"
)

// Responses of the step-up, MFA reset, retention and folder routes, which
// the older handler tests do not reach. Each one becomes an OpenAPI
// sample through harness.do (openapi_samples_test.go).

type sampleRetention struct {
	orgDays int
	hasOrg  bool
	kinds   map[uuid.UUID]string
	rows    []retention.Row
	first   *time.Time
	names   map[uuid.UUID]string
}

func (s *sampleRetention) OrgRetentionDays(context.Context) (int, bool, error) {
	return s.orgDays, s.hasOrg, nil
}

func (s *sampleRetention) SetOrgRetention(ctx context.Context, days int, _ func(int) domain.AuditEntry) (int, error) {
	if _, ok := ctx.Deadline(); !ok {
		return 0, errors.New("a policy write without a deadline")
	}
	if !s.hasOrg {
		return 0, domain.ErrNotFound
	}
	old := s.orgDays
	s.orgDays = days
	return old, nil
}

func (s *sampleRetention) BookKind(_ context.Context, v uuid.UUID) (string, bool, error) {
	k, ok := s.kinds[v]
	return k, ok, nil
}

func (s *sampleRetention) HistoryRows(context.Context, uuid.UUID, time.Time) ([]retention.Row, *time.Time, error) {
	return s.rows, s.first, nil
}

func (s *sampleRetention) Usernames(context.Context, []uuid.UUID) (map[uuid.UUID]string, error) {
	return s.names, nil
}

type sampleFolders struct{ rules []*folders.Rule }

func (f sampleFolders) LoadRules(context.Context, uuid.UUID) ([]*folders.Rule, error) {
	return f.rules, nil
}
func (f sampleFolders) CountUnder(_ context.Context, _ uuid.UUID, rules []*folders.Rule) ([]int, error) {
	return make([]int, len(rules)), nil
}

func TestOpenAPI_SamplesRetentionFoldersStepUp(t *testing.T) {
	h := newHarness(t)
	alice := h.addUser("alice")
	book, personal, unknown := uuid.New(), uuid.New(), uuid.New()
	h.store.vaults[book] = &Vault{ID: book, Slug: "team", Name: "Team", OwnerID: alice.ID, OwnerUsername: "alice",
		CreatedAt: time.Now(), OrgExists: true, Kind: "group"}
	h.store.vaults[personal] = &Vault{ID: personal, Slug: "mine", Name: "Mine", OwnerID: alice.ID, OwnerUsername: "alice",
		CreatedAt: time.Now(), OrgExists: true, Kind: "personal"}
	start := time.Now().Add(-48 * time.Hour).UTC()
	ret := &sampleRetention{orgDays: 365, kinds: map[uuid.UUID]string{book: "group", personal: "personal"},
		names: map[uuid.UUID]string{alice.ID: "alice"}}
	h.api.Retention = &Retention{Store: ret, EnvDays: 90}
	group := uuid.New()
	h.api.Folders = sampleFolders{rules: []*folders.Rule{{ID: uuid.New(), VaultID: book, Prefix: "Privado/",
		ACL: []folders.ACL{{SubjectKind: "group", SubjectID: &group, Level: folders.Read}}}}}

	expect := func(r resp, want int) {
		t.Helper()
		if r.status != want {
			t.Fatalf("status %d, want %d: %s", r.status, want, r.body)
		}
	}

	// Retention policy without and with an organization.
	expect(h.do(t, http.MethodGet, "/admin/v1/policies/audit_retention_days", h.token, ""), 200)
	expect(h.do(t, http.MethodPut, "/admin/v1/policies/audit_retention_days", h.token, `{"value":400}`), 409)
	expect(h.do(t, http.MethodPut, "/admin/v1/policies/audit_retention_days", h.token, `{"value":5}`), 400)
	ret.hasOrg = true
	expect(h.do(t, http.MethodPut, "/admin/v1/policies/audit_retention_days", h.token, `{"value":400}`), 200)

	// Access history: missing vault, unknown, personal, before the history, a holder.
	expect(h.do(t, http.MethodGet, "/admin/v1/access/history", h.token, ""), 400)
	expect(h.do(t, http.MethodGet, "/admin/v1/access/history?vault="+unknown.String(), h.token, ""), 404)
	expect(h.do(t, http.MethodGet, "/admin/v1/access/history?vault="+personal.String(), h.token, ""), 409)
	expect(h.do(t, http.MethodGet, "/admin/v1/access/history?vault="+book.String(), h.token, ""), 409)
	ret.first = &start
	uid := alice.ID
	ret.rows = []retention.Row{{ID: 1, At: start, VaultID: &book, SubjectKind: "user", SubjectID: &uid,
		RoleName: "Admin", Change: "seed", Via: "direct"}}
	expect(h.do(t, http.MethodGet, "/admin/v1/access/history?vault="+book.String(), h.token, ""), 200)

	// Audit export (an attachment), then the per-actor minute.
	expect(h.do(t, http.MethodGet, "/admin/v1/audit/export?format=ndjson", h.token, ""), 200)
	expect(h.do(t, http.MethodGet, "/admin/v1/audit/export?format=csv", h.token, ""), 429)
	expect(h.do(t, http.MethodGet, "/admin/v1/audit/export?format=xml", h.token, ""), 400)

	// Restricted folders: a rule, and a personal book (metadata only).
	expect(h.do(t, http.MethodGet, "/admin/v1/vaults/"+book.String()+"/folders", h.token, ""), 200)
	expect(h.do(t, http.MethodGet, "/admin/v1/vaults/"+personal.String()+"/folders", h.token, ""), 404)

	// Step-up is for lps_ sessions; MFA reset without MFA wired is 404.
	expect(h.do(t, http.MethodPost, "/admin/v1/step-up", h.token, `{"password":"x"}`), 409)
	expect(h.do(t, http.MethodPost, "/admin/v1/step-up", h.token, `{}`), 400)
	expect(h.do(t, http.MethodPost, "/admin/v1/users/"+alice.ID.String()+"/mfa/reset", h.token, `{"username":"alice"}`), 404)
	expect(h.do(t, http.MethodGet, "/admin/v1/tokens", h.token, ""), 200)
	expect(h.do(t, http.MethodGet, "/admin/v1/status", "", ""), 401)
}
