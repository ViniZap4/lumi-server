package admin

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// fakeFolderRules plays *folders.Handlers' admin surface: it records the
// calls and answers with err when set. The rule checks themselves run on
// Postgres in cmd/lumi-server (TestAdminFolders_*).
type fakeFolderRules struct {
	mu     sync.Mutex
	err    error
	calls  []string
	actors []folders.AdminActor
}

func (f *fakeFolderRules) record(call string, a folders.AdminActor) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
	f.actors = append(f.actors, a)
	return f.err
}

func (f *fakeFolderRules) AdminSaveRule(_ context.Context, _ uuid.UUID, a folders.AdminActor, in folders.AdminRuleInput) (folders.AdminSaved, error) {
	if err := f.record("save", a); err != nil {
		return folders.AdminSaved{}, err
	}
	if in.ID != "" {
		return folders.AdminSaved{}, &domain.CodedError{Status: 409, Code: "rule_update_refused", Base: domain.ErrConflict}
	}
	return folders.AdminSaved{ID: uuid.New(), Prefix: in.Prefix, Rekeyed: 2}, nil
}

func (f *fakeFolderRules) AdminDeleteRule(_ context.Context, _, _ uuid.UUID, a folders.AdminActor) error {
	return f.record("delete", a)
}

func (f *fakeFolderRules) AdminAddManager(_ context.Context, _, _ uuid.UUID, a folders.AdminActor, _ string, _ uuid.UUID) error {
	return f.record("manager", a)
}

// TestAdminFolderRoutes_GateAndErrors covers the HTTP layer of the rule
// writes (LUMI-351, §8.9, §15.1, §15.2): book kinds (personal 404 like
// GET, standard 409 book_kind), step-up on every write from a panel
// session, the strict body, and the service refusals on the wire. Each
// response is an OpenAPI sample.
func TestAdminFolderRoutes_GateAndErrors(t *testing.T) {
	h, _, _ := newSessionHarness(t)
	fr := &fakeFolderRules{}
	h.api.Folders = noFolders{}
	h.api.FolderRules = fr
	book := func(kind string) string {
		v := &Vault{ID: uuid.New(), Name: kind, Kind: kind}
		h.store.vaults[v.ID] = v
		return "/admin/v1/vaults/" + v.ID.String() + "/folders"
	}
	group, org, personal, standard := book(domain.KindGroup), book(domain.KindOrg), book(domain.KindPersonal), book(domain.KindStandard)
	rule := "/" + uuid.NewString()
	body := `{"prefix":"RH","acl":[{"subject_kind":"user","subject_id":"` + uuid.NewString() + `","level":"write"}]}`
	manager := `{"subject_kind":"user","subject_id":"` + uuid.NewString() + `"}`
	expect := func(r resp, want int, code string) resp {
		t.Helper()
		if r.status != want {
			t.Fatalf("status %d, want %d: %s", r.status, want, r.body)
		}
		if code != "" && !strings.Contains(r.body, `"error":"`+code+`"`) {
			t.Fatalf("want %s: %s", code, r.body)
		}
		return r
	}

	// A panel session that has not stepped up is refused before the
	// service, on every write.
	sess := h.login(t, "alice", "correct horse 9").json(t)["token"].(string)
	expect(h.do(t, http.MethodPut, group, sess, body), 428, "step_up_required")
	expect(h.do(t, http.MethodDelete, group+rule, sess, ""), 428, "step_up_required")
	expect(h.do(t, http.MethodPost, group+rule+"/managers", sess, manager), 428, "step_up_required")
	if len(fr.calls) != 0 {
		t.Fatalf("a write reached the service without step-up: %v", fr.calls)
	}

	// Personal books are metadata only (404, as GET); standard books are
	// their owner's (409 book_kind); a missing book is 404.
	expect(h.do(t, http.MethodPut, personal, h.token, body), 404, "not_found")
	expect(h.do(t, http.MethodDelete, personal+rule, h.token, ""), 404, "not_found")
	expect(h.do(t, http.MethodPost, personal+rule+"/managers", h.token, manager), 404, "not_found")
	expect(h.do(t, http.MethodPut, standard, h.token, body), 409, "book_kind")
	expect(h.do(t, http.MethodPost, standard+rule+"/managers", h.token, manager), 409, "book_kind")
	expect(h.do(t, http.MethodPut, "/admin/v1/vaults/"+uuid.NewString()+"/folders", h.token, body), 404, "not_found")
	expect(h.do(t, http.MethodDelete, group+"/not-a-uuid", h.token, ""), 404, "not_found")
	if len(fr.calls) != 0 {
		t.Fatalf("a refused book reached the service: %v", fr.calls)
	}

	// The body is strict.
	expect(h.do(t, http.MethodPut, group, h.token, `{"prefix":"RH","acl":[],"nope":1}`), 400, "validation_failed")
	expect(h.do(t, http.MethodPost, group+rule+"/managers", h.token, `{"subject_kind":"user","subject_id":"x"}`), 400, "validation_failed")

	// A delete or a manager can give access: an lpa_ token has no person
	// to attribute it to (403 session_required, §15.1); a create passes.
	expect(h.do(t, http.MethodDelete, org+rule, h.token, ""), 403, "session_required")
	expect(h.do(t, http.MethodPost, group+rule+"/managers", h.token, manager), 403, "session_required")
	if len(fr.calls) != 0 {
		t.Fatalf("an lpa_ token reached the service: %v", fr.calls)
	}
	got := expect(h.do(t, http.MethodPut, group, h.token, body), 201, "").json(t)
	if got["prefix"] != "RH" || got["rekeyed"] != float64(2) {
		t.Fatalf("created: %v", got)
	}
	if fr.actors[0].TokenID == nil || fr.actors[0].UserID != nil {
		t.Fatalf("an lpa_ token acts without a user and with its token id: %+v", fr.actors[0])
	}
	// An admin never replaces an allow-list (§8.2).
	expect(h.do(t, http.MethodPut, org, h.token, `{"id":"`+uuid.NewString()+`","prefix":"RH/","acl":[{"subject_kind":"org","level":"write"}]}`), 409, "rule_update_refused")

	// A stepped-up panel session deletes and adds managers.
	now := time.Now()
	for _, tok := range h.store.tokens {
		if tok.IsSession() {
			tok.StepUpAt = &now
		}
	}
	expect(h.do(t, http.MethodDelete, org+rule, sess, ""), 204, "")
	expect(h.do(t, http.MethodPost, group+rule+"/managers", sess, manager), 204, "")
	if a := fr.actors[len(fr.actors)-1]; a.UserID == nil {
		t.Fatalf("a panel session acts as its admin: %+v", a)
	}

	// The service's refusals reach the wire with their codes.
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{&domain.CodedError{Status: 409, Code: "rule_lockout", Base: domain.ErrConflict}, 409, "rule_lockout"},
		{&domain.CodedError{Status: 409, Code: "rule_has_managers", Base: domain.ErrConflict}, 409, "rule_has_managers"},
		{&domain.CodedError{Status: 409, Code: "rule_exists", Base: domain.ErrConflict}, 409, "rule_exists"},
		{&domain.CodedError{Status: 409, Code: "rule_update_refused", Base: domain.ErrConflict}, 409, "rule_update_refused"},
		{&domain.CodedError{Status: 403, Code: "folder_denied", Base: domain.ErrForbidden}, 403, "folder_denied"},
		{&domain.CodedError{Status: 422, Code: "org_required", Base: domain.ErrValidation}, 422, "org_required"},
		{&domain.CodedError{Status: 422, Code: "invalid_prefix", Base: domain.ErrValidation}, 422, "invalid_prefix"},
		{domain.ErrMirrorReadOnly, 403, "mirror_read_only"},
		{domain.ErrNotFound, 404, "not_found"},
	} {
		fr.err = c.err
		expect(h.do(t, http.MethodPut, group, h.token, body), c.status, c.code)
		if c.code != "invalid_prefix" && c.code != "org_required" {
			expect(h.do(t, http.MethodDelete, group+rule, sess, ""), c.status, c.code)
		}
		expect(h.do(t, http.MethodPost, group+rule+"/managers", sess, manager), c.status, c.code)
	}
}
