package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/sso"
)

// The registration policy on the admin API (docs/SPEC-ADMIN.md §3.9),
// with no provider, no organization and no secret key.

type fakeSettings struct {
	sso.Store
	rows  map[string]string
	audit []domain.AuditEntry
	fail  bool
	hang  bool          // every call blocks until its context ends
	left  time.Duration // time the last write had to finish
}

func (f *fakeSettings) err(ctx context.Context) error {
	if f.hang {
		<-ctx.Done()
		return ctx.Err()
	}
	if f.fail {
		return errors.New("store down")
	}
	return nil
}

func (f *fakeSettings) GetSetting(ctx context.Context, key string) (string, bool, error) {
	if err := f.err(ctx); err != nil {
		return "", false, err
	}
	v, ok := f.rows[key]
	return v, ok, nil
}

func (f *fakeSettings) GetSettings(ctx context.Context, keys []string) (map[string]string, error) {
	if err := f.err(ctx); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, k := range keys {
		if v, ok := f.rows[k]; ok {
			out[k] = v
		}
	}
	return out, nil
}

func (f *fakeSettings) SetSetting(ctx context.Context, key, value string, _ *uuid.UUID, keys []string,
	entry func(map[string]string) (domain.AuditEntry, error)) (map[string]string, error) {
	if d, ok := ctx.Deadline(); ok {
		f.left = time.Until(d)
	}
	old, err := f.GetSettings(ctx, keys)
	if err != nil {
		return nil, err
	}
	e, err := entry(old)
	if err != nil {
		return nil, err
	}
	f.rows[key], f.audit = value, append(f.audit, e)
	return f.GetSettings(ctx, keys)
}

const regPath = "/admin/v1/policies/registration"

func newRegistrationHarness(t *testing.T, env auth.RegistrationPolicy) (*harness, *fakeSettings, *User) {
	t.Helper()
	h, _, alice := newSessionHarness(t)
	st := &fakeSettings{rows: map[string]string{}}
	h.api.Providers = sso.NewService(st, nil, nil, sso.Options{Registration: env})
	return h, st, alice
}

func wantPolicy(t *testing.T, r resp, value, source string) {
	t.Helper()
	if r.status != 200 {
		t.Fatalf("status %d: %s", r.status, r.body)
	}
	m := r.json(t)
	if m["registration"] != value || m["registration_source"] != source || m["password_login"] != "enabled" || m["sso_session_ttl"] == nil {
		t.Fatalf("want %s from %s: %s", value, source, r.body)
	}
}

func TestRegistrationPolicy_EffectiveValueAndSource(t *testing.T) {
	for _, c := range []struct {
		name          string
		env           auth.RegistrationPolicy
		row           string
		value, source string
	}{
		{"env default closed", auth.PolicyInviteOnly, "", "invite-only", "env"},
		{"env default open", auth.PolicyOpen, "", "open", "env"},
		{"unset env is closed", "", "", "invite-only", "env"},
		{"panel closes an open env", auth.PolicyOpen, "invite-only", "invite-only", "panel"},
		{"panel opens a closed env", auth.PolicyInviteOnly, "open", "open", "panel"},
		{"invalid row falls back to env", auth.PolicyOpen, "closed", "open", "env"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, st, _ := newRegistrationHarness(t, c.env)
			if c.row != "" {
				st.rows["registration"] = c.row
			}
			wantPolicy(t, h.do(t, http.MethodGet, "/admin/v1/policies", h.token, ""), c.value, c.source)
		})
	}
}

// TestRegistrationPolicy_OpenNeedsStepUp: opening asks a panel session
// for a fresh step-up; closing never does, so it is always quick.
func TestRegistrationPolicy_OpenNeedsStepUp(t *testing.T) {
	h, st, alice := newRegistrationHarness(t, auth.PolicyInviteOnly)
	login := h.login(t, "alice", "correct horse 9").json(t)
	sess := login["token"].(string)

	r := h.do(t, http.MethodPut, regPath, sess, `{"value":"open"}`)
	if r.status != 428 || r.json(t)["error"] != "step_up_required" {
		t.Fatalf("open without step-up: %d %s", r.status, r.body)
	}
	if len(st.rows) != 0 || len(st.audit) != 0 {
		t.Fatalf("a refused change was written: %v %v", st.rows, st.audit)
	}
	wantPolicy(t, h.do(t, http.MethodPut, regPath, sess, `{"value":"invite-only"}`), "invite-only", "panel")

	// Audited with the admin, the key and both values.
	if len(st.audit) != 1 {
		t.Fatalf("audit rows: %d", len(st.audit))
	}
	var p map[string]any
	_ = json.Unmarshal(st.audit[0].Payload, &p)
	if a := st.audit[0]; a.Action != "policy.set" || a.UserID == nil || *a.UserID != alice.ID || p["key"] != "registration" ||
		p["old"] != "invite-only" || p["new"] != "invite-only" || p["admin_token"] != login["id"] {
		t.Fatalf("audit %+v %s", a, a.Payload)
	}

	// An lpa_ token is minted on the host and passes.
	wantPolicy(t, h.do(t, http.MethodPut, regPath, h.token, `{"value":"open"}`), "open", "panel")
}

func TestRegistrationPolicy_RefusesBadValuesAndCallers(t *testing.T) {
	h, st, _ := newRegistrationHarness(t, auth.PolicyInviteOnly)
	for _, body := range []string{`{"value":"closed"}`, `{"value":"OPEN"}`, `{"value":" open"}`, `{"value":""}`, `{}`} {
		if r := h.do(t, http.MethodPut, regPath, h.token, body); r.status != 422 || r.json(t)["error"] != "invalid" {
			t.Fatalf("%s: %d %s", body, r.status, r.body)
		}
	}
	if r := h.do(t, http.MethodPut, regPath, "", `{"value":"invite-only"}`); r.status != 401 {
		t.Fatalf("no token: %d %s", r.status, r.body)
	}
	if r := h.do(t, http.MethodPut, regPath, "lps_"+h.token[4:], `{"value":"open"}`); r.status != 401 {
		t.Fatalf("unknown session: %d %s", r.status, r.body)
	}
	if r := h.do(t, http.MethodGet, "/admin/v1/policies", "", ""); r.status != 401 {
		t.Fatalf("read without token: %d %s", r.status, r.body)
	}
	if len(st.rows) != 0 || len(st.audit) != 0 {
		t.Fatalf("written: %v %v", st.rows, st.audit)
	}
}

// TestPolicies_UnreadableStoreIsAnError: a store that fails or stalls is
// an error on the panel, never a default shown as the real value.
func TestPolicies_UnreadableStoreIsAnError(t *testing.T) {
	h, st, _ := newRegistrationHarness(t, auth.PolicyOpen)
	st.rows["registration"] = "open"
	check := func(when string) {
		t.Helper()
		for _, r := range []resp{
			h.do(t, http.MethodGet, "/admin/v1/policies", h.token, ""),
			h.do(t, http.MethodPut, regPath, h.token, `{"value":"invite-only"}`),
		} {
			if r.status != 500 || r.json(t)["registration"] != nil {
				t.Fatalf("%s: %d %s", when, r.status, r.body)
			}
		}
	}
	st.fail = true
	check("store down")
	if st.rows["registration"] != "open" || len(st.audit) != 0 {
		t.Fatalf("a failed write left traces: %v %v", st.rows, st.audit)
	}
	st.fail, st.hang = false, true
	start := time.Now()
	if r := h.do(t, http.MethodGet, "/admin/v1/policies", h.token, ""); r.status != 500 || time.Since(start) > 5*time.Second {
		t.Fatalf("stalled store: %d %s after %s", r.status, r.body, time.Since(start))
	}
}

// TestRegistration_StalledStoreFailsClosed: the public read ends within
// its own deadline even on a background context, and is closed.
func TestRegistration_StalledStoreFailsClosed(t *testing.T) {
	st := &fakeSettings{rows: map[string]string{"registration": "open"}, hang: true}
	svc := sso.NewService(st, nil, nil, sso.Options{Registration: auth.PolicyOpen})
	start := time.Now()
	if p := svc.Registration(context.Background()); p != auth.PolicyInviteOnly {
		t.Fatalf("stalled store: %s", p)
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Fatalf("took %s", d)
	}
}

// TestPasswordLogin_UnreadableNeverLooser: a store that cannot be read
// keeps a disabled password login disabled, and is admin_only otherwise.
func TestPasswordLogin_UnreadableNeverLooser(t *testing.T) {
	ctx := context.Background()
	st := &fakeSettings{rows: map[string]string{}, fail: true}
	svc := sso.NewService(st, nil, nil, sso.Options{})
	expect := func(what, want string) {
		t.Helper()
		if got := svc.PasswordLogin(ctx); got != want {
			t.Fatalf("%s: %s, want %s", what, got, want)
		}
	}
	expect("nothing read yet", auth.PasswordAdminOnly)
	for _, last := range []string{auth.PasswordDisabled, auth.PasswordEnabled, auth.PasswordAdminOnly, auth.PasswordDisabled} {
		st.fail, st.rows["password_login"] = false, last
		expect("readable", last)
		st.fail = true
		want := auth.PasswordAdminOnly
		if last == auth.PasswordDisabled {
			want = last
		}
		expect("down after "+last, want)
	}
	st.fail, st.hang = false, true
	expect("stalled after disabled", auth.PasswordDisabled)
	// A change made here counts as the last value, without a read after it.
	st.hang = false
	if _, err := svc.SetPolicy(ctx, sso.Actor{StepUp: true}, "password_login", auth.PasswordEnabled); err != nil {
		t.Fatal(err)
	}
	st.fail = true
	expect("down after a change to enabled", auth.PasswordAdminOnly)
}

// TestPolicies_WritesHaveADeadline: a write that waits for the database
// or for another writer ends.
func TestPolicies_WritesHaveADeadline(t *testing.T) {
	h, st, _ := newRegistrationHarness(t, auth.PolicyInviteOnly)
	for _, c := range [][2]string{{"registration", "open"}, {"sso_session_ttl", "2h"}, {"password_login", "enabled"}} {
		st.left = 0
		if r := h.do(t, http.MethodPut, "/admin/v1/policies/"+c[0], h.token, `{"value":"`+c[1]+`"}`); r.status != 200 {
			t.Fatalf("%s: %d %s", c[0], r.status, r.body)
		}
		if st.left <= 0 || st.left > sso.PolicyWriteTimeout {
			t.Fatalf("%s: %s left", c[0], st.left)
		}
	}
}

// TestPolicies_PasswordLoginNeedsStepUp (SPEC-ENTERPRISE §15.2): every
// password_login change asks a panel session; sso_session_ttl never does.
func TestPolicies_PasswordLoginNeedsStepUp(t *testing.T) {
	h, st, _ := newRegistrationHarness(t, auth.PolicyInviteOnly)
	st.rows["password_login"] = "admin_only"
	sess := h.login(t, "alice", "correct horse 9").json(t)["token"].(string)
	const path = "/admin/v1/policies/password_login"
	if r := h.do(t, http.MethodPut, path, sess, `{"value":"enabled"}`); r.status != 428 || r.json(t)["error"] != "step_up_required" {
		t.Fatalf("without step-up: %d %s", r.status, r.body)
	}
	if st.rows["password_login"] != "admin_only" || len(st.audit) != 0 {
		t.Fatalf("a refused change was written: %v", st.rows)
	}
	if r := h.do(t, http.MethodPut, "/admin/v1/policies/sso_session_ttl", sess, `{"value":"2h"}`); r.status != 200 || r.json(t)["sso_session_ttl"] != "2h0m0s" {
		t.Fatalf("session ttl: %d %s", r.status, r.body)
	}
	if r := h.do(t, http.MethodPut, path, h.token, `{"value":"enabled"}`); r.status != 200 || r.json(t)["password_login"] != "enabled" {
		t.Fatalf("lpa_: %d %s", r.status, r.body)
	}
}
