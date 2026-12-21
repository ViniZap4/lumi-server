package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/sso"
)

// The registration policy on the admin API (docs/SPEC-ADMIN.md §3.9),
// with no provider, no organization and no secret key.

type fakeSettings struct {
	sso.Store
	rows map[string]string
	fail bool
}

func (f *fakeSettings) GetSetting(_ context.Context, key string) (string, bool, error) {
	if f.fail {
		return "", false, errors.New("store down")
	}
	v, ok := f.rows[key]
	return v, ok, nil
}

func (f *fakeSettings) SetSetting(_ context.Context, key, value string, _ *uuid.UUID) error {
	if f.fail {
		return errors.New("store down")
	}
	f.rows[key] = value
	return nil
}

type auditRows struct{ rows []domain.AuditEntry }

func (a *auditRows) Record(_ context.Context, e domain.AuditEntry) error {
	a.rows = append(a.rows, e)
	return nil
}

const regPath = "/admin/v1/policies/registration"

func newRegistrationHarness(t *testing.T, env auth.RegistrationPolicy) (*harness, *fakeSettings, *auditRows, *User) {
	t.Helper()
	h, _, alice := newSessionHarness(t)
	st, au := &fakeSettings{rows: map[string]string{}}, &auditRows{}
	h.api.Providers = sso.NewService(st, nil, au, sso.Options{Registration: env})
	return h, st, au, alice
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
		fail          bool
		value, source string
	}{
		{"env default closed", auth.PolicyInviteOnly, "", false, "invite-only", "env"},
		{"env default open", auth.PolicyOpen, "", false, "open", "env"},
		{"unset env is closed", "", "", false, "invite-only", "env"},
		{"panel closes an open env", auth.PolicyOpen, "invite-only", false, "invite-only", "panel"},
		{"panel opens a closed env", auth.PolicyInviteOnly, "open", false, "open", "panel"},
		{"invalid row falls back to env", auth.PolicyOpen, "closed", false, "open", "env"},
		{"store error fails closed", auth.PolicyOpen, "open", true, "invite-only", "env"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, st, _, _ := newRegistrationHarness(t, c.env)
			if c.row != "" {
				st.rows["registration"] = c.row
			}
			st.fail = c.fail
			wantPolicy(t, h.do(t, http.MethodGet, "/admin/v1/policies", h.token, ""), c.value, c.source)
		})
	}
}

// TestRegistrationPolicy_OpenNeedsStepUp: opening asks a panel session
// for a fresh step-up; closing never does, so it is always quick.
func TestRegistrationPolicy_OpenNeedsStepUp(t *testing.T) {
	h, st, au, alice := newRegistrationHarness(t, auth.PolicyInviteOnly)
	login := h.login(t, "alice", "correct horse 9").json(t)
	sess := login["token"].(string)

	r := h.do(t, http.MethodPut, regPath, sess, `{"value":"open"}`)
	if r.status != 428 || r.json(t)["error"] != "step_up_required" {
		t.Fatalf("open without step-up: %d %s", r.status, r.body)
	}
	if len(st.rows) != 0 || len(au.rows) != 0 {
		t.Fatalf("a refused change was written: %v %v", st.rows, au.rows)
	}
	wantPolicy(t, h.do(t, http.MethodPut, regPath, sess, `{"value":"invite-only"}`), "invite-only", "panel")

	// Audited with the admin, the key and both values.
	if len(au.rows) != 1 {
		t.Fatalf("audit rows: %d", len(au.rows))
	}
	var p map[string]any
	_ = json.Unmarshal(au.rows[0].Payload, &p)
	if a := au.rows[0]; a.Action != "policy.set" || a.UserID == nil || *a.UserID != alice.ID || p["key"] != "registration" ||
		p["old"] != "invite-only" || p["new"] != "invite-only" || p["admin_token"] != login["id"] {
		t.Fatalf("audit %+v %s", a, a.Payload)
	}

	// An lpa_ token is minted on the host and passes.
	wantPolicy(t, h.do(t, http.MethodPut, regPath, h.token, `{"value":"open"}`), "open", "panel")
}

func TestRegistrationPolicy_RefusesBadValuesAndCallers(t *testing.T) {
	h, st, au, _ := newRegistrationHarness(t, auth.PolicyInviteOnly)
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
	if len(st.rows) != 0 || len(au.rows) != 0 {
		t.Fatalf("written: %v %v", st.rows, au.rows)
	}
}
