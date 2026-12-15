package pg

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/mfa"
	"github.com/ViniZap4/lumi-server/internal/secretbox"
	"github.com/ViniZap4/lumi-server/internal/sso"
)

// SSO sign-ins and lumi factors (docs/SPEC-ENTERPRISE.md §13.3, T22).

func (e *ssoEnv) withMFA(t *testing.T, policy string) *mfa.Service {
	t.Helper()
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	box, err := secretbox.New(k, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := mfa.NewService(mfa.Config{Store: NewMFAStore(e.pool), Box: box, Policy: mfa.StaticPolicy(policy)})
	e.auth.SetMFA(m)
	return m
}

// enrolTOTP confirms a TOTP factor for u and returns its recovery codes.
func enrolTOTP(t *testing.T, e *ssoEnv, m *mfa.Service, uid uuid.UUID) []string {
	t.Helper()
	u, err := e.users.GetByID(e.ctx, uid)
	if err != nil {
		t.Fatal(err)
	}
	en, err := m.BeginTOTP(e.ctx, u, "phone")
	if err != nil {
		t.Fatal(err)
	}
	seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(en.Secret)
	if err != nil {
		t.Fatal(err)
	}
	codes, err := m.ConfirmTOTP(e.ctx, uid, en.FactorID, mfa.CodeAt(seed, mfa.StepAt(time.Now())), false)
	if err != nil || len(codes) == 0 {
		t.Fatalf("confirm: %v %d", err, len(codes))
	}
	return codes
}

func (e *ssoEnv) linkSub(t *testing.T, uid uuid.UUID) {
	t.Helper()
	now := time.Now().UTC()
	if err := e.store.LinkIdentity(e.ctx, sso.IdentityRow{UserID: uid, ProviderID: e.prov.ID, Issuer: e.idp.Issuer(), Subject: e.idp.Sub, ConfirmedAt: &now}); err != nil {
		t.Fatal(err)
	}
}

func (e *ssoEnv) redeem(t *testing.T, code, verifier string) domain.Session {
	t.Helper()
	s, err := e.auth.RedeemDeviceLinkAs(e.ctx, code, verifier, "browser", "web", "", "")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var ce *domain.CodedError
	if !errors.As(err, &ce) || ce.Code != code {
		t.Fatalf("want %s, got %v", code, err)
	}
}

// assertSSOLineage: the session is an SSO sign-in of the provider, never
// a password session, capped by the SSO root expiry.
func assertSSOLineage(t *testing.T, e *ssoEnv, s domain.Session) {
	t.Helper()
	want := "sso:" + e.prov.Slug
	if s.AuthMethod != want || s.RootAuthMethodOf() != want {
		t.Fatalf("lineage %q/%q, want %q", s.AuthMethod, s.RootAuthMethod, want)
	}
	if s.RootExpiresAt == nil || s.ExpiresAt.After(*s.RootExpiresAt) {
		t.Fatalf("no SSO cap: %v / %v", s.ExpiresAt, s.RootExpiresAt)
	}
	if s.RootAuthenticatedAt == nil || time.Since(*s.RootAuthenticatedAt) > time.Minute {
		t.Fatalf("root auth time %v", s.RootAuthenticatedAt)
	}
	if s.Restricted != "" {
		t.Fatalf("restricted %q", s.Restricted)
	}
}

// TestMFA_SSOWithoutAMRNeedsFactor (T22), end to end through the fake
// IdP: no handoff without the lumi factor; wrong codes spend attempts;
// the challenge is single use and only for SSO; the session after the
// factor carries the SSO lineage.
func TestMFA_SSOWithoutAMRNeedsFactor(t *testing.T) {
	e := newSSOEnv(t, "oidc", sso.Config{})
	m := e.withMFA(t, "")
	u := e.localUser(t, "")
	e.linkSub(t, u.ID)
	recovery := enrolTOTP(t, e, m, u.ID)
	e.idp.Claims = map[string]any{"amr": []any{"pwd"}}

	frag, v := e.login(t)
	tok := frag.Get("sso_mfa")
	if frag.Get("sso") != "" || !strings.HasPrefix(tok, "lmf_") || frag.Get("sso_methods") != "totp,recovery" {
		t.Fatalf("fragment %v", frag)
	}
	// A wrong code spends an attempt and counts toward the lockout.
	_, err := e.svc.CompleteMFA(e.ctx, sso.MFAInput{Token: tok, Method: "recovery", Code: "aaaaa-aaaaa"})
	wantCode(t, err, "invalid_code")
	var fails int
	_ = e.pool.QueryRow(e.ctx, `SELECT failed_logins FROM users WHERE id = $1`, u.ID).Scan(&fails)
	if fails != 1 {
		t.Fatalf("failed_logins %d", fails)
	}
	// The SSO token never finishes a password login (purpose binding).
	if _, err := e.auth.CompleteMFALogin(e.ctx, auth.MFAVerifyInput{Token: tok, Method: "recovery", Code: recovery[0]}); err == nil {
		t.Fatal("sso mfa_token finished a password login")
	}
	code, err := e.svc.CompleteMFA(e.ctx, sso.MFAInput{Token: tok, Method: "recovery", Code: recovery[0]})
	if err != nil || code == "" {
		t.Fatalf("complete: %v", err)
	}
	// Single use.
	_, err = e.svc.CompleteMFA(e.ctx, sso.MFAInput{Token: tok, Method: "recovery", Code: recovery[1]})
	wantCode(t, err, "invalid_mfa_token")
	// The handoff is bound to the app's verifier and yields an SSO session.
	_, bad := verifierPair()
	if _, err := e.auth.RedeemDeviceLinkAs(e.ctx, code, bad, "browser", "web", "", ""); err == nil {
		t.Fatal("handoff redeemed without the verifier")
	}
	frag, v = e.login(t)
	code, err = e.svc.CompleteMFA(e.ctx, sso.MFAInput{Token: frag.Get("sso_mfa"), Method: "recovery", Code: recovery[1]})
	if err != nil {
		t.Fatal(err)
	}
	s := e.redeem(t, code, v)
	if s.UserID != u.ID {
		t.Fatal("wrong user")
	}
	assertSSOLineage(t, e, s)

	// A password-login mfa_token never finishes an SSO sign-in.
	_, err = e.auth.Login(e.ctx, auth.LoginInput{Username: u.Username, Password: "correct-horse-9", Client: "web"})
	var mr *domain.MFARequiredError
	if !errors.As(err, &mr) {
		t.Fatalf("password login: %v", err)
	}
	_, err = e.svc.CompleteMFA(e.ctx, sso.MFAInput{Token: mr.Token, Method: "recovery", Code: recovery[2]})
	wantCode(t, err, "invalid_mfa_token")
}

// TestMFA_SSOChallengeAttemptsCap: 5 wrong codes kill the challenge.
func TestMFA_SSOChallengeAttemptsCap(t *testing.T) {
	e := newSSOEnv(t, "oidc", sso.Config{})
	m := e.withMFA(t, "")
	u := e.localUser(t, "")
	e.linkSub(t, u.ID)
	recovery := enrolTOTP(t, e, m, u.ID)
	frag, _ := e.login(t)
	tok := frag.Get("sso_mfa")
	for i := 0; i < mfa.ChallengeAttempts; i++ {
		_, err := e.svc.CompleteMFA(e.ctx, sso.MFAInput{Token: tok, Method: "totp", Code: "000000"})
		if err == nil {
			t.Fatal("wrong code passed")
		}
	}
	_, err := e.svc.CompleteMFA(e.ctx, sso.MFAInput{Token: tok, Method: "recovery", Code: recovery[0]})
	wantCode(t, err, "invalid_mfa_token")
}

// TestMFA_SSOTrustedAMRSkipsFactor: a provider trusted for MFA whose ID
// token's amr says mfa signs in without the lumi factor; without amr it
// still asks.
func TestMFA_SSOTrustedAMRSkipsFactor(t *testing.T) {
	e := newSSOEnv(t, "oidc", sso.Config{TrustIdPMFA: ptrB(true)})
	m := e.withMFA(t, domain.MFAPolicyRequired)
	u := e.localUser(t, "")
	e.linkSub(t, u.ID)
	enrolTOTP(t, e, m, u.ID)

	e.idp.Claims = map[string]any{"amr": []any{"pwd", "mfa"}}
	frag, v := e.login(t)
	if frag.Get("sso") == "" || frag.Get("sso_mfa") != "" {
		t.Fatalf("trusted amr asked the factor: %v", frag)
	}
	assertSSOLineage(t, e, e.redeem(t, frag.Get("sso"), v))

	for _, amr := range []any{nil, []any{"pwd"}, "mfa", []any{"swk"}, []any{"mfa", 7}} {
		e.idp.Claims = map[string]any{"amr": amr}
		if frag, _ := e.login(t); frag.Get("sso") != "" || frag.Get("sso_mfa") == "" {
			t.Fatalf("amr %v skipped the factor: %v", amr, frag)
		}
	}
}

// TestMFA_SSOUntrustedAMRStillAsks: amr alone never counts.
func TestMFA_SSOUntrustedAMRStillAsks(t *testing.T) {
	for _, cfg := range []sso.Config{{}, {TrustIdPMFA: ptrB(false)}} {
		e := newSSOEnv(t, "oidc", cfg)
		m := e.withMFA(t, "")
		u := e.localUser(t, "")
		e.linkSub(t, u.ID)
		enrolTOTP(t, e, m, u.ID)
		e.idp.Claims = map[string]any{"amr": []any{"mfa", "hwk"}}
		if frag, _ := e.login(t); frag.Get("sso") != "" || frag.Get("sso_mfa") == "" {
			t.Fatalf("untrusted amr skipped the factor: %v", frag)
		}
	}
}

// TestMFA_SSOGitHubAlwaysAsks: GitHub never counts as MFA, even when
// the config asks to trust it.
func TestMFA_SSOGitHubAlwaysAsks(t *testing.T) {
	e := newSSOEnv(t, "github", sso.Config{JIT: true, AllowedOrgs: []string{"acme"}, TrustIdPMFA: ptrB(true)})
	m := e.withMFA(t, "")
	login := "octo-" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	e.idp.GitHub.ID = time.Now().UnixNano() % 1e9
	e.idp.GitHub.Login, e.idp.GitHub.Email, e.idp.GitHub.Verified = login, "octo@acme.example", true
	e.idp.GitHub.Orgs = map[string]string{"acme": "active"}
	e.idp.Claims = map[string]any{"amr": []any{"mfa"}}
	s := e.session(t) // JIT, no factor yet
	enrolTOTP(t, e, m, s.UserID)
	if frag, _ := e.login(t); frag.Get("sso") != "" || frag.Get("sso_mfa") == "" {
		t.Fatalf("github skipped the factor: %v", frag)
	}
}

// TestMFA_SSOPolicyEnrolmentOnly: the policy requires a factor the
// account lacks → an enrolment-only session with the SSO lineage.
func TestMFA_SSOPolicyEnrolmentOnly(t *testing.T) {
	e := newSSOEnv(t, "oidc", sso.Config{})
	e.withMFA(t, domain.MFAPolicyRequired)
	u := e.localUser(t, "")
	e.linkSub(t, u.ID)
	frag, v := e.login(t)
	if frag.Get("sso") == "" || frag.Get("sso_mfa") != "" {
		t.Fatalf("fragment %v", frag)
	}
	s := e.redeem(t, frag.Get("sso"), v)
	if s.Restricted != domain.SessionRestrictedMFAEnrolment || s.AuthMethod != "sso:"+e.prov.Slug {
		t.Fatalf("session %q %q", s.Restricted, s.AuthMethod)
	}
	if s.ExpiresAt.After(time.Now().Add(auth.RestrictedSessionTTL + time.Minute)) {
		t.Fatalf("enrolment-only session lasts until %v", s.ExpiresAt)
	}
}

// TestMFA_SSOLinkConfirmNeedsFactor: the email-link offer asks the
// factor after the password, links nothing before it, and then signs in
// with the SSO lineage.
func TestMFA_SSOLinkConfirmNeedsFactor(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", sso.Config{Vendor: "generic", EmailLinking: true, AllowedEmailDomains: []string{d}})
	m := e.withMFA(t, "")
	local := e.localUser(t, "ana@"+d)
	recovery := enrolTOTP(t, e, m, local.ID)
	e.idp.Claims = map[string]any{"email": "ana@" + d, "email_verified": true}
	frag, v := e.login(t)
	if frag.Get("sso_error") != "link_confirm_required" {
		t.Fatalf("fragment %v", frag)
	}
	_, err := e.svc.LinkConfirm(e.ctx, sso.LinkConfirmInput{Ticket: frag.Get("sso_pending"), Username: local.Username, Password: "correct-horse-9", Verifier: v})
	var mr *domain.MFARequiredError
	if !errors.As(err, &mr) || !strings.HasPrefix(mr.Token, "lmf_") {
		t.Fatalf("link confirm: %v", err)
	}
	if e.linked(t) {
		t.Fatal("linked before the factor")
	}
	code, err := e.svc.CompleteMFA(e.ctx, sso.MFAInput{Token: mr.Token, Method: "recovery", Code: recovery[0]})
	if err != nil {
		t.Fatal(err)
	}
	if !e.linked(t) {
		t.Fatal("not linked after the factor")
	}
	s := e.redeem(t, code, v)
	if s.UserID != local.ID {
		t.Fatal("wrong user")
	}
	assertSSOLineage(t, e, s)
}

// TestMFA_SSOOverHTTP: POST /api/auth/sso/mfa answers 401 invalid_code,
// then 200 {"sso": code}, then 401 invalid_mfa_token (no-store).
func TestMFA_SSOOverHTTP(t *testing.T) {
	e := newSSOEnv(t, "oidc", sso.Config{})
	m := e.withMFA(t, "")
	u := e.localUser(t, "")
	e.linkSub(t, u.ID)
	recovery := enrolTOTP(t, e, m, u.ID)
	frag, v := e.login(t)
	app := ssoApp(e)
	post := func(code string) (int, map[string]any) {
		body, _ := json.Marshal(map[string]string{"mfa_token": frag.Get("sso_mfa"), "method": "recovery", "code": code})
		req := httptest.NewRequest(http.MethodPost, "/api/auth/sso/mfa", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := app.Test(req, 15000)
		if err != nil {
			t.Fatal(err)
		}
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("not no-store")
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	if st, out := post("zzzzz-zzzzz"); st != http.StatusUnauthorized || out["error"] != "invalid_code" {
		t.Fatalf("wrong code: %d %v", st, out)
	}
	st, out := post(recovery[0])
	code, _ := out["sso"].(string)
	if st != http.StatusOK || code == "" {
		t.Fatalf("right code: %d %v", st, out)
	}
	if st, out := post(recovery[1]); st != http.StatusUnauthorized || out["error"] != "invalid_mfa_token" {
		t.Fatalf("reuse: %d %v", st, out)
	}
	assertSSOLineage(t, e, e.redeem(t, code, v))
}
