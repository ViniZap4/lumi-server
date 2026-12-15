package pg

import (
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/mfa"
	"github.com/ViniZap4/lumi-server/internal/sso"
)

// rootSession is a fresh password-lineage web session of u.
func (e *ssoEnv) rootSession(t *testing.T, u uuid.UUID) domain.Session {
	t.Helper()
	s, err := e.auth.IssueSessionWithLineage(e.ctx, u, "web", auth.Lineage{})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// linkFlow runs link-start for sess and plays the IdP in some browser;
// it returns the #sso_link code from the callback and the verifier.
func (e *ssoEnv) linkFlow(t *testing.T, sess domain.Session) (string, string) {
	t.Helper()
	v, ch := verifierPair()
	start, err := e.svc.LinkStart(e.ctx, sess, false, e.prov.ID, sso.StartInput{Client: "web", Challenge: ch, ReturnTo: "https://lumi.example/"})
	if err != nil {
		t.Fatal(err)
	}
	su, _ := url.Parse(start)
	res, err := e.svc.StartLink(e.ctx, e.prov.ID, su.Query().Get("link"), "")
	if err != nil {
		t.Fatal(err)
	}
	cb, err := e.idp.Authorize(res.Location)
	if err != nil {
		t.Fatal(err)
	}
	cu, _ := url.Parse(cb)
	loc, err := e.svc.Callback(e.ctx, e.prov.ID, sso.CallbackInput{Code: cu.Query().Get("code"), State: cu.Query().Get("state"), Binding: res.Binding})
	if err != nil {
		t.Fatal(err)
	}
	frag, _ := url.ParseQuery(loc[strings.Index(loc, "#")+1:])
	if frag.Get("sso_link") == "" || frag.Get("sso_linked") != "" {
		t.Fatalf("callback must not link: %q", loc)
	}
	return frag.Get("sso_link"), v
}

func (e *ssoEnv) linked(t *testing.T) bool {
	t.Helper()
	_, err := e.store.FindIdentity(e.ctx, e.idp.Issuer(), e.idp.Sub)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	return err == nil
}

// TestSSO_LinkCSRF: an attacker's link-start URL completed in a victim's
// browser links nothing; only the initiating session with its verifier
// completes the link.
func TestSSO_LinkCSRF(t *testing.T) {
	e := newSSOEnv(t, "oidc", sso.Config{})
	attacker := e.localUser(t, "")
	victim := e.localUser(t, "")
	as := e.rootSession(t, attacker.ID)
	vs := e.rootSession(t, victim.ID)

	// The victim's browser comes back from the IdP with the code; its
	// session cannot redeem it, even with the right verifier.
	code, v := e.linkFlow(t, as)
	if e.linked(t) {
		t.Fatal("callback linked the identity")
	}
	if err := e.svc.CompleteLink(e.ctx, vs, code, v, ""); err == nil {
		t.Fatal("another session completed the link")
	}
	if err := e.svc.CompleteLink(e.ctx, as, code, v, ""); err == nil {
		t.Fatal("a spent code completed the link")
	}
	if e.linked(t) {
		t.Fatal("identity linked")
	}

	// Wrong verifier from the right session.
	code, _ = e.linkFlow(t, as)
	other, _ := verifierPair()
	if err := e.svc.CompleteLink(e.ctx, as, code, other, ""); err == nil {
		t.Fatal("wrong verifier completed the link")
	}

	// The initiating session with its verifier links.
	code, v = e.linkFlow(t, as)
	if err := e.svc.CompleteLink(e.ctx, as, code, v, ""); err != nil {
		t.Fatal(err)
	}
	row, err := e.store.FindIdentity(e.ctx, e.idp.Issuer(), e.idp.Sub)
	if err != nil || row.UserID != attacker.ID {
		t.Fatalf("link: %v %v", row.UserID, err)
	}
}

// TestSessions_DeviceLinkInheritsAuthTime: a session minted now through a
// device link from an old sign-in is not fresh: root_authenticated_at is
// inherited, so link-start (and pre-link confirm) ask for a step-up.
func TestSessions_DeviceLinkInheritsAuthTime(t *testing.T) {
	e := newSSOEnv(t, "oidc", sso.Config{})
	u := e.localUser(t, "")
	parent := e.rootSession(t, u.ID)
	if _, err := e.pool.Exec(e.ctx, `UPDATE sessions SET root_authenticated_at = NOW() - interval '2 hours',
created_at = NOW() - interval '2 hours' WHERE token_hash = $1`, hashSessionToken(parent.Token)); err != nil {
		t.Fatal(err)
	}
	parent, err := NewSessionStore(e.pool).GetSession(e.ctx, parent.Token)
	if err != nil {
		t.Fatal(err)
	}
	v, ch := verifierPair()
	code, _, err := e.auth.IssueDeviceLink(e.ctx, parent, ch, "phone")
	if err != nil {
		t.Fatal(err)
	}
	child, err := e.auth.RedeemDeviceLinkAs(e.ctx, code, v, "phone", "web", "", "")
	if err != nil {
		t.Fatal(err)
	}
	child, err = NewSessionStore(e.pool).GetSession(e.ctx, child.Token)
	if err != nil {
		t.Fatal(err)
	}
	if child.RootAuthenticatedAt == nil || time.Since(*child.RootAuthenticatedAt) < time.Hour {
		t.Fatalf("derived session auth time %v", child.RootAuthenticatedAt)
	}
	if auth.FreshlyAuthenticated(child, time.Now()) {
		t.Fatal("derived session counts as fresh")
	}
	_, ch2 := verifierPair()
	_, err = e.svc.LinkStart(e.ctx, child, false, e.prov.ID, sso.StartInput{Client: "web", Challenge: ch2, ReturnTo: "https://lumi.example/"})
	var se *sso.Error
	if !errors.As(err, &se) || se.Code != "reauth_required" {
		t.Fatalf("link-start from a derived session: %v", err)
	}
	if err := e.svc.ConfirmPrelink(e.ctx, child, false, uuid.New(), ""); !errors.As(err, &se) || se.Code != "reauth_required" {
		t.Fatalf("confirm pre-link from a derived session: %v", err)
	}
	// A fresh password sign-in is fresh.
	if s := e.rootSession(t, u.ID); !auth.FreshlyAuthenticated(s, time.Now()) {
		t.Fatal("root session not fresh")
	}
}

// TestSSO_LoginNeedsMFAFactor (T22): an account with a lumi factor never
// signs in through SSO alone, and the email-link offer never skips it.
func TestSSO_LoginNeedsMFAFactor(t *testing.T) {
	e := newSSOEnv(t, "oidc", sso.Config{})
	e.auth.SetMFA(mfa.NewService(mfa.Config{Store: NewMFAStore(e.pool)}))
	u := e.localUser(t, "")
	now := time.Now().UTC()
	if err := e.store.LinkIdentity(e.ctx, sso.IdentityRow{UserID: u.ID, ProviderID: e.prov.ID, Issuer: e.idp.Issuer(), Subject: e.idp.Sub, ConfirmedAt: &now}); err != nil {
		t.Fatal(err)
	}
	// Without a factor the SSO login works.
	if frag, _ := e.login(t); frag.Get("sso") == "" {
		t.Fatalf("no handoff without a factor: %v", frag)
	}
	if _, err := e.pool.Exec(e.ctx, `INSERT INTO mfa_factors (user_id, kind, secret_enc, secret_key_id, confirmed_at)
VALUES ($1, 'totp', '\x00', '\x00', NOW())`, u.ID); err != nil {
		t.Fatal(err)
	}
	frag, _ := e.login(t)
	if frag.Get("sso") != "" || frag.Get("sso_error") != "mfa_required_use_password" {
		t.Fatalf("SSO skipped the factor: %v", frag)
	}
}
