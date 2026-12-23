package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/sso"
	"github.com/ViniZap4/lumi-server/internal/sso/ssotest"
)

// Access requests and domain rules (docs/SPEC-ENTERPRISE.md §10.7).

func (e *ssoEnv) admin(t *testing.T) sso.Actor {
	id := e.localUser(t, "").ID
	return sso.Actor{UserID: &id, AdminTokenID: uuid.New(), IsSession: true, StepUp: true}
}

func (e *ssoEnv) update(t *testing.T, in sso.ProviderInput) {
	t.Helper()
	if _, err := e.svc.UpdateProvider(e.ctx, sso.Actor{}, e.prov.ID, in); err != nil {
		t.Fatal(err)
	}
}

func (e *ssoEnv) rules(t *testing.T, unmatched string, items ...sso.DomainRuleInput) {
	t.Helper()
	e.update(t, sso.ProviderInput{Rules: &sso.RulesInput{Unmatched: unmatched, Items: &items}})
}

// is signs in as sub with a verified email.
func (e *ssoEnv) is(sub, email string) {
	e.idp.Sub = sub
	e.idp.Claims = map[string]any{"email": email, "email_verified": true, "name": "Ana Lima"}
}

// answer is what the person gets: "in" or the error code.
func (e *ssoEnv) answer(t *testing.T) string {
	t.Helper()
	frag, _ := e.login(t)
	if frag.Get("sso") != "" {
		return "in"
	}
	return frag.Get("sso_error")
}

func (e *ssoEnv) want(t *testing.T, what, code string) {
	t.Helper()
	if got := e.answer(t); got != code {
		t.Fatalf("%s: %q, want %q", what, got, code)
	}
}

func (e *ssoEnv) list(t *testing.T, state string) sso.RequestPage {
	t.Helper()
	p, err := e.svc.ListAccessRequests(e.ctx, sso.RequestFilter{State: state, ProviderID: &e.prov.ID, Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (e *ssoEnv) one(t *testing.T, state string) sso.RequestView {
	t.Helper()
	p := e.list(t, state)
	if len(p.Items) != 1 {
		t.Fatalf("%s requests: %+v", state, p.Items)
	}
	return p.Items[0]
}

func (e *ssoEnv) none(t *testing.T, what string) {
	t.Helper()
	for _, st := range []string{"pending", "linking", "blocked"} {
		if p := e.list(t, st); len(p.Items) != 0 {
			t.Fatalf("%s left a %s request: %+v", what, st, p.Items)
		}
	}
}

func (e *ssoEnv) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := e.pool.Exec(e.ctx, q, args...); err != nil {
		t.Fatal(err)
	}
}

func (e *ssoEnv) code(t *testing.T, err error, want string) {
	t.Helper()
	var se *sso.Error
	if errors.As(err, &se) && se.Code == want {
		return
	}
	var ce *domain.CodedError
	if errors.As(err, &ce) && ce.Code == want {
		return
	}
	t.Fatalf("error %v, want %s", err, want)
}

func (e *ssoEnv) holder(t *testing.T, sub string) (user uuid.UUID, confirmed bool) {
	t.Helper()
	_ = e.pool.QueryRow(e.ctx, `SELECT user_id, confirmed_at IS NOT NULL FROM external_identities WHERE provider_id = $1 AND subject = $2`, e.prov.ID, sub).Scan(&user, &confirmed)
	return user, confirmed
}

func newSub() string { return "sub-" + uuid.NewString() }

func generic() sso.Config { return sso.Config{Vendor: "generic", DefaultOrgRole: "member"} }

func TestMigration0031_UpDownUp(t *testing.T) {
	e := newSSOEnv(t, "oidc", generic())
	d := uniqueDomain()
	e.is(newSub(), "ana@"+d)
	e.want(t, "request", "sso_request_pending")
	u := e.localUser(t, "")
	if _, err := e.svc.LinkAccessRequest(e.ctx, e.admin(t), e.one(t, "pending").ID, u.ID); err != nil {
		t.Fatal(err)
	}
	up, err := os.ReadFile("../../../migrations/0031_sso_access_requests.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	down, err := os.ReadFile("../../../migrations/0031_sso_access_requests.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := e.pool.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(e.ctx, string(down)); err != nil {
		t.Fatal("down: ", err)
	}
	var left int
	if err := tx.QueryRow(e.ctx, `SELECT count(*) FROM external_identities WHERE user_id = $1`, u.ID).Scan(&left); err != nil || left != 0 {
		t.Fatalf("a link nobody would expire stayed: %d %v", left, err)
	}
	if _, err := tx.Exec(e.ctx, string(up)); err != nil {
		t.Fatal("up again: ", err)
	}
	// Existing providers record requests and have no rules.
	var on bool
	var unmatched string
	if err := tx.QueryRow(e.ctx, `SELECT access_requests, rules_unmatched FROM identity_providers WHERE id = $1`, e.prov.ID).Scan(&on, &unmatched); err != nil || !on || unmatched != "ask" {
		t.Fatalf("defaults: %v %q %v", on, unmatched, err)
	}
}

// TestSSO_NoRulesIsAsBefore: without rules jit decides; unmatched alone
// changes nothing; a refusal for lack of an account records a request, or
// answers as before with access_requests off.
func TestSSO_NoRulesIsAsBefore(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", sso.Config{Vendor: "generic", JIT: true, AllowedEmailDomains: []string{d}, DefaultOrgRole: "member"})
	e.rules(t, "block")
	a := newSub()
	e.is(a, "ana@"+d)
	e.want(t, "jit", "in")
	var admitted *string
	_ = e.pool.QueryRow(e.ctx, `SELECT admitted_domain FROM external_identities WHERE subject = $1`, a).Scan(&admitted)
	if admitted != nil {
		t.Fatalf("plain jit marked %q", *admitted)
	}
	e.none(t, "jit")
	b := newSub()
	e.is(b, "bia@other.example")
	e.want(t, "outside the list", "sso_request_pending")
	if r := e.one(t, "pending"); r.Email != "bia@other.example" || r.Domain != "other.example" {
		t.Fatalf("%+v", r)
	}
	e.update(t, sso.ProviderInput{AccessRequests: ptrB(false)})
	e.is(newSub(), "caio@other.example")
	e.want(t, "requests off", "sso_not_provisioned")
	if n := len(e.list(t, "pending").Items); n != 1 {
		t.Fatalf("recorded with requests off: %d", n)
	}
	// The linked account keeps its list check.
	e.is(a, "ana@other.example")
	e.want(t, "linked, outside the list", "sso_not_provisioned")
}

func TestSSO_JITOffRecordsRequest(t *testing.T) {
	e := newSSOEnv(t, "oidc", generic())
	sub := newSub()
	e.is(sub, "ana@example.com")
	e.want(t, "first try", "sso_request_pending")
	e.idp.Claims["name"] = "Ana\u202e L."
	e.want(t, "second try", "sso_request_pending")
	r := e.one(t, "pending")
	if r.Attempts != 2 || r.Name != "Ana L." || !r.EmailVerified || r.SubjectHint != "…"+sub[len(sub)-4:] || r.Link != nil || r.Candidates == nil ||
		r.SuggestedUsername == "" || r.Provider.Icon != "generic" || r.State != "pending" {
		t.Fatalf("%+v", r)
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), sub) {
		t.Fatal("the whole subject left the server")
	}
	if strings.Contains(e.logs.String(), "ana@example.com") {
		t.Fatal("email in the log")
	}
}

// TestSSO_RulesDecide: first match, unmatched, no domain, look-alikes,
// sub-domains and an unverified email.
func TestSSO_RulesDecide(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", generic())
	g := e.group(t)
	e.rules(t, "ask", sso.DomainRuleInput{Domain: d, Action: "create", GroupIDs: []uuid.UUID{g}},
		sso.DomainRuleInput{Domain: "ask." + d, Action: "ask"}, sso.DomainRuleInput{Domain: "no." + d, Action: "block"})
	e.exec(t, `INSERT INTO server_settings (key, value) VALUES ('registration', '"invite-only"') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`)
	sub := newSub()
	e.is(sub, "ana@"+strings.ToUpper(d))
	e.want(t, "create with the public sign-up closed", "in")
	u, _ := e.holder(t, sub)
	if role, manual, _, ok := e.memberRow(t, g, u); !ok || role != "member" || !manual {
		t.Fatalf("group: %q manual=%v %v", role, manual, ok)
	}
	if info, err := e.store.UserInfo(e.ctx, u); err != nil || info.ServerAdmin {
		t.Fatalf("%+v %v", info, err)
	}
	e.want(t, "again", "in")
	e.none(t, "create")
	e.is(newSub(), "bia@no."+d)
	e.want(t, "block", "sso_not_provisioned")
	e.none(t, "block")
	for i, email := range []string{"a@ask." + d, "a@sub." + d, "a@x" + d, "a@" + d + ".evil.example", "a@b@" + d, "a@" + d + ".", "a@" + strings.Replace(d, "d", "\u0501", 1)} {
		e.is(newSub(), email)
		e.want(t, email, "sso_request_pending")
		if n := len(e.list(t, "pending").Items); n != i+1 {
			t.Fatalf("%s: %d requests", email, n)
		}
	}
	e.is(newSub(), "v@"+d)
	e.idp.Claims["email_verified"] = false
	e.want(t, "unverified", "sso_request_pending")
	for _, r := range e.list(t, "pending").Items {
		if r.Domain == d {
			t.Fatalf("domain not proven, still shown as such: %+v", r)
		}
	}
	e.idp.Sub, e.idp.Claims = newSub(), map[string]any{}
	e.want(t, "no email", "sso_request_pending")
	e.rules(t, "block", sso.DomainRuleInput{Domain: d, Action: "create"})
	e.idp.Sub = newSub()
	e.want(t, "no email, unmatched blocks", "sso_not_provisioned")
	// access_requests off: ask refuses, create still creates.
	e.rules(t, "ask", sso.DomainRuleInput{Domain: d, Action: "create"})
	e.update(t, sso.ProviderInput{AccessRequests: ptrB(false)})
	n := len(e.list(t, "pending").Items)
	e.is(newSub(), "x@other.example")
	e.want(t, "ask, off", "sso_not_provisioned")
	e.is(newSub(), "y@"+d)
	e.want(t, "create, off", "in")
	if m := len(e.list(t, "pending").Items); m != n {
		t.Fatalf("recorded with requests off: %d -> %d", n, m)
	}
}

// TestSSO_RulesWinOverTheList: with rules, allowed_email_domains does not
// keep a new person out, and one let in by a rule signs in again; an
// identity linked otherwise keeps the list.
func TestSSO_RulesWinOverTheList(t *testing.T) {
	d, other := uniqueDomain(), uniqueDomain()
	e := newSSOEnv(t, "oidc", sso.Config{Vendor: "generic", JIT: true, AllowedEmailDomains: []string{d}, DefaultOrgRole: "member"})
	before := newSub()
	e.is(before, "old@"+d)
	e.want(t, "before the rules", "in")
	e.rules(t, "ask", sso.DomainRuleInput{Domain: other, Action: "create"})
	sub := newSub()
	e.is(sub, "ana@"+other)
	e.want(t, "rule", "in")
	e.want(t, "rule, again", "in")
	e.is(sub, "ana@elsewhere.example")
	e.want(t, "moved to another domain", "sso_not_provisioned")
	e.is(before, "old@"+other)
	e.want(t, "older account outside the list", "sso_not_provisioned")
	e.none(t, "linked accounts")
	e.is(newSub(), "new@"+d)
	e.want(t, "in the list, no rule", "sso_request_pending")
}

// TestSSO_EntraUsernameNeedsTenant: preferred_username proves a domain
// only inside allowed_tenants and never for a guest (#EXT#, idp, acct).
func TestSSO_EntraUsernameNeedsTenant(t *testing.T) {
	const tid = "11111111-2222-4333-8444-555555555555"
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", sso.Config{Vendor: "entra", AllowedTenants: []string{tid}, DefaultOrgRole: "member"})
	e.rules(t, "block", sso.DomainRuleInput{Domain: d, Action: "create"})
	for name, c := range map[string]struct {
		claims map[string]any
		want   string
	}{
		"member":       {map[string]any{}, "in"},
		"acct 0":       {map[string]any{"acct": 0}, "in"},
		"guest upn":    {map[string]any{"upn": "ana_other.example#ext#@" + d}, "sso_not_provisioned"},
		"guest name":   {map[string]any{"preferred_username": "ana_other.example#EXT#@" + d}, "sso_not_provisioned"},
		"other idp":    {map[string]any{"idp": "https://elsewhere.example"}, "sso_not_provisioned"},
		"acct guest":   {map[string]any{"acct": 1}, "sso_not_provisioned"},
		"acct no type": {map[string]any{"acct": []any{0}}, "sso_not_provisioned"},
	} {
		e.idp.Sub = newSub()
		e.idp.Claims = map[string]any{"tid": tid, "oid": uuid.NewString(), "preferred_username": strings.ReplaceAll(name, " ", "") + "@" + d}
		for k, v := range c.claims {
			e.idp.Claims[k] = v
		}
		e.want(t, name, c.want)
	}
	// Without allowed_tenants rules cannot be saved.
	cfg := sso.Config{Vendor: "entra", DefaultOrgRole: "member"}
	_, err := e.svc.UpdateProvider(e.ctx, sso.Actor{}, e.prov.ID, sso.ProviderInput{Config: &cfg})
	e.code(t, err, "rules_need_tenants")
}

// TestSSO_GoogleNeedsHostedDomain: a personal account that holds a
// company address is not of the company.
func TestSSO_GoogleNeedsHostedDomain(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", sso.Config{Vendor: "google", DefaultOrgRole: "member"})
	e.rules(t, "block", sso.DomainRuleInput{Domain: d, Action: "create"}, sso.DomainRuleInput{Domain: "gmail.com", Action: "ask"})
	e.is(newSub(), "ana@"+d)
	e.want(t, "no hd", "sso_not_provisioned")
	e.idp.Claims["hd"] = "other.example"
	e.want(t, "other hd", "sso_not_provisioned")
	e.idp.Claims["hd"] = d
	e.want(t, "hd", "in")
	e.is(newSub(), "ana.lima@gmail.com")
	e.want(t, "gmail", "sso_request_pending")
}

// TestSSO_RequestNeverRecorded: the refusals that are not about a missing
// account leave no request.
func TestSSO_RequestNeverRecorded(t *testing.T) {
	const tid = "11111111-2222-4333-8444-555555555555"
	e := newSSOEnv(t, "oidc", sso.Config{Vendor: "entra", AllowedTenants: []string{tid}, DefaultOrgRole: "member"})
	as := func(sub, tenant string) {
		e.is(sub, "ana@example.com")
		e.idp.Claims["tid"], e.idp.Claims["oid"] = tenant, uuid.NewString()
	}
	as(newSub(), "99999999-2222-4333-8444-555555555555")
	if got := e.answer(t); got == "sso_request_pending" || got == "in" {
		t.Fatalf("other tenant: %s", got)
	}
	e.none(t, "tenant")

	u := e.localUser(t, "")
	sub := newSub()
	if _, err := e.svc.Prelink(e.ctx, e.admin(t), u.ID, e.prov.ID, sub); err != nil {
		t.Fatal(err)
	}
	as(sub, tid)
	e.want(t, "pending pre-link", "sso_not_provisioned")
	e.none(t, "pre-link")

	e.exec(t, `UPDATE external_identities SET confirmed_at = NOW() WHERE subject = $1`, sub)
	e.exec(t, `UPDATE users SET disabled_at = NOW() WHERE id = $1`, u.ID)
	e.want(t, "disabled account", "sso_not_provisioned")
	e.none(t, "disabled account")

	// A link flow: the person already has an account and a session.
	v := e.localUser(t, "")
	pw, err := e.auth.Login(e.ctx, auth.LoginInput{Username: v.Username, Password: "correct-horse-9", Client: "web"})
	if err != nil {
		t.Fatal(err)
	}
	as(newSub(), tid)
	e.linkFlow(t, pw)
	e.none(t, "link flow")
}

func (e *ssoEnv) pending(t *testing.T, email string) (sub string, r sso.RequestView) {
	t.Helper()
	sub = newSub()
	e.is(sub, email)
	e.want(t, "request", "sso_request_pending")
	for _, x := range e.list(t, "pending").Items {
		if x.SubjectHint == "…"+sub[len(sub)-4:] {
			return sub, x
		}
	}
	t.Fatal("request not listed")
	return
}

func TestSSO_ApproveRequest(t *testing.T) {
	e := newSSOEnv(t, "oidc", generic())
	a, g := e.admin(t), e.group(t)
	email := "ana@" + uniqueDomain()
	sub, r := e.pending(t, email)
	token := sso.Actor{AdminTokenID: uuid.New()}
	_, err := e.svc.ApproveAccessRequest(e.ctx, token, r.ID, "", []uuid.UUID{g})
	e.code(t, err, "session_required")
	taken := e.localUser(t, "")
	_, err = e.svc.ApproveAccessRequest(e.ctx, a, r.ID, taken.Username, nil)
	e.code(t, err, "username_taken")
	_, err = e.svc.ApproveAccessRequest(e.ctx, a, r.ID, "admin", nil)
	e.code(t, err, "username_reserved")
	_, err = e.svc.ApproveAccessRequest(e.ctx, a, r.ID, "Not Valid", nil)
	e.code(t, err, "invalid")
	_, err = e.svc.ApproveAccessRequest(e.ctx, a, r.ID, "", []uuid.UUID{g, uuid.New()})
	e.code(t, err, "unknown_group")
	if u, _ := e.holder(t, sub); u != uuid.Nil {
		t.Fatal("a refused approval left an account")
	}
	u, err := e.svc.ApproveAccessRequest(e.ctx, a, r.ID, "", []uuid.UUID{g})
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != r.SuggestedUsername {
		t.Errorf("username %q, suggested %q", u.Username, r.SuggestedUsername)
	}
	if role, manual, _, ok := e.memberRow(t, g, u.ID); !ok || role != "member" || !manual {
		t.Fatalf("group: %q %v %v", role, manual, ok)
	}
	var stored string
	var admin, pw bool
	var consents, audits int
	if err := e.pool.QueryRow(e.ctx, `SELECT COALESCE(email, ''), server_admin, password_set, (SELECT count(*) FROM user_consents WHERE user_id = u.id),
	  (SELECT count(*) FROM audit_log WHERE action = 'sso.request.approve' AND payload->>'request' = $2) FROM users u WHERE id = $1`, u.ID, r.ID.String()).
		Scan(&stored, &admin, &pw, &consents, &audits); err != nil {
		t.Fatal(err)
	}
	if stored != email || admin || pw || consents != 0 || audits != 1 {
		t.Fatalf("%q admin=%v password=%v consents=%d audits=%d", stored, admin, pw, consents, audits)
	}
	e.none(t, "approval")
	if s := e.session(t); s.UserID != u.ID {
		t.Fatal("signed in as somebody else")
	}
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM user_consents WHERE user_id = $1`, u.ID).Scan(&consents)
	if consents != 1 {
		t.Fatalf("consents after the first sign-in: %d", consents)
	}
	_, err = e.svc.ApproveAccessRequest(e.ctx, a, r.ID, "", nil)
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("approved twice: %v", err)
	}
}

// TestSSO_RequestDoesNotRevealAccounts: the same answer whether or not an
// account has the email; candidates only from a verified one; approving
// never takes the other account's email.
func TestSSO_RequestDoesNotRevealAccounts(t *testing.T) {
	e := newSSOEnv(t, "oidc", generic())
	email := "ana@" + uniqueDomain()
	u := e.localUser(t, email)
	_, free := e.pending(t, "nobody@"+uniqueDomain())
	_, r := e.pending(t, email) // the same sso_request_pending
	if len(free.Candidates) != 0 || len(r.Candidates) != 1 || r.Candidates[0].ID != u.ID {
		t.Fatalf("candidates: %+v %+v", free.Candidates, r.Candidates)
	}
	e.is(newSub(), email)
	e.idp.Claims["email_verified"] = false
	e.want(t, "unverified", "sso_request_pending")
	for _, x := range e.list(t, "pending").Items {
		if !x.EmailVerified && len(x.Candidates) != 0 {
			t.Fatal("candidates from an unverified email")
		}
	}
	n, err := e.svc.ApproveAccessRequest(e.ctx, e.admin(t), r.ID, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	var stored *string
	_ = e.pool.QueryRow(e.ctx, `SELECT email FROM users WHERE id = $1`, n.ID).Scan(&stored)
	if n.ID == u.ID || stored != nil {
		t.Fatalf("took the account or its email: %v %v", n, stored)
	}
}

// TestSSO_LinkRequestWaitsForTheUser: a link signs nobody in until the
// user confirms it, and the request comes back when it expires or is
// refused.
func TestSSO_LinkRequestWaitsForTheUser(t *testing.T) {
	e := newSSOEnv(t, "oidc", generic())
	a := e.admin(t)
	u := e.localUser(t, "")
	sub, r := e.pending(t, "ana@"+uniqueDomain())
	_, err := e.svc.LinkAccessRequest(e.ctx, sso.Actor{AdminTokenID: uuid.New()}, r.ID, u.ID)
	e.code(t, err, "session_required")
	_, err = e.svc.LinkAccessRequest(e.ctx, a, r.ID, uuid.New())
	e.code(t, err, "unknown_user")
	e.exec(t, `UPDATE users SET server_admin = TRUE WHERE id = $1`, u.ID)
	_, err = e.svc.LinkAccessRequest(e.ctx, a, r.ID, u.ID)
	e.code(t, err, "server_admin_links_itself")
	e.exec(t, `UPDATE users SET server_admin = FALSE, disabled_at = NOW() WHERE id = $1`, u.ID)
	_, err = e.svc.LinkAccessRequest(e.ctx, a, r.ID, u.ID)
	e.code(t, err, "user_disabled")
	e.exec(t, `UPDATE users SET disabled_at = NULL WHERE id = $1`, u.ID)

	if _, err := e.auth.Login(e.ctx, auth.LoginInput{Username: u.Username, Password: "correct-horse-9"}); err != nil {
		t.Fatal(err)
	}
	sessions := func() (n int) {
		_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM sessions WHERE user_id = $1`, u.ID).Scan(&n)
		return n
	}
	if sessions() == 0 {
		t.Fatal("no session to end")
	}
	told := &toldUsers{}
	e.svc.SetSessionListener(told)
	l, err := e.svc.LinkAccessRequest(e.ctx, a, r.ID, u.ID)
	e.svc.SetSessionListener(nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("[identity_prelink %s map[provider:%s] ended %s revoked]", u.ID, e.prov.Slug, u.ID); fmt.Sprint(told.calls) != want {
		t.Fatalf("told %v, want %s", told.calls, want)
	}
	if d := time.Until(l.ExpiresAt); d < 167*time.Hour || d > 169*time.Hour || sessions() != 0 {
		t.Fatalf("expires in %v, %d sessions left", d, sessions())
	}
	if w := e.one(t, "linking"); w.Link == nil || w.Link.User.ID != u.ID || w.State != "linking" {
		t.Fatalf("%+v", w)
	}
	if p := e.list(t, "pending"); len(p.Items) != 0 {
		t.Fatal("still pending")
	}
	e.want(t, "before the user confirms", "sso_not_provisioned")
	_, err = e.svc.ApproveAccessRequest(e.ctx, a, r.ID, "", nil)
	e.code(t, err, "request_not_pending")

	// Expired: it cannot be confirmed, and the request is back.
	id := func() (id uuid.UUID) {
		_ = e.pool.QueryRow(e.ctx, `SELECT id FROM external_identities WHERE subject = $1`, sub).Scan(&id)
		return id
	}
	e.exec(t, `UPDATE external_identities SET linked_at = NOW() - INTERVAL '8 days' WHERE subject = $1`, sub)
	if err := e.store.ConfirmIdentity(e.ctx, u.ID, id()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expired link confirmed: %v", err)
	}
	if back := e.one(t, "pending"); back.ID != r.ID || back.Link != nil {
		t.Fatalf("%+v", back)
	}
	// Refused by the user.
	if _, err := e.svc.LinkAccessRequest(e.ctx, a, r.ID, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.store.DeleteIdentity(e.ctx, u.ID, id()); err != nil {
		t.Fatal(err)
	}
	e.one(t, "pending")
	// Confirmed.
	if _, err := e.svc.LinkAccessRequest(e.ctx, a, r.ID, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.store.ConfirmIdentity(e.ctx, u.ID, id()); err != nil {
		t.Fatal(err)
	}
	e.none(t, "confirmed link")
	if s := e.session(t); s.UserID != u.ID {
		t.Fatal("signed in as somebody else")
	}
	_, r2 := e.pending(t, "bia@"+uniqueDomain())
	_, err = e.svc.LinkAccessRequest(e.ctx, a, r2.ID, u.ID)
	e.code(t, err, "user_has_identity")
}

// TestSSO_BlockedBeatsEveryRule: create and jit included.
func TestSSO_BlockedBeatsEveryRule(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", generic())
	a := e.admin(t)
	sub, r := e.pending(t, "ana@"+d)
	if err := e.svc.BlockAccessRequest(e.ctx, a, r.ID, true); err != nil {
		t.Fatal(err)
	}
	e.want(t, "blocked", "sso_not_provisioned")
	e.rules(t, "ask", sso.DomainRuleInput{Domain: d, Action: "create"})
	e.want(t, "blocked, create rule", "sso_not_provisioned")
	e.rules(t, "ask")
	cfg := sso.Config{Vendor: "generic", JIT: true, AllowedEmailDomains: []string{d}, DefaultOrgRole: "member"}
	e.update(t, sso.ProviderInput{Config: &cfg})
	e.want(t, "blocked, jit", "sso_not_provisioned")
	if u, _ := e.holder(t, sub); u != uuid.Nil {
		t.Fatal("a blocked identity got an account")
	}
	_, err := e.svc.ApproveAccessRequest(e.ctx, a, r.ID, "", nil)
	e.code(t, err, "request_not_pending")
	if p := e.list(t, "pending"); len(p.Items) != 0 {
		t.Fatal("blocked shown as pending")
	}
	// A year later the person is forgotten, the block is not.
	e.exec(t, `UPDATE sso_access_requests SET last_seen_at = NOW() - INTERVAL '366 days' WHERE id = $1`, r.ID)
	if err := e.store.SweepRequests(e.ctx); err != nil {
		t.Fatal(err)
	}
	if b := e.one(t, "blocked"); b.Email != "" || b.Domain != "" || b.Name != "" || b.SuggestedUsername != "" {
		t.Fatalf("%+v", b)
	}
	e.want(t, "still blocked", "sso_not_provisioned")
	if err := e.svc.BlockAccessRequest(e.ctx, a, r.ID, false); err != nil {
		t.Fatal(err)
	}
	e.want(t, "unblocked", "in")
	e.none(t, "sign-in after the unblock")
}

// TestSSO_RequestQueueAndRetention: 500 wait per provider, a full queue
// answers as a plain refusal, known people still update theirs, and 30
// days after the last try a request goes.
func TestSSO_RequestQueueAndRetention(t *testing.T) {
	e := newSSOEnv(t, "oidc", generic())
	mine, r := e.pending(t, "ana@example.com")
	e.exec(t, `INSERT INTO sso_access_requests (provider_id, issuer, subject) SELECT $1, $2, 'fill-' || n FROM generate_series(1, $3) n`,
		e.prov.ID, e.idp.Issuer(), sso.MaxPendingRequests-1)
	e.is(newSub(), "late@example.com")
	e.want(t, "full", "sso_not_provisioned")
	e.is(mine, "ana@example.com")
	e.want(t, "already waiting", "sso_request_pending")
	var n int
	count := func() int {
		_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM sso_access_requests WHERE provider_id = $1`, e.prov.ID).Scan(&n)
		return n
	}
	if count() != sso.MaxPendingRequests {
		t.Fatalf("%d requests", n)
	}
	// Two at once for the last place.
	e.exec(t, `DELETE FROM sso_access_requests WHERE subject = 'fill-1' AND provider_id = $1`, e.prov.ID)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = e.store.RecordRequest(e.ctx, sso.AccessRequest{ProviderID: e.prov.ID, Issuer: e.idp.Issuer(), Subject: fmt.Sprint("race-", i)}, sso.MaxPendingRequests)
		}()
	}
	wg.Wait()
	if count() != sso.MaxPendingRequests {
		t.Fatalf("%d requests after the race", n)
	}
	e.exec(t, `UPDATE sso_access_requests SET last_seen_at = NOW() - INTERVAL '31 days' WHERE provider_id = $1 AND id <> $2`, e.prov.ID, r.ID)
	e.is(newSub(), "late@example.com")
	e.want(t, "expired ones made room", "sso_request_pending")
	if err := e.store.SweepRequests(e.ctx); err != nil || count() != 2 {
		t.Fatalf("%d left, %v", n, err)
	}
	if err := e.svc.DeleteAccessRequest(e.ctx, e.admin(t), r.ID); err != nil || count() != 1 {
		t.Fatalf("%d left, %v", n, err)
	}
	if err := e.svc.DeleteProvider(e.ctx, e.admin(t), e.prov.ID); err != nil || count() != 0 {
		t.Fatalf("requests outlived the provider: %d %v", n, err)
	}
}

// TestSSO_RequestDecisionRaces: approve, link and block by several admins
// and the person signing in, all at once: one outcome, one account.
func TestSSO_RequestDecisionRaces(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", generic())
	a, b := e.admin(t), e.admin(t)
	u := e.localUser(t, "")
	for i := range 12 {
		e.rules(t, "ask")
		sub, r := e.pending(t, fmt.Sprintf("p%d@%s", i, d))
		withRule := i%2 == 0
		if withRule {
			e.rules(t, "ask", sso.DomainRuleInput{Domain: d, Action: "create"})
		}
		in, _ := e.attempt(t)
		var wg sync.WaitGroup
		var mu sync.Mutex
		okApprove, okLink, okBlock := 0, 0, 0
		var loc string
		run := func(f func() error, n *int) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				err := f()
				var se *sso.Error
				if err != nil && !errors.As(err, &se) && !errors.Is(err, domain.ErrNotFound) {
					t.Errorf("unexpected: %v", err)
				}
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					*n++
				}
			}()
		}
		for _, who := range []sso.Actor{a, b} {
			run(func() error { _, err := e.svc.ApproveAccessRequest(e.ctx, who, r.ID, "", nil); return err }, &okApprove)
		}
		run(func() error { _, err := e.svc.LinkAccessRequest(e.ctx, a, r.ID, u.ID); return err }, &okLink)
		if i%3 == 0 {
			run(func() error { return e.svc.BlockAccessRequest(e.ctx, b, r.ID, true) }, &okBlock)
		}
		signed := 0
		run(func() error {
			l, err := e.svc.Callback(e.ctx, e.prov.ID, in)
			mu.Lock()
			loc = l
			mu.Unlock()
			return err
		}, &signed)
		wg.Wait()
		if okApprove > 1 || signed != 1 {
			t.Fatalf("round %d: %d approvals, %d sign-ins", i, okApprove, signed)
		}
		if okApprove == 1 && okLink == 1 {
			t.Fatalf("round %d: approved and linked", i)
		}
		var identities, requests, blocked int
		if err := e.pool.QueryRow(e.ctx, `SELECT (SELECT count(*) FROM external_identities WHERE subject = $1),
		  (SELECT count(*) FROM sso_access_requests WHERE subject = $1), (SELECT count(*) FROM sso_access_requests WHERE subject = $1 AND state = 'blocked')`, sub).
			Scan(&identities, &requests, &blocked); err != nil {
			t.Fatal(err)
		}
		holder, confirmed := e.holder(t, sub)
		switch {
		case identities > 1:
			t.Fatalf("round %d: %d identities", i, identities)
		case blocked == 1 && identities != 0:
			t.Fatalf("round %d: blocked and somebody's", i)
		case confirmed && (requests != 0 || holder == u.ID):
			t.Fatalf("round %d: confirmed with %d requests, holder is the linked user: %v", i, requests, holder == u.ID)
		case strings.Contains(loc, "#sso=") && !confirmed:
			t.Fatalf("round %d: signed in without an account", i)
		}
		// Make room for the next round's link.
		e.exec(t, `DELETE FROM external_identities WHERE user_id = $1`, u.ID)
		e.exec(t, `DELETE FROM sso_access_requests WHERE subject = $1`, sub)
	}
}

// TestSSO_DecisionRechecksProvider: a provider disabled after the page
// was read lets nobody in; blocking still works.
func TestSSO_DecisionRechecksProvider(t *testing.T) {
	e := newSSOEnv(t, "oidc", generic())
	a := e.admin(t)
	_, r := e.pending(t, "ana@"+uniqueDomain())
	e.exec(t, `UPDATE identity_providers SET enabled = FALSE WHERE id = $1`, e.prov.ID)
	_, err := e.svc.ApproveAccessRequest(e.ctx, a, r.ID, "", nil)
	e.code(t, err, "provider_disabled")
	_, err = e.svc.LinkAccessRequest(e.ctx, a, r.ID, e.localUser(t, "").ID)
	e.code(t, err, "provider_disabled")
	if err := e.svc.BlockAccessRequest(e.ctx, a, r.ID, true); err != nil {
		t.Fatal(err)
	}
}

// TestSSO_RulesStored: order, ids and groups round trip; a deleted group
// leaves its rules; an unknown one is refused; other edits keep them.
func TestSSO_RulesStored(t *testing.T) {
	e := newSSOEnv(t, "oidc", generic())
	g, gone := e.group(t), e.group(t)
	e.rules(t, "block", sso.DomainRuleInput{Domain: "z.example", Action: "create", GroupIDs: []uuid.UUID{g, gone, g}},
		sso.DomainRuleInput{Domain: "a.example", Action: "block"})
	get := func() sso.ProviderView {
		p, err := e.svc.GetProviderView(e.ctx, e.prov.ID)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := get()
	if p.Rules.Unmatched != "block" || len(p.Rules.Items) != 2 || p.Rules.Items[0].Domain != "z.example" || len(p.Rules.Items[0].GroupIDs) != 2 || p.Rules.Items[1].GroupIDs == nil {
		t.Fatalf("%+v", p.Rules)
	}
	e.exec(t, `DELETE FROM groups WHERE id = $1`, gone)
	e.update(t, sso.ProviderInput{DisplayName: ptr("Other")})
	q := get()
	if len(q.Rules.Items) != 2 || len(q.Rules.Items[0].GroupIDs) != 1 || q.Rules.Items[0].GroupIDs[0] != g || q.Rules.Items[0].ID != p.Rules.Items[0].ID {
		t.Fatalf("%+v", q.Rules)
	}
	// Swap: ids follow, nothing collides.
	x, y := q.Rules.Items[0], q.Rules.Items[1]
	e.rules(t, "", sso.DomainRuleInput{ID: &y.ID, Domain: y.Domain, Action: "ask"}, sso.DomainRuleInput{ID: &x.ID, Domain: x.Domain, Action: "create"})
	if q = get(); q.Rules.Items[0].ID != y.ID || q.Rules.Items[1].ID != x.ID || q.Rules.Unmatched != "ask" {
		t.Fatalf("%+v", q.Rules)
	}
	items := []sso.DomainRuleInput{{Domain: "z.example", Action: "create", GroupIDs: []uuid.UUID{uuid.New()}}}
	_, err := e.svc.UpdateProvider(e.ctx, sso.Actor{}, e.prov.ID, sso.ProviderInput{Rules: &sso.RulesInput{Items: &items}})
	e.code(t, err, "unknown_group")
	if len(get().Rules.Items) != 2 {
		t.Fatal("a refused save changed the rules")
	}
	var audits int
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM audit_log WHERE action = 'idp.update' AND payload->>'provider' = $1 AND payload ? 'rules_added'`, e.prov.Slug).Scan(&audits)
	if audits != 2 {
		t.Fatalf("%d audit rows name the rules", audits)
	}
}

// TestSSO_RequestPages: the cursor loses and repeats nobody, the search
// is literal, and names already taken are not suggested.
func TestSSO_RequestPages(t *testing.T) {
	e := newSSOEnv(t, "oidc", generic())
	u := e.localUser(t, "")
	e.exec(t, `INSERT INTO sso_access_requests (provider_id, issuer, subject, email, suggested_username, last_seen_at)
	  SELECT $1, 'i', $2 || n, n || '%@x', $3, NOW() FROM generate_series(1, 5) n`, e.prov.ID, uuid.NewString(), u.Username)
	f := sso.RequestFilter{State: "pending", ProviderID: &e.prov.ID, Limit: 2}
	seen := map[uuid.UUID]bool{}
	for {
		p, err := e.svc.ListAccessRequests(e.ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range p.Items {
			if seen[r.ID] || r.SuggestedUsername == u.Username || r.SuggestedUsername == "" {
				t.Fatalf("%+v", r)
			}
			seen[r.ID] = true
			f.Before, f.BeforeID = &r.LastSeenAt, r.ID
		}
		if !p.More {
			break
		}
	}
	if len(seen) != 5 {
		t.Fatalf("%d of 5", len(seen))
	}
	for q, n := range map[string]int{"3%": 1, "%": 5, "_": 0, "zzz": 0} {
		p, err := e.svc.ListAccessRequests(e.ctx, sso.RequestFilter{State: "pending", ProviderID: &e.prov.ID, Limit: 9, Query: q})
		if err != nil || len(p.Items) != n {
			t.Errorf("%q: %d %v", q, len(p.Items), err)
		}
	}
}

// toldUsers records what the user's open apps are told.
type toldUsers struct{ calls []string }

func (l *toldUsers) UserSessionsEnded(user uuid.UUID, reason string) {
	l.calls = append(l.calls, fmt.Sprintf("ended %s %s", user, reason))
}

func (l *toldUsers) UserNotice(users []uuid.UUID, reason string, fields map[string]any) {
	l.calls = append(l.calls, fmt.Sprintf("%s %s %v", reason, users[0], fields))
}

func TestSSO_PublicProvidersHaveIcon(t *testing.T) {
	e := newSSOEnv(t, "github", sso.Config{DefaultOrgRole: "member"})
	ps, err := e.svc.EnabledProviders(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(ps)
	if !strings.Contains(string(b), `"icon":"github"`) || strings.Contains(string(b), "rules") {
		t.Fatalf("%s", b)
	}
}

// TestSSO_GitHubRequest: GitHub's primary address is the evidence.
func TestSSO_GitHubRequest(t *testing.T) {
	e := newSSOEnv(t, "github", sso.Config{DefaultOrgRole: "member"})
	e.idp.GitHub = ssotest.GitHubUser{ID: time.Now().UnixNano() % 1e9, Login: "octo", Name: "Octo", Email: "octo@example.com", Verified: true}
	e.want(t, "github", "sso_request_pending")
	if r := e.one(t, "pending"); !r.EmailVerified || r.Domain != "example.com" || r.Provider.Icon != "github" {
		t.Fatalf("%+v", r)
	}
}

// TestSSO_BlockSurvivesALink: a block outlives a link, its removal and a
// refused pre-link; the account linked meanwhile signs in (§10.1 step 1).
func TestSSO_BlockSurvivesALink(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", generic())
	a, u := e.admin(t), e.localUser(t, "")
	sub, r := e.pending(t, "ana@"+d)
	if err := e.svc.BlockAccessRequest(e.ctx, a, r.ID, true); err != nil {
		t.Fatal(err)
	}
	e.rules(t, "ask", sso.DomainRuleInput{Domain: d, Action: "create"})
	iid, err := e.svc.Prelink(e.ctx, a, u.ID, e.prov.ID, sub)
	if err != nil {
		t.Fatal(err)
	}
	// Only the identity is kept (LGPD: the account knows the rest).
	if row, err := e.store.GetRequest(e.ctx, r.ID); err != nil || row.State != "blocked" || row.Subject != sub || row.Issuer != e.idp.Issuer() ||
		row.Email != "" || row.EmailVerified || row.Domain != "" || row.Name != "" || row.SuggestedUsername != "" {
		t.Fatalf("%+v %v", row, err)
	}
	if err := e.store.DeleteIdentity(e.ctx, u.ID, iid); err != nil {
		t.Fatal(err)
	}
	e.want(t, "pre-link refused", "sso_not_provisioned")
	if iid, err = e.svc.Prelink(e.ctx, a, u.ID, e.prov.ID, sub); err != nil {
		t.Fatal(err)
	}
	if err := e.store.ConfirmIdentity(e.ctx, u.ID, iid); err != nil {
		t.Fatal(err)
	}
	if s := e.session(t); s.UserID != u.ID {
		t.Fatal("somebody else")
	}
	e.one(t, "blocked")
	if err := e.store.DeleteIdentity(e.ctx, u.ID, iid); err != nil {
		t.Fatal(err)
	}
	e.want(t, "unlinked", "sso_not_provisioned")
	if h, _ := e.holder(t, sub); h != uuid.Nil {
		t.Fatal("a blocked identity got an account")
	}
	// Unblocked while linked: there is nothing left to ask.
	if _, err := e.svc.Prelink(e.ctx, a, u.ID, e.prov.ID, sub); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.BlockAccessRequest(e.ctx, a, r.ID, false); err != nil {
		t.Fatal(err)
	}
	e.none(t, "unblock of a linked identity")
}

// TestSSO_BlockedKeepsItsProvider: a second provider with the same issuer
// neither takes the block over nor lifts it; a pending request moves.
func TestSSO_BlockedKeepsItsProvider(t *testing.T) {
	e := newSSOEnv(t, "oidc", generic())
	other := uuid.New()
	e.exec(t, `INSERT INTO identity_providers (id, slug, display_name, kind, issuer, client_id)
	  SELECT $1, 'twin-' || slug, display_name, kind, issuer, client_id FROM identity_providers WHERE id = $2`, other, e.prov.ID)
	t.Cleanup(func() {
		_, _ = e.pool.Exec(context.Background(), `DELETE FROM identity_providers WHERE id = $1`, other)
	})
	for _, blocked := range []bool{false, true} {
		sub, r := e.pending(t, "ana@"+uniqueDomain())
		want, outcome := other, sso.RequestRecorded
		if blocked {
			want, outcome = e.prov.ID, sso.RequestIsBlocked
			if err := e.svc.BlockAccessRequest(e.ctx, e.admin(t), r.ID, true); err != nil {
				t.Fatal(err)
			}
		}
		got, err := e.store.RecordRequest(e.ctx, sso.AccessRequest{ProviderID: other, Issuer: e.idp.Issuer(), Subject: sub}, 500)
		if err != nil || got != outcome {
			t.Fatalf("%v %v", got, err)
		}
		if row, err := e.store.GetRequest(e.ctx, r.ID); err != nil || row.ProviderID != want {
			t.Fatalf("blocked=%v: provider %v, want %v (%v)", blocked, row.ProviderID, want, err)
		}
	}
}

// TestSSO_CreateNeedsTheProviderAsRead: settings changed, or the provider
// disabled, between the decision and the account.
func TestSSO_CreateNeedsTheProviderAsRead(t *testing.T) {
	e := newSSOEnv(t, "oidc", generic())
	p, err := e.store.GetProvider(e.ctx, e.prov.ID)
	if err != nil {
		t.Fatal(err)
	}
	create := func(at time.Time) error {
		now := time.Now()
		_, err := e.store.CreateJITUser(e.ctx, sso.NewUser{Username: "u" + uuid.NewString()[:10], PasswordHash: "x", ProviderUpdatedAt: at},
			sso.IdentityRow{ProviderID: p.ID, Issuer: p.Issuer, Subject: newSub(), ConfirmedAt: &now}, domain.Consent{TosVersion: "1", PrivacyVersion: "1"})
		return err
	}
	if err := create(p.UpdatedAt); err != nil {
		t.Fatal(err)
	}
	e.rules(t, "block")
	if err := create(p.UpdatedAt); !errors.Is(err, sso.ErrProviderChanged) {
		t.Fatalf("changed: %v", err)
	}
	e.exec(t, `UPDATE identity_providers SET enabled = FALSE, updated_at = $2 WHERE id = $1`, p.ID, p.UpdatedAt)
	if err := create(p.UpdatedAt); !errors.Is(err, sso.ErrProviderChanged) {
		t.Fatalf("disabled: %v", err)
	}
}

// TestSSO_LinkingDoesNotFillTheQueue: only requests nobody decided count.
func TestSSO_LinkingDoesNotFillTheQueue(t *testing.T) {
	e := newSSOEnv(t, "oidc", generic())
	_, r := e.pending(t, "ana@example.com")
	if _, err := e.svc.LinkAccessRequest(e.ctx, e.admin(t), r.ID, e.localUser(t, "").ID); err != nil {
		t.Fatal(err)
	}
	for i, want := range []sso.RequestOutcome{sso.RequestRecorded, sso.RequestQueueFull} {
		got, err := e.store.RecordRequest(e.ctx, sso.AccessRequest{ProviderID: e.prov.ID, Issuer: e.idp.Issuer(), Subject: newSub()}, 1)
		if err != nil || got != want {
			t.Fatalf("%d: %v %v", i, got, err)
		}
	}
}

// TestSSO_RulesAgainstGroupDeletion: saving rules while their groups are
// deleted never deadlocks nor leaves a rule with a group that is gone.
func TestSSO_RulesAgainstGroupDeletion(t *testing.T) {
	e := newSSOEnv(t, "oidc", generic())
	for range 15 {
		g, h := e.group(t), e.group(t)
		var wg sync.WaitGroup
		save := func(ids ...uuid.UUID) {
			defer wg.Done()
			items := []sso.DomainRuleInput{{Domain: "example.com", Action: "create", GroupIDs: ids}}
			_, err := e.svc.UpdateProvider(e.ctx, sso.Actor{}, e.prov.ID, sso.ProviderInput{Rules: &sso.RulesInput{Items: &items}})
			var ce *domain.CodedError
			if err != nil && (!errors.As(err, &ce) || ce.Code != "unknown_group") {
				t.Errorf("save: %v", err)
			}
		}
		wg.Add(3)
		go save(g, h)
		go save(h, g)
		go func() {
			defer wg.Done()
			for _, id := range []uuid.UUID{h, g} {
				if _, err := e.pool.Exec(e.ctx, `DELETE FROM groups WHERE id = $1`, id); err != nil {
					t.Errorf("delete: %v", err)
				}
			}
		}()
		wg.Wait()
		p, err := e.store.GetProvider(e.ctx, e.prov.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range p.Rules {
			if len(r.GroupIDs) != 0 {
				t.Fatalf("a deleted group stayed: %+v", r)
			}
		}
	}
}

// TestSSO_GoogleIssuerWithRulesNeedsVendor: under another vendor the
// rules would not ask for hd.
func TestSSO_GoogleIssuerWithRulesNeedsVendor(t *testing.T) {
	e := newSSOEnv(t, "oidc", generic())
	items := []sso.DomainRuleInput{{Domain: "example.com", Action: "create"}}
	for _, issuer := range []string{"https://accounts.google.com", "https://accounts.google.com/"} {
		for _, c := range []struct {
			vendor string
			rules  *sso.RulesInput
			ok     bool
		}{{"generic", &sso.RulesInput{Items: &items}, false}, {"generic", nil, true}, {"google", &sso.RulesInput{Items: &items}, true}} {
			slug, kind, cfg := "g"+uuid.NewString()[:8], "oidc", sso.Config{Vendor: c.vendor, DefaultOrgRole: "member"}
			p, err := e.svc.CreateProvider(e.ctx, sso.Actor{}, sso.ProviderInput{Slug: &slug, DisplayName: ptr("G"), Kind: &kind, Issuer: &issuer, ClientID: ptr("c"), Config: &cfg, Rules: c.rules})
			if err == nil {
				t.Cleanup(func() { _, _ = e.pool.Exec(context.Background(), `DELETE FROM identity_providers WHERE id = $1`, p.ID) })
			}
			var se *sso.Error
			if c.ok != (err == nil) || !c.ok && (!errors.As(err, &se) || se.Reason != "config.vendor") {
				t.Fatalf("%s %s rules=%v: %v", issuer, c.vendor, c.rules != nil, err)
			}
		}
	}
}

// Nobody's address is shown to the other people of the server: not in the
// username, nor in the name when the provider sends the address there. Also for
// a request that an earlier server stored with a name made of the address.
func TestSSO_AddressIsNotShown(t *testing.T) {
	admin := func(e *ssoEnv) sso.Actor { id := e.localUser(t, "").ID; return sso.Actor{UserID: &id, IsSession: true} }
	hidden := func(t *testing.T, e *ssoEnv, id uuid.UUID, want string) {
		t.Helper()
		u, err := e.users.GetByID(e.ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(u.Username, want) || strings.Contains(u.Username, "example") || u.DisplayName != want {
			t.Errorf("username %q, name %q, want %q", u.Username, u.DisplayName, want)
		}
	}
	t.Run("provisioned", func(t *testing.T) {
		cfg := generic()
		cfg.JIT, cfg.AllowedEmailDomains = true, []string{"example.com"}
		e := newSSOEnv(t, "oidc", cfg)
		local := "p" + uuid.NewString()[:8]
		e.is(newSub(), local+"@example.com")
		e.idp.Claims["preferred_username"], e.idp.Claims["name"] = local+"@example.com", local+"@example.com"
		hidden(t, e, e.session(t).UserID, local)
	})
	t.Run("requested", func(t *testing.T) {
		e := newSSOEnv(t, "oidc", generic())
		local := "r" + uuid.NewString()[:8]
		e.is(newSub(), local+"@example.com")
		e.idp.Claims["preferred_username"], e.idp.Claims["name"] = local+"@example.com", local+"@example.com"
		e.want(t, "first try", "sso_request_pending")
		r := e.one(t, "pending")
		if r.SuggestedUsername != local || r.Name != local {
			t.Errorf("%+v", r)
		}
		u, err := e.svc.ApproveAccessRequest(e.ctx, admin(e), r.ID, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		hidden(t, e, u.ID, local)
	})
	t.Run("stored by an earlier server", func(t *testing.T) {
		e := newSSOEnv(t, "oidc", generic())
		local := "s" + uuid.NewString()[:8]
		e.exec(t, `INSERT INTO sso_access_requests (provider_id, issuer, subject, email, name, suggested_username, last_seen_at)
		  VALUES ($1, 'i', $2, $3, $3, $4, NOW())`, e.prov.ID, uuid.NewString(), local+"@example.com", local+"-example.com")
		r := e.one(t, "pending")
		if r.SuggestedUsername != local || r.Name != local {
			t.Errorf("%+v", r)
		}
		u, err := e.svc.ApproveAccessRequest(e.ctx, admin(e), r.ID, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		hidden(t, e, u.ID, local)
	})
}

// racedStore runs before ahead of every new sign-in account.
type racedStore struct {
	*SSOStore
	before func(username string)
}

func (s racedStore) CreateJITUser(ctx context.Context, nu sso.NewUser, id sso.IdentityRow, c domain.Consent) (domain.User, error) {
	s.before(nu.Username)
	return s.SSOStore.CreateJITUser(ctx, nu, id, c)
}

// People whose addresses begin alike sign in at the same moment, or are let in
// together: each gets an account, and a name of their own.
func TestSSO_SameNameAtOnce(t *testing.T) {
	const people = 4
	atOnce := func(t *testing.T, do func(i int) error) {
		t.Helper()
		errs := make(chan error, people)
		start := make(chan struct{})
		for i := range people {
			go func() { <-start; errs <- do(i) }()
		}
		close(start)
		for range people {
			if err := <-errs; err != nil {
				t.Error(err)
			}
		}
	}
	names := func(t *testing.T, e *ssoEnv, local string) {
		t.Helper()
		var got []string
		if err := e.pool.QueryRow(e.ctx, `SELECT array_agg(u.username ORDER BY u.username) FROM users u JOIN external_identities i ON i.user_id = u.id WHERE i.provider_id = $1`, e.prov.ID).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if want := []string{local, local + "-2", local + "-3", local + "-4"}; !reflect.DeepEqual(got, want) {
			t.Errorf("names %q, want %q", got, want)
		}
	}
	t.Run("sign-in", func(t *testing.T) {
		cfg := generic()
		cfg.JIT, cfg.AllowedEmailDomains = true, []string{"example.com"}
		e := newSSOEnv(t, "oidc", cfg)
		local := "t" + uuid.NewString()[:8]
		p, err := e.store.GetProvider(e.ctx, e.prov.ID)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		// Between finding a free name and taking it, somebody else signs in.
		others := 0
		e.serviceOn(racedStore{SSOStore: e.store, before: func(name string) {
			if others++; others < people {
				if _, err := e.store.CreateJITUser(e.ctx, sso.NewUser{Username: name, PasswordHash: "x", ProviderUpdatedAt: p.UpdatedAt},
					sso.IdentityRow{ProviderID: p.ID, Issuer: e.idp.Issuer(), Subject: newSub(), ConfirmedAt: &now}, domain.Consent{TosVersion: "1", PrivacyVersion: "1"}); err != nil {
					t.Error(err)
				}
			}
		}})
		e.is(newSub(), local+"@example.com")
		e.session(t)
		names(t, e, local)
	})
	t.Run("approved", func(t *testing.T) {
		e := newSSOEnv(t, "oidc", generic())
		local := "a" + uuid.NewString()[:8]
		for range people {
			e.is(newSub(), local+"@example.com")
			e.want(t, "first try", "sso_request_pending")
		}
		actor, all := e.admin(t), e.list(t, "pending").Items
		atOnce(t, func(i int) error {
			_, err := e.svc.ApproveAccessRequest(e.ctx, actor, all[i].ID, "", nil)
			return err
		})
		names(t, e, local)
	})
}

// The numbered names are all taken: the person still gets in.
func TestSSO_NumberedNamesAllTaken(t *testing.T) {
	cfg := generic()
	cfg.JIT, cfg.AllowedEmailDomains = true, []string{"example.com"}
	e := newSSOEnv(t, "oidc", cfg)
	local := "a-long-first-name-" + uuid.NewString()[:8] // 26 bytes
	e.exec(t, `INSERT INTO users (username, password_hash) SELECT $1 || CASE WHEN n = 1 THEN '' ELSE '-' || n END, 'x' FROM generate_series(1, 50) n`, local)
	t.Cleanup(func() { _, _ = e.pool.Exec(e.ctx, `DELETE FROM users WHERE username LIKE $1 || '%'`, local) })
	e.is(newSub(), local+"@example.com")
	u, err := e.users.GetByID(e.ctx, e.session(t).UserID)
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^a-long-first-name-[0-9a-f]+-[0-9a-f]{8}$`).MatchString(u.Username) || len(u.Username) > sso.MaxUsername {
		t.Errorf("username %q", u.Username)
	}
}
