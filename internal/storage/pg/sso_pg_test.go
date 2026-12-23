package pg

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/sso"
	"github.com/ViniZap4/lumi-server/internal/sso/ssotest"
)

// ssoEnv is one fake IdP, one provider and the services around it, on
// the test database (docs/SPEC-ENTERPRISE.md §9.9).
type ssoEnv struct {
	ctx     context.Context
	pool    *pgxpool.Pool
	store   *SSOStore
	auth    *auth.Service
	svc     *sso.Service
	idp     *ssotest.FakeIdP
	logs    *bytes.Buffer
	prov    sso.ProviderView
	users   *UserStore
	secrets *sso.Secrets
	opts    sso.Options
}

func ssoPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("LUMI_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LUMI_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	if err := Migrate(ctx, dsn, "../../../migrations"); err != nil {
		t.Fatal(err)
	}
	pool, err := New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func newSSOEnv(t *testing.T, kind string, cfg sso.Config) *ssoEnv {
	t.Helper()
	pool := ssoPool(t)
	ctx := context.Background()
	idp := ssotest.New()
	t.Cleanup(idp.Close)
	idp.Sub = "sub-" + uuid.NewString()
	logs := &bytes.Buffer{}
	log := zerolog.New(logs)
	users := NewUserStore(pool)
	authSvc, err := auth.NewService(authUsers{users}, NewSessionStore(pool), NewConsentStore(pool), NewAuditStore(pool), auth.Config{Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	authSvc.SetDeviceLinkStore(NewDeviceLinkStore(pool))
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	secrets, _ := sso.NewSecrets(k, nil)
	store := NewSSOStore(pool)
	opts := sso.Options{
		PublicBaseURL: "https://lumi-api.example", AllowedOrigins: []string{"https://lumi.example"},
		Net:     sso.NetPolicy{AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, RootCAs: idp.Pool()},
		Secrets: secrets, Logger: log, GraphBaseURL: idp.GraphBase(),
	}
	svc := sso.NewService(store, authSvc, NewAuditStore(pool), opts)
	authSvc.SetPasswordPolicy(svc.PasswordLogin)
	issuer := idp.Issuer()
	if kind == "github" {
		issuer = idp.GitHubBase()
	}
	slug := "p" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	secret := idp.Secret
	p, err := svc.CreateProvider(ctx, sso.Actor{IP: "203.0.113.5"}, sso.ProviderInput{
		Slug: &slug, DisplayName: ptr("Acme"), Kind: &kind, Issuer: &issuer, ClientID: &idp.ClientID,
		ClientSecret: &secret, Config: &cfg, Enabled: ptrB(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM users WHERE id IN (SELECT user_id FROM external_identities WHERE provider_id = $1) AND NOT server_admin`, p.ID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM users WHERE id IN (SELECT user_id FROM external_identities WHERE provider_id = $1)`, p.ID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM identity_providers WHERE id = $1`, p.ID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM server_settings`)
	})
	return &ssoEnv{ctx: ctx, pool: pool, store: store, auth: authSvc, svc: svc, idp: idp, logs: logs, prov: p, users: users, secrets: secrets, opts: opts}
}

// serviceOn puts the service on another store.
func (e *ssoEnv) serviceOn(store sso.Store) {
	e.svc = sso.NewService(store, e.auth, NewAuditStore(e.pool), e.opts)
}

func ptr(s string) *string { return &s }
func ptrB(b bool) *bool    { return &b }

func verifierPair() (string, string) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	v := base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(v))
	return v, base64.RawURLEncoding.EncodeToString(sum[:])
}

// attempt starts a sign-in, plays the IdP and returns the callback
// input (not yet sent) plus the app's verifier.
func (e *ssoEnv) attempt(t *testing.T) (sso.CallbackInput, string) {
	t.Helper()
	v, ch := verifierPair()
	res, err := e.svc.Start(e.ctx, e.prov.ID, sso.StartInput{Client: "web", Challenge: ch, ReturnTo: "https://lumi.example/"})
	if err != nil {
		t.Fatal(err)
	}
	cb, err := e.idp.Authorize(res.Location)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(cb)
	return sso.CallbackInput{Code: u.Query().Get("code"), State: u.Query().Get("state"), Binding: res.Binding}, v
}

// login runs a whole sign-in and returns the fragment and the verifier.
func (e *ssoEnv) login(t *testing.T) (url.Values, string) {
	t.Helper()
	in, v := e.attempt(t)
	loc, err := e.svc.Callback(e.ctx, e.prov.ID, in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(loc, "https://lumi.example/#") {
		t.Fatalf("callback location %q", loc)
	}
	frag, _ := url.ParseQuery(loc[strings.Index(loc, "#")+1:])
	return frag, v
}

func (e *ssoEnv) session(t *testing.T) domain.Session {
	t.Helper()
	frag, v := e.login(t)
	if frag.Get("sso") == "" {
		t.Fatalf("no handoff: %v", frag)
	}
	s, err := e.auth.RedeemDeviceLinkAs(e.ctx, frag.Get("sso"), v, "browser", "web", "", "")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (e *ssoEnv) group(t *testing.T) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	slug := "g" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	if err := e.pool.QueryRow(e.ctx, `INSERT INTO groups (slug, name, depth) VALUES ($1, $1, 1) RETURNING id`, slug).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.pool.Exec(context.Background(), `DELETE FROM groups WHERE id = $1`, id) })
	return id
}

func (e *ssoEnv) mapping(t *testing.T, value string, g uuid.UUID) {
	t.Helper()
	if _, err := e.svc.CreateMapping(e.ctx, sso.Actor{}, e.prov.ID, sso.MappingInput{Value: value, GroupID: g}); err != nil {
		t.Fatal(err)
	}
}

func (e *ssoEnv) memberRow(t *testing.T, g, u uuid.UUID) (role string, manual bool, idp *uuid.UUID, ok bool) {
	err := e.pool.QueryRow(e.ctx, `SELECT role, manual, idp_provider_id FROM group_members WHERE group_id = $1 AND user_id = $2`, g, u).Scan(&role, &manual, &idp)
	return role, manual, idp, err == nil
}

func (e *ssoEnv) localUser(t *testing.T, email string) domain.User {
	t.Helper()
	hash, _ := e.auth.HashPassword("correct-horse-9")
	u, err := e.users.CreateUser(e.ctx, CreateUserInput{Username: "u" + strings.ReplaceAll(uuid.NewString()[:10], "-", ""), PasswordHash: hash})
	if err != nil {
		t.Fatal(err)
	}
	if email != "" {
		if _, err := e.pool.Exec(e.ctx, `UPDATE users SET email = $2, email_verified_at = NOW() WHERE id = $1`, u.ID, email); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = e.pool.Exec(context.Background(), `DELETE FROM users WHERE id = $1`, u.ID) })
	return u
}

func uniqueDomain() string {
	return "d" + strings.ReplaceAll(uuid.NewString()[:8], "-", "") + ".example"
}

func entraCfg(domain string) sso.Config {
	return sso.Config{Vendor: "entra", JIT: true, AllowedEmailDomains: []string{domain}, DefaultOrgRole: "member"}
}

// TestSSO_AcceptanceFakeIdP is the E2 acceptance (§19): with a fake
// Entra-like IdP a new user signs in, gets an account and the mapped
// groups; a changed group claim updates memberships on the next login.
func TestSSO_AcceptanceFakeIdP(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", entraCfg(d))
	eng, ops := e.group(t), e.group(t)
	e.mapping(t, "oid-eng", eng)
	e.mapping(t, "oid-ops", ops)
	e.idp.Claims = map[string]any{"email": "Maria.Souza@" + d, "xms_edov": true, "name": "Maria Souza",
		"preferred_username": "maria.souza@" + d, "groups": []any{"oid-eng", "oid-unmapped"}}
	s := e.session(t)
	if s.AuthMethod != "sso:"+e.prov.Slug || s.RootAuthMethod != s.AuthMethod || s.RootExpiresAt == nil {
		t.Fatalf("lineage: %+v", s)
	}
	if s.ExpiresAt.After(time.Now().Add(7*24*time.Hour + time.Minute)) {
		t.Fatalf("sso session longer than sso_session_ttl: %v", s.ExpiresAt)
	}
	u, err := e.users.GetByID(e.ctx, s.UserID)
	if err != nil || !regexp.MustCompile(`^maria\.souza(-\d+)?$`).MatchString(u.Username) || u.ServerAdmin {
		t.Fatalf("user: %+v %v", u, err)
	}
	var email string
	var pwSet bool
	_ = e.pool.QueryRow(e.ctx, `SELECT COALESCE(email, ''), password_set FROM users WHERE id = $1`, u.ID).Scan(&email, &pwSet)
	if !strings.EqualFold(email, "maria.souza@"+d) || pwSet {
		t.Fatalf("email %q password_set %v", email, pwSet)
	}
	if role, manual, idp, ok := e.memberRow(t, eng, u.ID); !ok || role != "member" || manual || idp == nil || *idp != e.prov.ID {
		t.Fatalf("eng row: %v %v %v %v", role, manual, idp, ok)
	}
	if _, _, _, ok := e.memberRow(t, ops, u.ID); ok {
		t.Fatal("ops row without the claim")
	}
	// The claim changes: eng goes, ops comes; the username stays.
	e.idp.Claims["groups"] = []any{"oid-ops"}
	s2 := e.session(t)
	if s2.UserID != u.ID {
		t.Fatal("second login made another account")
	}
	if _, _, _, ok := e.memberRow(t, eng, u.ID); ok {
		t.Fatal("eng row kept after the claim left")
	}
	if _, _, _, ok := e.memberRow(t, ops, u.ID); !ok {
		t.Fatal("ops row missing")
	}
}

// TestGroups_IdPMappingOnlyMemberRole and TestSSO_ClaimsNeverGrantServerAdmin
// (T2): claims never make anyone server_admin, org owner/admin or a
// group manager; a manual owner row keeps its role and only gains the mark.
func TestGroups_IdPMappingOnlyMemberRole(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", entraCfg(d))
	g := e.group(t)
	e.mapping(t, "admins", g)
	e.idp.Claims = map[string]any{"email": "a@" + d, "xms_edov": true, "groups": "admins", "roles": []any{"owner"}}
	s := e.session(t)
	if role, _, _, ok := e.memberRow(t, g, s.UserID); !ok || role != "member" {
		t.Fatalf("role %q", role)
	}
}

func TestSSO_ClaimsNeverGrantServerAdmin(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", entraCfg(d))
	e.idp.Claims = map[string]any{"email": "root@" + d, "xms_edov": true, "server_admin": true,
		"groups": []any{"server_admin", "owner"}, "preferred_username": "admin"}
	s := e.session(t)
	u, _ := e.users.GetByID(e.ctx, s.UserID)
	if u.ServerAdmin || u.Username == "admin" {
		t.Fatalf("claims granted admin: %+v", u)
	}
	var role string
	if err := e.pool.QueryRow(e.ctx, `SELECT role FROM org_members WHERE user_id = $1`, u.ID).Scan(&role); err == nil && (role == "owner" || role == "admin") {
		t.Fatalf("org role %s", role)
	}
}

// TestSSO_GroupMappingExactValue (T3): values compare byte for byte.
func TestSSO_GroupMappingExactValue(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", entraCfg(d))
	g := e.group(t)
	e.mapping(t, "/eng/backend", g)
	e.idp.Claims = map[string]any{"email": "x@" + d, "xms_edov": true, "groups": []any{"/ENG/backend", "/eng/backend ", "eng/backend"}}
	s := e.session(t)
	if _, _, _, ok := e.memberRow(t, g, s.UserID); ok {
		t.Fatal("near-match mapped")
	}
}

// TestSSO_OverageIgnoresClaimSourcesURL (T3): the URL in _claim_sources
// is never called; with mappings the login fails closed.
func TestSSO_OverageIgnoresClaimSourcesURL(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", entraCfg(d))
	e.mapping(t, "oid-eng", e.group(t))
	e.idp.Claims = map[string]any{"email": "o@" + d, "xms_edov": true,
		"_claim_names":   map[string]any{"groups": "src1"},
		"_claim_sources": map[string]any{"src1": map[string]any{"endpoint": e.idp.Issuer() + "/evil-graph"}}}
	frag, _ := e.login(t)
	if frag.Get("sso_error") != "sso_groups_unavailable" {
		t.Fatalf("fragment %v", frag)
	}
	if e.idp.Hits("/evil-graph") != 0 {
		t.Fatal("claim source URL was called")
	}
}

// TestSSO_StateSingleUse, TestSSO_StateNeedsBrowserBinding (T12).
func TestSSO_StateSingleUse(t *testing.T) {
	e := newSSOEnv(t, "oidc", entraCfg(uniqueDomain()))
	in, _ := e.attempt(t)
	if _, err := e.svc.Callback(e.ctx, e.prov.ID, in); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Callback(e.ctx, e.prov.ID, in); !errors.Is(err, sso.ErrStateInvalid) {
		t.Fatalf("replayed state: %v", err)
	}
}

func TestSSO_StateNeedsBrowserBinding(t *testing.T) {
	e := newSSOEnv(t, "oidc", entraCfg(uniqueDomain()))
	in, _ := e.attempt(t)
	in.Binding = "attacker-browser"
	if _, err := e.svc.Callback(e.ctx, e.prov.ID, in); !errors.Is(err, sso.ErrStateInvalid) {
		t.Fatalf("foreign binding: %v", err)
	}
	in2, _ := e.attempt(t)
	in2.Binding = ""
	if _, err := e.svc.Callback(e.ctx, e.prov.ID, in2); !errors.Is(err, sso.ErrStateInvalid) {
		t.Fatalf("no binding: %v", err)
	}
}

// TestSSO_NonceReplay (T12, T21): an ID token for another nonce fails.
func TestSSO_NonceReplay(t *testing.T) {
	e := newSSOEnv(t, "oidc", entraCfg(uniqueDomain()))
	e.idp.BadNonce = true
	frag, _ := e.login(t)
	if frag.Get("sso_error") != "sso_token_invalid" {
		t.Fatalf("fragment %v", frag)
	}
}

// TestSSO_HandoffNeedsVerifier (T12): the handoff code is useless
// without the app's verifier, and single use.
func TestSSO_HandoffNeedsVerifier(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", entraCfg(d))
	e.idp.Claims = map[string]any{"email": "h@" + d, "xms_edov": true}
	frag, v := e.login(t)
	other, _ := verifierPair()
	if _, err := e.auth.RedeemDeviceLinkAs(e.ctx, frag.Get("sso"), other, "", "web", "", ""); !errors.Is(err, auth.ErrInvalidLink) {
		t.Fatalf("wrong verifier: %v", err)
	}
	if _, err := e.auth.RedeemDeviceLinkAs(e.ctx, frag.Get("sso"), v, "", "web", "", ""); !errors.Is(err, auth.ErrInvalidLink) {
		t.Fatalf("spent code redeemed: %v", err)
	}
}

// TestSSO_ReturnToAllowlist (T11).
func TestSSO_ReturnToAllowlist(t *testing.T) {
	e := newSSOEnv(t, "oidc", entraCfg(uniqueDomain()))
	_, ch := verifierPair()
	for _, c := range []struct{ client, rt string }{
		{"web", "https://evil.example/"}, {"web", "https://lumi.example/x"}, {"web", "https://lumi.example"},
		{"apple", "lumi://sso/x"}, {"apple", "https://lumi.example/"}, {"tui", "https://lumi.example/"},
	} {
		_, err := e.svc.Start(e.ctx, e.prov.ID, sso.StartInput{Client: c.client, Challenge: ch, ReturnTo: c.rt})
		var se *sso.Error
		if !errors.As(err, &se) || se.Code != "return_to_invalid" {
			t.Errorf("%v: %v", c, err)
		}
	}
	if _, err := e.svc.Start(e.ctx, e.prov.ID, sso.StartInput{Client: "apple", Challenge: ch, ReturnTo: "lumi://sso"}); err != nil {
		t.Fatalf("apple: %v", err)
	}
}

// TestSSO_EmailClaimNeverLinksWithoutPassword (T1): an IdP email that
// matches a local account only offers a link; the password decides.
func TestSSO_EmailClaimNeverLinksWithoutPassword(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", sso.Config{Vendor: "generic", EmailLinking: true, AllowedEmailDomains: []string{d}})
	local := e.localUser(t, "ana@"+d)
	e.idp.Claims = map[string]any{"email": "ANA@" + d, "email_verified": true}
	frag, v := e.login(t)
	if frag.Get("sso_error") != "link_confirm_required" || frag.Get("sso_pending") == "" || frag.Get("sso") != "" {
		t.Fatalf("fragment %v", frag)
	}
	if _, err := e.store.FindIdentity(e.ctx, e.idp.Issuer(), e.idp.Sub); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal("linked before the password")
	}
	if _, err := e.svc.LinkConfirm(e.ctx, sso.LinkConfirmInput{Ticket: frag.Get("sso_pending"), Username: local.Username, Password: "wrong-password-1", Verifier: v}); err == nil {
		t.Fatal("wrong password linked")
	}
	var fails int
	_ = e.pool.QueryRow(e.ctx, `SELECT failed_logins FROM users WHERE id = $1`, local.ID).Scan(&fails)
	if fails != 1 {
		t.Fatalf("failed_logins %d", fails)
	}
	// The ticket was spent; a new offer and the right password link.
	frag, v = e.login(t)
	s, err := e.svc.LinkConfirm(e.ctx, sso.LinkConfirmInput{Ticket: frag.Get("sso_pending"), Username: local.Username, Password: "correct-horse-9", Verifier: v})
	if err != nil || s.UserID != local.ID {
		t.Fatalf("confirm: %v", err)
	}
	if s2 := e.session(t); s2.UserID != local.ID {
		t.Fatal("linked identity signs in elsewhere")
	}
}

// TestSSO_UnverifiedEmailNoOffer, TestSSO_DomainNotAllowlistedNoOffer,
// TestSSO_SameEmailDifferentSubIsNewIdentity (T1).
func TestSSO_UnverifiedEmailNoOffer(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", sso.Config{EmailLinking: true, AllowedEmailDomains: []string{d}})
	e.localUser(t, "bia@"+d)
	for _, ev := range []any{"true", false, nil} {
		e.idp.Claims = map[string]any{"email": "bia@" + d, "email_verified": ev}
		frag, _ := e.login(t)
		if frag.Get("sso_error") != "sso_request_pending" || frag.Get("sso_pending") != "" {
			t.Fatalf("email_verified=%v: %v", ev, frag)
		}
	}
}

func TestSSO_DomainNotAllowlistedNoOffer(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", sso.Config{EmailLinking: true, AllowedEmailDomains: []string{d}})
	e.localUser(t, "caio@sub."+d)
	e.idp.Claims = map[string]any{"email": "caio@sub." + d, "email_verified": true}
	frag, _ := e.login(t)
	if frag.Get("sso_error") != "sso_request_pending" || frag.Get("sso_pending") != "" {
		t.Fatalf("%v", frag)
	}
}

func TestSSO_SameEmailDifferentSubIsNewIdentity(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", entraCfg(d))
	e.idp.Claims = map[string]any{"email": "dora@" + d, "xms_edov": true}
	first := e.session(t)
	e.idp.Sub = "sub-" + uuid.NewString()
	second := e.session(t)
	if first.UserID == second.UserID {
		t.Fatal("same email, different sub reached the same account")
	}
}

// TestSSO_JITNeedsRestriction (T27).
func TestSSO_JITNeedsRestriction(t *testing.T) {
	e := newSSOEnv(t, "oidc", entraCfg(uniqueDomain()))
	_, err := e.svc.CreateProvider(e.ctx, sso.Actor{}, sso.ProviderInput{
		Slug: ptr("open" + strings.ReplaceAll(uuid.NewString()[:6], "-", "")), DisplayName: ptr("Open"), Kind: ptr("oidc"),
		Issuer: ptr("https://accounts.google.com"), ClientID: ptr("x"), Config: &sso.Config{JIT: true}})
	var se *sso.Error
	if !errors.As(err, &se) || se.Code != "jit_needs_restriction" {
		t.Fatalf("%v", err)
	}
}

// TestSSO_EntraTenantNotAllowlisted (T2).
func TestSSO_EntraTenantNotAllowlisted(t *testing.T) {
	e := newSSOEnv(t, "oidc", entraCfg(uniqueDomain()))
	_, err := e.svc.UpdateProvider(e.ctx, sso.Actor{}, e.prov.ID, sso.ProviderInput{Issuer: ptr(e.idp.Issuer() + "/{tenantid}"), Config: &sso.Config{Vendor: "entra", JIT: true, JITUnrestricted: true}})
	var se *sso.Error
	if !errors.As(err, &se) || se.Code != "tenant_not_allowed" {
		t.Fatalf("multi-tenant without allowed_tenants saved: %v", err)
	}
}

// TestSSO_JWKSRotation (T21): a new kid triggers one JWKS refresh.
func TestSSO_JWKSRotation(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", entraCfg(d))
	e.idp.Claims = map[string]any{"email": "r@" + d, "xms_edov": true}
	e.session(t)
	e.idp.Rotate("ES256")
	e.session(t)
	if e.idp.Hits("/jwks") != 2 {
		t.Fatalf("jwks fetched %d times", e.idp.Hits("/jwks"))
	}
}

// TestSSO_LockoutDoesNotBlockSSO (T19, §10.1).
func TestSSO_LockoutDoesNotBlockSSO(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", entraCfg(d))
	e.idp.Claims = map[string]any{"email": "l@" + d, "xms_edov": true}
	s := e.session(t)
	if _, err := e.pool.Exec(e.ctx, `UPDATE users SET failed_logins = 10, locked_until = NOW() + interval '10 minutes' WHERE id = $1`, s.UserID); err != nil {
		t.Fatal(err)
	}
	if s2 := e.session(t); s2.UserID != s.UserID {
		t.Fatal("locked user could not sign in by SSO")
	}
	if _, err := e.pool.Exec(e.ctx, `UPDATE users SET disabled_at = NOW() WHERE id = $1`, s.UserID); err != nil {
		t.Fatal(err)
	}
	if frag, _ := e.login(t); frag.Get("sso_error") != "sso_not_provisioned" {
		t.Fatalf("disabled: %v", frag)
	}
}

// TestSSO_DisableProviderEndsSessions, TestSSO_DisableProviderEndsDerived
// (T2, T28) and TestSessions_DerivedCappedByParent.
func TestSSO_DisableProviderEndsSessions(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", entraCfg(d))
	e.idp.Claims = map[string]any{"email": "s@" + d, "xms_edov": true}
	root := e.session(t)
	other := e.localUser(t, "")
	pw, err := e.auth.Login(e.ctx, auth.LoginInput{Username: other.Username, Password: "correct-horse-9"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.UpdateProvider(e.ctx, sso.Actor{}, e.prov.ID, sso.ProviderInput{Enabled: ptrB(false)}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.auth.Validate(e.ctx, root.Token); err == nil {
		t.Fatal("SSO session survived the provider")
	}
	if _, _, err := e.auth.Validate(e.ctx, pw.Token); err != nil {
		t.Fatalf("password session ended: %v", err)
	}
}

func TestSSO_DisableProviderEndsDerived(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", entraCfg(d))
	e.idp.Claims = map[string]any{"email": "dd@" + d, "xms_edov": true}
	root := e.session(t)
	v, ch := verifierPair()
	code, _, err := e.auth.IssueDeviceLink(e.ctx, root, ch, "tui")
	if err != nil {
		t.Fatal(err)
	}
	derived, err := e.auth.RedeemDeviceLinkAs(e.ctx, code, v, "tui", "tui", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if derived.AuthMethod != "device_link" || derived.RootAuthMethod != "sso:"+e.prov.Slug || derived.ParentRef != auth.SessionRef(root.Token) {
		t.Fatalf("derived lineage %+v", derived)
	}
	if err := e.svc.DeleteProvider(e.ctx, sso.Actor{}, e.prov.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.auth.Validate(e.ctx, derived.Token); err == nil {
		t.Fatal("derived session survived the provider")
	}
}

func TestSessions_DerivedCappedByParent(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", entraCfg(d))
	e.idp.Claims = map[string]any{"email": "cap@" + d, "xms_edov": true}
	if err := e.svc.SetPolicyCLI(e.ctx, "sso_session_ttl", "2h"); err != nil {
		t.Fatal(err)
	}
	root := e.session(t)
	if root.ExpiresAt.After(time.Now().Add(2*time.Hour + time.Minute)) {
		t.Fatalf("root expiry %v", root.ExpiresAt)
	}
	v, ch := verifierPair()
	code, _, _ := e.auth.IssueDeviceLink(e.ctx, root, ch, "tui")
	derived, err := e.auth.RedeemDeviceLinkAs(e.ctx, code, v, "tui", "tui", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if derived.ExpiresAt.After(*root.RootExpiresAt) || derived.RootExpiresAt == nil {
		t.Fatalf("derived %v outlives root %v", derived.ExpiresAt, root.RootExpiresAt)
	}
	// Sliding renewal never passes the root.
	got, _, err := e.auth.Validate(e.ctx, derived.Token)
	if err != nil || got.ExpiresAt.After(*root.RootExpiresAt) {
		t.Fatalf("renewed past root: %v %v", got.ExpiresAt, err)
	}
}

// TestSSO_SecretsAbsentFromLogsAndResponses (T13, T20).
func TestSSO_SecretsAbsentFromLogsAndResponses(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", entraCfg(d))
	e.idp.Claims = map[string]any{"email": "z@" + d, "xms_edov": true}
	in, v := e.attempt(t)
	loc, err := e.svc.Callback(e.ctx, e.prov.ID, in)
	if err != nil {
		t.Fatal(err)
	}
	frag, _ := url.ParseQuery(loc[strings.Index(loc, "#")+1:])
	_, _ = e.auth.RedeemDeviceLinkAs(e.ctx, frag.Get("sso"), v, "", "web", "", "")
	views, _ := e.svc.ListProviderViews(e.ctx)
	var audit bytes.Buffer
	rows, err := e.pool.Query(e.ctx, `SELECT action, COALESCE(payload::text, '') FROM audit_log WHERE created_at > NOW() - interval '1 minute'`)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for rows.Next() {
		var a string
		_ = rows.Scan(&a, new(string))
		n++
	}
	rows.Close()
	if n == 0 {
		t.Fatal("no audit rows")
	}
	rows, _ = e.pool.Query(e.ctx, `SELECT COALESCE(payload::text, '') FROM audit_log WHERE created_at > NOW() - interval '1 minute'`)
	for rows.Next() {
		var p string
		_ = rows.Scan(&p)
		audit.WriteString(p)
	}
	rows.Close()
	var stored bytes.Buffer
	_ = e.pool.QueryRow(e.ctx, `SELECT encode(client_secret_enc, 'escape') FROM identity_providers WHERE id = $1`, e.prov.ID).Scan(new(string))
	hay := e.logs.String() + audit.String() + stored.String()
	vb, _ := json.Marshal(views)
	if !bytes.Contains(vb, []byte(`"client_secret_set":true`)) {
		t.Fatalf("view: %s", vb)
	}
	hay += string(vb)
	for _, secret := range []string{e.idp.Secret, in.Code, in.State, in.Binding, frag.Get("sso"), e.idp.Sub} {
		if secret != "" && strings.Contains(hay, secret) {
			t.Fatalf("secret %q leaked", secret[:4])
		}
	}
	var raw []byte
	_ = e.pool.QueryRow(e.ctx, `SELECT client_secret_enc FROM identity_providers WHERE id = $1`, e.prov.ID).Scan(&raw)
	if bytes.Contains(raw, []byte(e.idp.Secret)) {
		t.Fatal("client secret stored in clear")
	}
}

// TestPolicy_PasswordLoginNeedsSSOAdminSession (T19, §12).
func TestPolicy_PasswordLoginNeedsSSOAdminSession(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", entraCfg(d))
	admin := e.localUser(t, "")
	_, _ = e.pool.Exec(e.ctx, `UPDATE users SET server_admin = TRUE WHERE id = $1`, admin.ID)
	uid := admin.ID
	var tokID uuid.UUID
	if err := e.pool.QueryRow(e.ctx, `INSERT INTO admin_tokens (name, token_hash, expires_at, kind, user_id, auth_method)
VALUES ('t', $1, NOW() + interval '1 hour', 'session', $2, 'password') RETURNING id`, randomHash(), uid).Scan(&tokID); err != nil {
		t.Fatal(err)
	}
	a := sso.Actor{UserID: &uid, AdminTokenID: tokID, IsSession: true, StepUp: true}
	_, err := e.svc.SetPolicy(e.ctx, a, "password_login", "disabled")
	var se *sso.Error
	if !errors.As(err, &se) || se.Code != "sso_admin_required" {
		t.Fatalf("password session moved the policy: %v", err)
	}
	_, _ = e.pool.Exec(e.ctx, `UPDATE admin_tokens SET auth_method = $2 WHERE id = $1`, tokID, "sso:"+e.prov.Slug)
	if _, err := e.svc.SetPolicy(e.ctx, a, "password_login", "disabled"); !errors.As(err, &se) || se.Code != "sso_admin_required" {
		t.Fatalf("no second SSO admin: %v", err)
	}
	// A second server admin with a linked identity.
	e.idp.Claims = map[string]any{"email": "admin2@" + d, "xms_edov": true}
	s2 := e.session(t)
	_, _ = e.pool.Exec(e.ctx, `UPDATE users SET server_admin = TRUE WHERE id = $1`, s2.UserID)
	if _, err := e.svc.SetPolicy(e.ctx, a, "password_login", "disabled"); err != nil {
		t.Fatalf("SSO admin session refused: %v", err)
	}
	// Password login is refused generically and never counts.
	if _, err := e.auth.Login(e.ctx, auth.LoginInput{Username: admin.Username, Password: "correct-horse-9"}); !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("login under disabled: %v", err)
	}
	var fails int
	_ = e.pool.QueryRow(e.ctx, `SELECT failed_logins FROM users WHERE id = $1`, admin.ID).Scan(&fails)
	if fails != 0 {
		t.Fatalf("policy refusal counted: %d", fails)
	}
	// The last enabled provider cannot be disabled now.
	if _, err := e.svc.UpdateProvider(e.ctx, sso.Actor{}, e.prov.ID, sso.ProviderInput{Enabled: ptrB(false)}); !errors.As(err, &se) || se.Code != "last_provider" {
		t.Fatalf("last provider disabled: %v", err)
	}
	// Break-glass on the host restores password login.
	if err := e.svc.SetPolicyCLI(e.ctx, "password_login", "enabled"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.auth.Login(e.ctx, auth.LoginInput{Username: admin.Username, Password: "correct-horse-9"}); err != nil {
		t.Fatalf("after break-glass: %v", err)
	}
}

func randomHash() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}

// TestSSO_GitHubAdapter (§9.4): numeric id subject, primary verified
// email, allowed org membership, team mapping values.
func TestSSO_GitHubAdapter(t *testing.T) {
	e := newSSOEnv(t, "github", sso.Config{JIT: true, AllowedOrgs: []string{"acme"}})
	g := e.group(t)
	e.mapping(t, "acme/backend", g)
	login := "octo-" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	e.idp.GitHub = ssotest.GitHubUser{ID: time.Now().UnixNano() % 1e9, Login: login, Name: "Octo", Email: "octo@acme.example", Verified: true,
		Orgs: map[string]string{"acme": "active"}, Teams: []string{"acme/backend", "other/x"}}
	s := e.session(t)
	u, _ := e.users.GetByID(e.ctx, s.UserID)
	if u.Username != login {
		t.Fatalf("username %q", u.Username)
	}
	if _, _, _, ok := e.memberRow(t, g, s.UserID); !ok {
		t.Fatal("team mapping missing")
	}
	// Teams that could not be read are not "no teams".
	e.idp.GitHub.NoTeams = true
	if frag, _ := e.login(t); frag.Get("sso_error") != "sso_groups_unavailable" {
		t.Fatalf("teams not read: %v", frag)
	}
	if _, _, _, ok := e.memberRow(t, g, s.UserID); !ok {
		t.Fatal("a failed read of the teams took the person out of the group")
	}
	e.idp.GitHub.NoTeams = false
	e.idp.GitHub.Orgs = map[string]string{"acme": "pending"}
	if frag, _ := e.login(t); frag.Get("sso_error") != "org_not_allowed" {
		t.Fatalf("left the org: %v", frag)
	}
}

// TestAdmin_PrelinkNeedsUserConfirm (T4, §7.4): an admin pre-link signs
// nobody in until the user confirms it, and it ends the user's sessions.
func TestAdmin_PrelinkNeedsUserConfirm(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", sso.Config{Vendor: "entra", AllowedTenants: nil})
	_ = d
	victim := e.localUser(t, "")
	pw, err := e.auth.Login(e.ctx, auth.LoginInput{Username: victim.Username, Password: "correct-horse-9"})
	if err != nil {
		t.Fatal(err)
	}
	iid, err := e.svc.Prelink(e.ctx, sso.Actor{}, victim.ID, e.prov.ID, e.idp.Sub)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.auth.Validate(e.ctx, pw.Token); err == nil {
		t.Fatal("pre-link left the user's sessions alive")
	}
	if frag, _ := e.login(t); frag.Get("sso_error") != "sso_not_provisioned" {
		t.Fatalf("pending pre-link signed in: %v", frag)
	}
	fresh, err := e.auth.Login(e.ctx, auth.LoginInput{Username: victim.Username, Password: "correct-horse-9"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ConfirmPrelink(e.ctx, fresh, false, iid, ""); err != nil {
		t.Fatal(err)
	}
	if s := e.session(t); s.UserID != victim.ID {
		t.Fatal("confirmed pre-link does not sign in")
	}
}

// TestSSO_EntraOverageUsesGraph (§9.6): an overage is resolved through
// Graph with the app's own token, never the claim source URL.
func TestSSO_EntraOverageUsesGraph(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", entraCfg(d))
	g := e.group(t)
	e.mapping(t, "oid-big", g)
	e.idp.GraphGroups = []string{"oid-x", "oid-big"}
	e.idp.Claims = map[string]any{"email": "big@" + d, "xms_edov": true, "oid": "00000000-0000-0000-0000-00000000beef",
		"_claim_names":   map[string]any{"groups": "src1"},
		"_claim_sources": map[string]any{"src1": map[string]any{"endpoint": e.idp.Issuer() + "/evil-graph"}}}
	s := e.session(t)
	if _, _, _, ok := e.memberRow(t, g, s.UserID); !ok {
		t.Fatal("overage group not mapped")
	}
	if e.idp.Hits("/evil-graph") != 0 {
		t.Fatal("claim source URL was called")
	}
}

// TestSSO_DeleteMappingKeepsOtherMappingsRows (§10.4).
func TestSSO_DeleteMappingKeepsOtherMappingsRows(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", entraCfg(d))
	g := e.group(t)
	e.mapping(t, "v1", g)
	e.mapping(t, "v2", g)
	e.idp.Claims = map[string]any{"email": "m@" + d, "xms_edov": true, "groups": []any{"v1", "v2"}}
	s := e.session(t)
	ms, _ := e.svc.ListMappings(e.ctx, e.prov.ID)
	if err := e.svc.DeleteMapping(e.ctx, sso.Actor{}, e.prov.ID, ms[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := e.memberRow(t, g, s.UserID); !ok {
		t.Fatal("row removed while another mapping targets the group")
	}
	if err := e.svc.DeleteMapping(e.ctx, sso.Actor{}, e.prov.ID, ms[1].ID); err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := e.memberRow(t, g, s.UserID); ok {
		t.Fatal("row kept after the last mapping went")
	}
}

// TestProviders_TokenCannotTakeOverLinked: whoever controls a provider's
// source of identities signs in as everyone linked through it, so an lpa_
// token may only set those up before anyone is.
func TestProviders_TokenCannotTakeOverLinked(t *testing.T) {
	base := sso.Config{Vendor: "generic", JIT: true, JITUnrestricted: true}
	e := newSSOEnv(t, "oidc", base)
	token := sso.Actor{AdminTokenID: uuid.New()}
	panel := sso.Actor{AdminTokenID: uuid.New(), IsSession: true}
	with := func(f func(*sso.Config)) *sso.Config {
		c := base
		f(&c)
		return &c
	}
	secret := e.idp.Secret
	takeovers := map[string]sso.ProviderInput{
		"issuer":             {Issuer: ptr("https://other.example")},
		"discovery_url":      {DiscoveryURL: ptr("https://other.example/d")},
		"client_id":          {ClientID: ptr("other")},
		"client_secret":      {ClientSecret: &secret},
		"vendor":             {Config: with(func(c *sso.Config) { c.Vendor = "entra" })},
		"stable_subject":     {Config: with(func(c *sso.Config) { c.StableSubject = sso.StableSubjectSub })},
		"exchange_audiences": {Config: with(func(c *sso.Config) { c.ExchangeAudiences = []string{"api"} })},
		"allow_admin_login":  {Config: with(func(c *sso.Config) { c.AllowAdminLogin = true })},
		"email_linking":      {Config: with(func(c *sso.Config) { c.EmailLinking = true })},
		"jit_unrestricted":   {Config: with(func(c *sso.Config) { c.JIT, c.JITUnrestricted = false, false })},
		"trust_idp_mfa":      {Config: with(func(c *sso.Config) { c.TrustIdPMFA = ptrB(true) })},
	}
	reset := func() {
		t.Helper()
		if _, err := e.svc.UpdateProvider(e.ctx, panel, e.prov.ID, sso.ProviderInput{
			Issuer: ptr(e.idp.Issuer()), DiscoveryURL: ptr(""), ClientID: &e.idp.ClientID, ClientSecret: &secret, Config: &base, Enabled: ptrB(true)}); err != nil {
			t.Fatal(err)
		}
	}
	for name, in := range takeovers {
		if _, err := e.svc.UpdateProvider(e.ctx, token, e.prov.ID, in); err != nil {
			t.Fatalf("%s with nobody linked: %v", name, err)
		}
		reset()
	}
	// A pending pre-link counts, like a confirmed link.
	pending := e.localUser(t, "")
	if _, err := e.svc.Prelink(e.ctx, sso.Actor{}, pending.ID, e.prov.ID, "pending-"+uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	check := func(when string) {
		t.Helper()
		before, err := e.store.GetProvider(e.ctx, e.prov.ID)
		if err != nil {
			t.Fatal(err)
		}
		for name, in := range takeovers {
			if _, err := e.svc.UpdateProvider(e.ctx, token, e.prov.ID, in); !errors.Is(err, domain.ErrSessionRequired) {
				t.Fatalf("%s, %s: %v", when, name, err)
			}
		}
		if after, _ := e.store.GetProvider(e.ctx, e.prov.ID); !reflect.DeepEqual(before, after) {
			t.Fatalf("%s: a refused change was written", when)
		}
	}
	check("pre-linked")
	if _, err := e.pool.Exec(e.ctx, `DELETE FROM external_identities WHERE user_id = $1`, pending.ID); err != nil {
		t.Fatal(err)
	}
	e.session(t)
	check("linked")
	for name, in := range map[string]sso.ProviderInput{
		"rename": {DisplayName: ptr("Acme 2")}, "same values": {Issuer: ptr(e.idp.Issuer()), ClientID: &e.idp.ClientID, Config: &base},
		"off": {Enabled: ptrB(false)}, "on": {Enabled: ptrB(true)},
	} {
		if _, err := e.svc.UpdateProvider(e.ctx, token, e.prov.ID, in); err != nil {
			t.Fatalf("lpa_ %s: %v", name, err)
		}
	}
	for name, in := range takeovers {
		if _, err := e.svc.UpdateProvider(e.ctx, panel, e.prov.ID, in); err != nil {
			t.Fatalf("panel session, %s: %v", name, err)
		}
		reset()
	}
}

// TestSSO_SameIssuerInheritsNobody: an account linked through one
// provider is not reached through another that names the same issuer,
// while the first exists or after it is deleted and made again.
func TestSSO_SameIssuerInheritsNobody(t *testing.T) {
	cfg := sso.Config{Vendor: "generic", JIT: true, JITUnrestricted: true}
	e := newSSOEnv(t, "oidc", cfg)
	victim := e.session(t).UserID
	t.Cleanup(func() { _, _ = e.pool.Exec(context.Background(), `DELETE FROM users WHERE id = $1`, victim) })
	create := func(slug string) *ssoEnv {
		t.Helper()
		issuer, kind, secret := e.idp.Issuer(), "oidc", e.idp.Secret
		p, err := e.svc.CreateProvider(e.ctx, sso.Actor{AdminTokenID: uuid.New()}, sso.ProviderInput{
			Slug: &slug, DisplayName: ptr("Twin"), Kind: &kind, Issuer: &issuer, ClientID: &e.idp.ClientID,
			ClientSecret: &secret, Config: &cfg, Enabled: ptrB(true),
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = e.pool.Exec(context.Background(), `DELETE FROM users WHERE id IN (SELECT user_id FROM external_identities WHERE provider_id = $1)`, p.ID)
			_, _ = e.pool.Exec(context.Background(), `DELETE FROM identity_providers WHERE id = $1`, p.ID)
		})
		out := *e
		out.prov = p
		return &out
	}
	twin := create("t" + uuid.NewString()[:8])
	if frag, _ := twin.login(t); frag.Get("sso_error") != "sso_not_provisioned" || frag.Get("sso") != "" {
		t.Fatalf("second provider: %v", frag)
	}
	if e.session(t).UserID != victim {
		t.Fatal("the first provider lost its account")
	}
	if err := e.svc.DeleteProvider(e.ctx, sso.Actor{}, e.prov.ID); err != nil {
		t.Fatal(err)
	}
	if got := twin.session(t).UserID; got == victim {
		t.Fatal("the second provider inherited the account after the delete")
	}
	if err := e.svc.DeleteProvider(e.ctx, sso.Actor{}, twin.prov.ID); err != nil {
		t.Fatal(err)
	}
	if got := create(e.prov.Slug).session(t).UserID; got == victim {
		t.Fatal("the same slug and issuer inherited the account")
	}
}

// TestProviders_StoredBeforeANewRule: a row the rules would refuse today
// keeps loading and can be turned off, but no other save passes; its
// allowed_tenants holds on every login.
func TestProviders_StoredBeforeANewRule(t *testing.T) {
	e := newSSOEnv(t, "oidc", sso.Config{Vendor: "generic", JIT: true, JITUnrestricted: true})
	if _, err := e.pool.Exec(e.ctx, `UPDATE identity_providers SET config = '{"vendor":"generic","jit":true,"allowed_tenants":["11111111-1111-4111-8111-111111111111"]}' WHERE id = $1`, e.prov.ID); err != nil {
		t.Fatal(err)
	}
	if v, err := e.svc.GetProviderView(e.ctx, e.prov.ID); err != nil || !v.Enabled {
		t.Fatalf("load: %+v %v", v, err)
	}
	if frag, _ := e.login(t); frag.Get("sso_error") == "" {
		t.Fatalf("a token without an allowed tid signed in: %v", frag)
	}
	var se *sso.Error
	if _, err := e.svc.UpdateProvider(e.ctx, sso.Actor{}, e.prov.ID, sso.ProviderInput{DisplayName: ptr("New")}); !errors.As(err, &se) || se.Code != "jit_needs_restriction" {
		t.Fatalf("rename: %v", err)
	}
	if v, err := e.svc.UpdateProvider(e.ctx, sso.Actor{}, e.prov.ID, sso.ProviderInput{Enabled: ptrB(false)}); err != nil || v.Enabled {
		t.Fatalf("turn off: %v", err)
	}
	if _, err := e.svc.UpdateProvider(e.ctx, sso.Actor{}, e.prov.ID, sso.ProviderInput{Enabled: ptrB(true)}); !errors.As(err, &se) || se.Code != "jit_needs_restriction" {
		t.Fatalf("turn on again: %v", err)
	}
}

// TestAdminStore_SetPasswordOrdinaryOnly: the refusal for a server admin
// is part of the write.
func TestAdminStore_SetPasswordOrdinaryOnly(t *testing.T) {
	e := newSSOEnv(t, "oidc", sso.Config{})
	st, u := NewAdminStore(e.pool), e.localUser(t, "")
	set := func(id uuid.UUID, only bool) error {
		return st.SetPassword(e.ctx, id, "$2a$04$x", only, domain.AuditEntry{Action: "admin.user.password_set"})
	}
	if _, err := e.pool.Exec(e.ctx, `UPDATE users SET server_admin = TRUE WHERE id = $1`, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := set(u.ID, true); !errors.Is(err, domain.ErrSessionRequired) {
		t.Fatalf("server admin: %v", err)
	}
	if err := set(uuid.New(), true); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
	if err := set(u.ID, false); err != nil {
		t.Fatalf("a person: %v", err)
	}
	if _, err := e.pool.Exec(e.ctx, `UPDATE users SET server_admin = FALSE WHERE id = $1`, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := set(u.ID, true); err != nil {
		t.Fatalf("ordinary: %v", err)
	}
}
