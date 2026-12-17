package pg

// Token exchange (docs/SPEC-ENTERPRISE.md §9.12, threat rows T29–T36)
// through the real service, real signatures and the shared replay
// store. The route allow-list rows (T34) live in cmd/lumi-server.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/netip"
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

const (
	exTID = "11111111-1111-4111-8111-111111111111"
	exT2  = "22222222-2222-4222-8222-222222222222"
)

type exRec struct {
	mu    sync.Mutex
	keys  []string
	users []uuid.UUID
	at    []time.Time
}

func (r *exRec) SessionKeyEnded(key, _ string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys = append(r.keys, key)
	r.at = append(r.at, time.Now())
}

func (r *exRec) RevalidateUser(u uuid.UUID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.users = append(r.users, u)
}

type exEnv struct {
	*ssoEnv
	rec    *exRec
	key    *rsa.PrivateKey
	client sso.ExchangeClientView
	azp    string
	user   domain.User
	oid    string
}

func exCfg(mod func(*sso.Config)) sso.Config {
	c := entraCfg(uniqueDomain())
	c.ExchangeAudiences = []string{"lumi-api"}
	c.TrustIdPMFA = ptrB(true)
	if mod != nil {
		mod(&c)
	}
	return c
}

func jwksOf(kid string, k *rsa.PrivateKey) *json.RawMessage {
	b, _ := json.Marshal(map[string]any{"keys": []any{ssotest.PublicJWK(kid, &k.PublicKey)}})
	r := json.RawMessage(b)
	return &r
}

func newExEnv(t *testing.T, mod func(*sso.Config)) *exEnv {
	t.Helper()
	e := newSSOEnv(t, "oidc", exCfg(mod))
	x := &exEnv{ssoEnv: e, rec: &exRec{}}
	e.svc.EnableExchange(e.store, x.rec)
	x.key, _ = rsa.GenerateKey(rand.Reader, 2048)
	x.azp = "portal-" + uuid.NewString()[:8]
	x.client = x.newClient(t, x.azp, x.key)
	x.user = e.localUser(t, "")
	x.oid = uuid.NewString()
	now := time.Now().UTC()
	if err := e.store.LinkIdentity(e.ctx, sso.IdentityRow{UserID: x.user.ID, ProviderID: e.prov.ID, Issuer: e.idp.Issuer(), Subject: "pairwise-lumi-" + x.oid[:8], ConfirmedAt: &now}); err != nil {
		t.Fatal(err)
	}
	row, err := e.store.FindIdentity(e.ctx, e.idp.Issuer(), "pairwise-lumi-"+x.oid[:8])
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetStableSubject(e.ctx, row.ID, "entra:"+exTID+":"+x.oid); err != nil {
		t.Fatal(err)
	}
	return x
}

func (x *exEnv) newClient(t *testing.T, azp string, k *rsa.PrivateKey) sso.ExchangeClientView {
	t.Helper()
	slug := "c-" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	v, err := x.svc.CreateExchangeClient(x.ctx, sso.Actor{}, x.prov.ID, sso.ExchangeClientInput{
		Slug: &slug, DisplayName: ptr("Portal"), AllowedAZP: &[]string{azp}, RequiredScope: ptr("lumi.exchange"),
		JWKS: jwksOf("ck1", k), MFAAcrValues: &[]string{"c1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (x *exEnv) claims(patch map[string]any) map[string]any {
	now := time.Now().Unix()
	c := map[string]any{"iss": x.idp.Issuer(), "aud": "lumi-api", "azp": x.azp, "scp": "lumi.exchange",
		"tid": exTID, "oid": x.oid, "sub": "pairwise-portal-9", "iat": now - 60, "exp": now + 3000, "uti": uuid.NewString()}
	for k, v := range patch {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return c
}

func (x *exEnv) assertion(client string, k *rsa.PrivateKey, patch map[string]any) string {
	now := time.Now().Unix()
	c := map[string]any{"iss": client, "sub": client, "aud": "https://lumi-api.example/api/auth/exchange",
		"iat": now - 5, "exp": now + 120, "jti": uuid.NewString()}
	for k, v := range patch {
		c[k] = v
	}
	return ssotest.SignJWT("RS256", "ck1", "", k, nil, c)
}

func (x *exEnv) form(token string) sso.ExchangeForm {
	return sso.ExchangeForm{GrantType: sso.GrantTokenExchange, SubjectToken: token, SubjectTokenType: sso.TokenTypeAccess,
		ClientID: x.client.Slug, ClientAssertionType: sso.ClientAssertionType, ClientAssertion: x.assertion(x.client.Slug, x.key, nil)}
}

func (x *exEnv) run(f sso.ExchangeForm) (sso.ExchangeOutput, *sso.ExchangeError) {
	return x.svc.Exchange(x.ctx, sso.ExchangeInput{Form: f, IP: "203.0.113.9"})
}

// do exchanges a token with claims patched over the defaults.
func (x *exEnv) do(patch map[string]any) (sso.ExchangeOutput, *sso.ExchangeError) {
	return x.run(x.form(x.idp.AccessToken(x.claims(patch))))
}

func wantEx(t *testing.T, e *sso.ExchangeError, code, reason string) {
	t.Helper()
	if e == nil {
		t.Fatalf("want %s/%s, got a session", code, reason)
	}
	if e.Code != code || e.Reason != reason {
		t.Fatalf("want %s/%s, got %s/%s (audit %s)", code, reason, e.Code, e.Reason, e.Audit)
	}
}

func wantOK(t *testing.T, out sso.ExchangeOutput, e *sso.ExchangeError) {
	t.Helper()
	if e != nil {
		t.Fatalf("exchange refused: %s/%s (audit %s)", e.Code, e.Reason, e.Audit)
	}
	if out.Token == "" {
		t.Fatal("no token")
	}
}

func TestExchange_EndToEndPairwiseSubject(t *testing.T) {
	x := newExEnv(t, nil)
	out, e := x.do(nil)
	wantOK(t, out, e)
	if out.UserID != x.user.ID || out.ExpiresIn > 3000 || out.ExpiresIn < 2990 {
		t.Fatalf("out %+v", out)
	}
	s, err := NewSessionStore(x.pool).GetSession(x.ctx, out.Token)
	if err != nil {
		t.Fatal(err)
	}
	if s.Client != domain.ClientExchange || s.AuthMethod != "exchange:"+x.client.Slug || s.RootAuthenticatedAt != nil ||
		s.ExchangeClientID == nil || *s.ExchangeClientID != x.client.ID || s.ParentRef != "" {
		t.Fatalf("session %+v", s)
	}
	var n int
	_ = x.pool.QueryRow(x.ctx, `SELECT count(*) FROM audit_log WHERE action = 'auth.exchange.success' AND user_id = $1`, x.user.ID).Scan(&n)
	if n != 1 {
		t.Fatalf("success audits: %d", n)
	}
}

// ---- T29 stolen backend credentials ------------------------------------------------

func TestExchange_ClientAssertionReplayRefused(t *testing.T) {
	x := newExEnv(t, nil)
	f := x.form(x.idp.AccessToken(x.claims(nil)))
	{
		oo, oe := x.run(f)
		wantOK(t, oo, oe)
	}
	f.SubjectToken = x.idp.AccessToken(x.claims(nil)) // a new token, the same assertion
	_, e := x.run(f)
	wantEx(t, e, "invalid_client", "")
	if e.Audit != "assertion_replayed" {
		t.Fatalf("audit %s", e.Audit)
	}
}

func TestExchange_ClientAssertionWrongAudience(t *testing.T) {
	x := newExEnv(t, nil)
	f := x.form(x.idp.AccessToken(x.claims(nil)))
	f.ClientAssertion = x.assertion(x.client.Slug, x.key, map[string]any{"aud": "https://lumi-api.example"})
	_, e := x.run(f)
	wantEx(t, e, "invalid_client", "")
}

func TestExchange_ClientAssertionTooLong(t *testing.T) {
	x := newExEnv(t, nil)
	now := time.Now().Unix()
	f := x.form(x.idp.AccessToken(x.claims(nil)))
	f.ClientAssertion = x.assertion(x.client.Slug, x.key, map[string]any{"iat": now - 5, "exp": now + 400})
	_, e := x.run(f)
	wantEx(t, e, "invalid_client", "")
	f.ClientAssertion = strings.Repeat("a", sso.MaxClientAssertion+1)
	_, e = x.run(f)
	wantEx(t, e, "invalid_client", "")
}

func TestExchange_ClientSecretNotAccepted(t *testing.T) {
	x := newExEnv(t, nil)
	f := x.form(x.idp.AccessToken(x.claims(nil)))
	f.ClientAssertionType, f.ClientAssertion = "", ""
	_, e := x.run(f)
	wantEx(t, e, "invalid_request", "")
	// An assertion signed by a key the client does not hold.
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	f = x.form(x.idp.AccessToken(x.claims(nil)))
	f.ClientAssertion = x.assertion(x.client.Slug, other, nil)
	_, e = x.run(f)
	wantEx(t, e, "invalid_client", "")
}

func TestExchange_PrivateJWKRefused(t *testing.T) {
	x := newExEnv(t, nil)
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwk := ssotest.PublicJWK("p1", &k.PublicKey)
	jwk["d"] = "c2VjcmV0"
	b, _ := json.Marshal(map[string]any{"keys": []any{jwk}})
	raw := json.RawMessage(b)
	slug := "priv-" + uuid.NewString()[:6]
	_, err := x.svc.CreateExchangeClient(x.ctx, sso.Actor{}, x.prov.ID, sso.ExchangeClientInput{
		Slug: &slug, DisplayName: ptr("P"), AllowedAZP: &[]string{"x-" + slug}, RequiredScope: ptr("s"), JWKS: &raw})
	var se *sso.Error
	if !asErr(err, &se) || se.Code != "jwk_private" {
		t.Fatalf("private jwk: %v", err)
	}
	// Nothing of the key reached the audit log.
	var n int
	_ = x.pool.QueryRow(x.ctx, `SELECT count(*) FROM audit_log WHERE payload::text LIKE '%c2VjcmV0%'`).Scan(&n)
	if n != 0 {
		t.Fatal("private member in the audit log")
	}
}

func TestExchange_KeyRemovalEndsSessions(t *testing.T) {
	x := newExEnv(t, nil)
	out, e := x.do(nil)
	wantOK(t, out, e)
	k2, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwk, _ := json.Marshal(ssotest.PublicJWK("ck2", &k2.PublicKey))
	if _, err := x.svc.AddExchangeKey(x.ctx, sso.Actor{}, x.prov.ID, x.client.ID, jwk); err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.auth.Validate(x.ctx, out.Token); err != nil {
		t.Fatalf("adding a key ended the session: %v", err)
	}
	if _, err := x.svc.RemoveExchangeKey(x.ctx, sso.Actor{}, x.prov.ID, x.client.ID, "ck1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.auth.Validate(x.ctx, out.Token); err == nil {
		t.Fatal("session survived the key removal")
	}
	// The old key no longer authenticates.
	_, e = x.do(nil)
	wantEx(t, e, "invalid_client", "")
}

func TestExchange_DisableClientEndsSessionsWithin5s(t *testing.T) {
	x := newExEnv(t, nil)
	out, e := x.do(nil)
	wantOK(t, out, e)
	start := time.Now()
	if _, err := x.svc.UpdateExchangeClient(x.ctx, sso.Actor{}, x.prov.ID, x.client.ID, sso.ExchangeClientInput{Enabled: ptrB(false)}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.auth.Validate(x.ctx, out.Token); err == nil {
		t.Fatal("session survived the disable")
	}
	x.rec.mu.Lock()
	defer x.rec.mu.Unlock()
	if len(x.rec.keys) != 1 || x.rec.keys[0] != hashSessionToken(out.Token) || len(x.rec.users) != 1 || x.rec.at[0].Sub(start) > 5*time.Second {
		t.Fatalf("streams not closed: %+v", x.rec)
	}
}

func TestExchange_ProviderDisableEndsSessions(t *testing.T) {
	x := newExEnv(t, nil)
	out, e := x.do(nil)
	wantOK(t, out, e)
	if _, err := x.svc.UpdateProvider(x.ctx, sso.Actor{}, x.prov.ID, sso.ProviderInput{Enabled: ptrB(false)}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.auth.Validate(x.ctx, out.Token); err == nil {
		t.Fatal("session survived the provider disable")
	}
}

func TestExchange_RateLimitPerClient(t *testing.T) {
	x := newExEnv(t, nil)
	if _, err := x.svc.UpdateExchangeClient(x.ctx, sso.Actor{}, x.prov.ID, x.client.ID, sso.ExchangeClientInput{RatePerMinute: func() *int { n := 2; return &n }()}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		{
			oo, oe := x.do(nil)
			wantOK(t, oo, oe)
		}
	}
	_, e := x.do(nil)
	if e == nil || e.Status != 429 || e.Code != "rate_limited" || e.RetryAfter == 0 {
		t.Fatalf("third exchange: %+v", e)
	}
}

// ---- T30 confused deputy ---------------------------------------------------------

func TestExchange_IDTokenRefused(t *testing.T) {
	x := newExEnv(t, nil)
	f := x.form(x.idp.AccessToken(x.claims(nil)))
	f.SubjectTokenType = sso.TokenTypeIDToken
	_, e := x.run(f)
	wantEx(t, e, "unsupported_token_type", "")
}

func TestExchange_LumiIDTokenRefused(t *testing.T) {
	x := newExEnv(t, nil)
	// An ID token issued to lumi itself: aud and azp are lumi's client.
	_, e := x.do(map[string]any{"aud": "lumi-api", "azp": x.idp.ClientID, "scp": nil, "nonce": "n"})
	wantEx(t, e, "invalid_grant", "bad_azp")
	_, e = x.run(x.form(x.idp.IDToken("n")))
	wantEx(t, e, "invalid_grant", "bad_audience")
}

func TestExchange_ForeignAudience(t *testing.T) {
	x := newExEnv(t, nil)
	_, e := x.do(map[string]any{"aud": "https://graph.example"})
	wantEx(t, e, "invalid_grant", "bad_audience")
}

func TestExchange_MultiAudienceRefused(t *testing.T) {
	x := newExEnv(t, nil)
	_, e := x.do(map[string]any{"aud": []string{"lumi-api", "other-api"}})
	wantEx(t, e, "invalid_grant", "bad_audience")
}

func TestExchange_OtherClientsAZPRefused(t *testing.T) {
	x := newExEnv(t, nil)
	k2, _ := rsa.GenerateKey(rand.Reader, 2048)
	other := x.newClient(t, "other-"+x.azp, k2)
	// Backend B cannot spend a token minted for backend A.
	f := x.form(x.idp.AccessToken(x.claims(nil)))
	f.ClientID, f.ClientAssertion = other.Slug, x.assertion(other.Slug, k2, nil)
	_, e := x.run(f)
	wantEx(t, e, "invalid_grant", "bad_azp")
	// And the same azp cannot be registered twice.
	slug := "dup-" + uuid.NewString()[:6]
	_, err := x.svc.CreateExchangeClient(x.ctx, sso.Actor{}, x.prov.ID, sso.ExchangeClientInput{
		Slug: &slug, DisplayName: ptr("D"), AllowedAZP: &[]string{x.azp}, RequiredScope: ptr("s"), JWKS: jwksOf("d", k2)})
	var se *sso.Error
	if !asErr(err, &se) || se.Code != "azp_in_use" {
		t.Fatalf("duplicate azp: %v", err)
	}
}

func TestExchange_AppOnlyTokenRefused(t *testing.T) {
	x := newExEnv(t, nil)
	_, e := x.do(map[string]any{"scp": nil, "roles": []string{"lumi.exchange"}, "idtyp": "app"})
	wantEx(t, e, "invalid_grant", "app_only_token")
}

func TestExchange_MissingScopeRefused(t *testing.T) {
	x := newExEnv(t, nil)
	_, e := x.do(map[string]any{"scp": "User.Read"})
	wantEx(t, e, "invalid_grant", "bad_scope")
}

func TestExchange_BrowserOriginRefused(t *testing.T) {
	x := newExEnv(t, nil)
	f := x.form(x.idp.AccessToken(x.claims(nil)))
	f.Origin = "https://lumi.example"
	_, e := x.run(f)
	wantEx(t, e, "invalid_request", "browser_origin")
}

func TestExchange_ActorTokenRefused(t *testing.T) {
	x := newExEnv(t, nil)
	f := x.form(x.idp.AccessToken(x.claims(nil)))
	f.ActorToken, f.ActorTokenType = "x", sso.TokenTypeAccess
	_, e := x.run(f)
	wantEx(t, e, "invalid_request", "")
}

// ---- T31 replay and stockpiling --------------------------------------------------

func TestExchange_ReplayRefused(t *testing.T) {
	x := newExEnv(t, nil)
	tok := x.idp.AccessToken(x.claims(nil))
	{
		oo, oe := x.run(x.form(tok))
		wantOK(t, oo, oe)
	}
	_, e := x.run(x.form(tok))
	wantEx(t, e, "invalid_grant", "replayed")
}

func TestExchange_ReplayAcrossInstances(t *testing.T) {
	x := newExEnv(t, nil)
	// A second server instance on the same database.
	other := sso.NewService(x.store, x.auth, NewAuditStore(x.pool), sso.Options{PublicBaseURL: "https://lumi-api.example",
		Net:     sso.NetPolicy{AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, RootCAs: x.idp.Pool()},
		Secrets: x.secrets})
	other.EnableExchange(x.store, x.rec)
	tok := x.idp.AccessToken(x.claims(nil))
	{
		oo, oe := x.run(x.form(tok))
		wantOK(t, oo, oe)
	}
	_, e := other.Exchange(x.ctx, sso.ExchangeInput{Form: x.form(tok), IP: "203.0.113.10"})
	wantEx(t, e, "invalid_grant", "replayed")
	// And a token first spent on the other instance.
	tok2 := x.idp.AccessToken(x.claims(nil))
	out, e := other.Exchange(x.ctx, sso.ExchangeInput{Form: x.form(tok2), IP: "203.0.113.10"})
	wantOK(t, out, e)
	_, e = x.run(x.form(tok2))
	wantEx(t, e, "invalid_grant", "replayed")
}

func TestExchange_NoJTIUsesUTIOrHash(t *testing.T) {
	x := newExEnv(t, nil)
	tok := x.idp.AccessToken(x.claims(map[string]any{"uti": nil}))
	{
		oo, oe := x.run(x.form(tok))
		wantOK(t, oo, oe)
	}
	_, e := x.run(x.form(tok))
	wantEx(t, e, "invalid_grant", "replayed")
	// The reference key derivation (vectors) agrees.
	if k := sso.SubjectReplayKey(sso.SubjectToken{Raw: tok, Claims: map[string]any{}}); !strings.HasPrefix(k, "subject:sha256:") {
		t.Fatal(k)
	}
	if k := sso.SubjectReplayKey(sso.SubjectToken{Claims: map[string]any{"uti": "u", "jti": "j"}}); k != "subject:j" {
		t.Fatal(k)
	}
}

func TestExchange_TokenTooOld(t *testing.T) {
	x := newExEnv(t, nil)
	_, e := x.do(map[string]any{"iat": time.Now().Unix() - 901})
	wantEx(t, e, "invalid_grant", "token_too_old")
}

func TestExchange_LifetimeTooLong(t *testing.T) {
	x := newExEnv(t, nil)
	_, e := x.do(map[string]any{"exp": time.Now().Unix() + 90000})
	wantEx(t, e, "invalid_grant", "lifetime_too_long")
}

func TestExchange_UnsignedTokensDoNotFillReplayStore(t *testing.T) {
	x := newExEnv(t, nil)
	count := func() int {
		var n int
		_ = x.pool.QueryRow(x.ctx, `SELECT count(*) FROM exchange_replay WHERE kind = 'subject' AND client_id = $1`, x.client.ID).Scan(&n)
		return n
	}
	tok := x.idp.AccessToken(x.claims(nil))
	parts := strings.Split(tok, ".")
	forged := parts[0] + "." + parts[1] + ".AAAA"
	_, e := x.run(x.form(forged))
	wantEx(t, e, "invalid_grant", "bad_signature")
	if count() != 0 {
		t.Fatalf("an unsigned token reached the replay store")
	}
}

// ---- T32 cross-tenant --------------------------------------------------------------

func TestExchange_TenantNotAllowed(t *testing.T) {
	x := newExEnv(t, func(c *sso.Config) { c.AllowedTenants = []string{exTID} })
	_, e := x.do(map[string]any{"tid": exT2})
	wantEx(t, e, "invalid_grant", "tenant_not_allowed")
}

func TestExchange_SameOIDOtherTenantNoMatch(t *testing.T) {
	x := newExEnv(t, nil)
	_, e := x.do(map[string]any{"tid": exT2})
	wantEx(t, e, "invalid_grant", "not_linked")
}

func TestExchange_IdentityOfOtherProviderNoMatch(t *testing.T) {
	x := newExEnv(t, nil)
	y := newExEnv(t, nil)
	// y's client and token, x's person: the identity belongs to x's
	// provider only.
	f := y.form(y.idp.AccessToken(y.claims(map[string]any{"oid": x.oid})))
	_, e := y.run(f)
	wantEx(t, e, "invalid_grant", "not_linked")
}

// ---- T33 pairwise mislinking -------------------------------------------------------

func TestExchange_NeverMatchesByEmail(t *testing.T) {
	x := newExEnv(t, func(c *sso.Config) { c.EmailLinking = true })
	u := x.localUser(t, "eva@"+x.prov.Config.AllowedEmailDomains[0])
	_ = u
	_, e := x.do(map[string]any{"oid": uuid.NewString(), "email": "eva@" + x.prov.Config.AllowedEmailDomains[0], "email_verified": true, "upn": "eva"})
	wantEx(t, e, "invalid_grant", "not_linked")
}

func TestExchange_NeverJIT(t *testing.T) {
	x := newExEnv(t, nil) // entraCfg has jit: true
	var before int
	_ = x.pool.QueryRow(x.ctx, `SELECT count(*) FROM users`).Scan(&before)
	_, e := x.do(map[string]any{"oid": uuid.NewString(), "email": "new@" + x.prov.Config.AllowedEmailDomains[0], "email_verified": true})
	wantEx(t, e, "invalid_grant", "not_linked")
	var after int
	_ = x.pool.QueryRow(x.ctx, `SELECT count(*) FROM users`).Scan(&after)
	if after != before {
		t.Fatal("the exchange provisioned an account")
	}
}

func TestExchange_MissingOIDFailsClosed(t *testing.T) {
	x := newExEnv(t, nil)
	_, e := x.do(map[string]any{"oid": nil})
	wantEx(t, e, "invalid_grant", "missing_stable_subject")
	_, e = x.do(map[string]any{"oid": "not-a-guid"})
	wantEx(t, e, "invalid_grant", "missing_stable_subject")
}

func TestExchange_PendingPrelinkNotUsable(t *testing.T) {
	x := newExEnv(t, nil)
	if _, err := x.pool.Exec(x.ctx, `UPDATE external_identities SET confirmed_at = NULL WHERE user_id = $1`, x.user.ID); err != nil {
		t.Fatal(err)
	}
	_, e := x.do(nil)
	wantEx(t, e, "invalid_grant", "not_linked")
}

func TestSSO_StableSubjectRecordedAtLogin(t *testing.T) {
	x := newExEnv(t, nil)
	oid := uuid.NewString()
	d := x.prov.Config.AllowedEmailDomains[0]
	x.idp.Claims = map[string]any{"tid": exTID, "oid": oid, "email": "lia@" + d, "email_verified": true, "preferred_username": "lia"}
	sess := x.session(t) // JIT account through the interactive login
	rows, _ := x.store.IdentitiesOfUser(x.ctx, sess.UserID)
	if len(rows) != 1 || rows[0].StableSubject != "entra:"+exTID+":"+oid {
		t.Fatalf("stable subject not recorded: %+v", rows)
	}
	out, e := x.do(map[string]any{"oid": oid})
	wantOK(t, out, e)
	if out.UserID != sess.UserID {
		t.Fatal("wrong person")
	}
}

func TestSSO_StableSubjectMismatchRefused(t *testing.T) {
	x := newExEnv(t, nil)
	oid := uuid.NewString()
	d := x.prov.Config.AllowedEmailDomains[0]
	x.idp.Claims = map[string]any{"tid": exTID, "oid": oid, "email": "mia@" + d, "email_verified": true}
	sess := x.session(t)
	out, e := x.do(map[string]any{"oid": oid})
	wantOK(t, out, e)
	// The same sub now comes back with another oid.
	x.idp.Claims["oid"] = uuid.NewString()
	frag, _ := x.login(t)
	if frag.Get("sso_error") != "sso_not_provisioned" {
		t.Fatalf("mismatch login: %v", frag)
	}
	rows, _ := x.store.IdentitiesOfUser(x.ctx, sess.UserID)
	if rows[0].StableSubject != "entra:"+exTID+":"+oid {
		t.Fatal("stable subject changed")
	}
	if _, _, err := x.auth.Validate(x.ctx, out.Token); err == nil {
		t.Fatal("exchange session survived a stable-subject mismatch")
	}
}

func TestSSO_StableSubjectUniquePerProvider(t *testing.T) {
	x := newExEnv(t, nil)
	other := x.localUser(t, "")
	now := time.Now().UTC()
	if err := x.store.LinkIdentity(x.ctx, sso.IdentityRow{UserID: other.ID, ProviderID: x.prov.ID, Issuer: x.idp.Issuer(), Subject: "another-sub", ConfirmedAt: &now}); err != nil {
		t.Fatal(err)
	}
	row, _ := x.store.FindIdentity(x.ctx, x.idp.Issuer(), "another-sub")
	err := x.store.SetStableSubject(x.ctx, row.ID, "entra:"+exTID+":"+x.oid)
	if err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("duplicate stable subject: %v", err)
	}
}

// ---- T34 escalation (service side) -----------------------------------------------

func TestExchange_LumiFactorNeedsIdPMFA(t *testing.T) {
	x := newExEnv(t, nil)
	m := x.withMFA(t, "optional")
	enrolTOTP(t, x.ssoEnv, m, x.user.ID)
	_, e := x.do(nil)
	wantEx(t, e, "invalid_grant", "mfa_required")
	out, e := x.do(map[string]any{"acrs": []string{"c1"}})
	wantOK(t, out, e)
	_, e = x.do(map[string]any{"amr": []string{"pwd", "mfa"}})
	if e != nil {
		t.Fatalf("amr mfa: %+v", e)
	}
}

func TestExchange_PolicyRequiredNoEnrolmentSession(t *testing.T) {
	x := newExEnv(t, nil)
	x.withMFA(t, "required")
	_, e := x.do(nil)
	wantEx(t, e, "invalid_grant", "mfa_required")
}

func TestExchange_ServerAdminRefused(t *testing.T) {
	x := newExEnv(t, nil)
	if _, err := x.pool.Exec(x.ctx, `UPDATE users SET server_admin = TRUE WHERE id = $1`, x.user.ID); err != nil {
		t.Fatal(err)
	}
	_, e := x.do(nil)
	wantEx(t, e, "invalid_grant", "subject_not_allowed")
	if _, err := x.pool.Exec(x.ctx, `UPDATE users SET server_admin = FALSE, disabled_at = NOW() WHERE id = $1`, x.user.ID); err != nil {
		t.Fatal(err)
	}
	_, e = x.do(nil)
	wantEx(t, e, "invalid_grant", "not_linked")
}

func TestExchange_SessionDoesNotSlide(t *testing.T) {
	x := newExEnv(t, nil)
	out, e := x.do(nil)
	wantOK(t, out, e)
	st := NewSessionStore(x.pool)
	before, _ := st.GetSession(x.ctx, out.Token)
	for i := 0; i < 3; i++ {
		if _, _, err := x.auth.Validate(x.ctx, out.Token); err != nil {
			t.Fatal(err)
		}
	}
	after, _ := st.GetSession(x.ctx, out.Token)
	if !after.ExpiresAt.Equal(before.ExpiresAt) {
		t.Fatalf("slid: %v -> %v", before.ExpiresAt, after.ExpiresAt)
	}
}

func TestExchange_NeverFresh(t *testing.T) {
	x := newExEnv(t, nil)
	out, e := x.do(nil)
	wantOK(t, out, e)
	s, _, err := x.auth.Validate(x.ctx, out.Token)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.StepUpAt = &now
	if auth.FreshlyAuthenticated(s, now) || auth.StepUpFresh(&s, now) {
		t.Fatal("an exchange session counted as fresh")
	}
}

func TestExchange_SessionCapPerUser(t *testing.T) {
	x := newExEnv(t, nil)
	if _, err := x.svc.UpdateExchangeClient(x.ctx, sso.Actor{}, x.prov.ID, x.client.ID, sso.ExchangeClientInput{RatePerMinute: func() *int { n := 6000; return &n }()}); err != nil {
		t.Fatal(err)
	}
	var first string
	for i := 0; i < sso.MaxExchangeSessionsPerUser+1; i++ {
		out, e := x.do(nil)
		if e != nil && e.Code == "rate_limited" {
			t.Skip("per-person limit reached first")
		}
		wantOK(t, out, e)
		if i == 0 {
			first = out.Token
		}
	}
	if _, _, err := x.auth.Validate(x.ctx, first); err == nil {
		t.Fatal("the 21st session did not end the oldest")
	}
}

// ---- T36 exhaustion -----------------------------------------------------------------

func TestExchange_UnknownKidRefreshBounded(t *testing.T) {
	x := newExEnv(t, nil)
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	before := x.idp.Hits("/jwks")
	for i := 0; i < 5; i++ {
		tok := ssotest.SignJWT("RS256", "ghost-"+uuid.NewString()[:4], "JWT", k, nil, x.claims(nil))
		_, e := x.run(x.form(tok))
		wantEx(t, e, "invalid_grant", "unknown_kid")
	}
	if n := x.idp.Hits("/jwks") - before; n > 2 {
		t.Fatalf("%d JWKS fetches for 5 unknown kids", n)
	}
}

func TestExchange_UnauthenticatedRateLimit(t *testing.T) {
	x := newExEnv(t, nil)
	f := x.form("x.y.z")
	f.ClientID = "nobody"
	var last *sso.ExchangeError
	for i := 0; i < 25; i++ {
		_, last = x.run(f)
	}
	if last == nil || last.Status != 429 {
		t.Fatalf("after 25 failures: %+v", last)
	}
}

func TestExchange_FailureThrottle(t *testing.T) {
	x := newExEnv(t, nil)
	var last *sso.ExchangeError
	for i := 0; i < 51; i++ {
		_, last = x.do(map[string]any{"scp": "nope"})
	}
	if last == nil || last.Status != 429 {
		t.Fatalf("after 51 failures: %+v", last)
	}
	var n int
	_ = x.pool.QueryRow(x.ctx, `SELECT count(*) FROM audit_log WHERE action = 'auth.exchange.client_throttled' AND payload->>'client' = $1`, x.client.Slug).Scan(&n)
	if n != 1 {
		t.Fatalf("throttle audits: %d", n)
	}
}

func asErr(err error, target **sso.Error) bool {
	e, ok := err.(*sso.Error)
	if ok {
		*target = e
	}
	return ok
}

var _ = context.Background
