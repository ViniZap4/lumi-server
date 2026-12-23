package sso

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Audit actions (docs/SPEC-ENTERPRISE.md §16.1).
const (
	ActionLogin         = "auth.sso.login"
	ActionLoginFailed   = "auth.sso.login_failed"
	ActionProvision     = "auth.sso.provision"
	ActionLink          = "auth.sso.link"
	ActionUnlink        = "auth.sso.unlink"
	ActionGroupSync     = "group.idp_sync"
	ActionIdPCreate     = "idp.create"
	ActionIdPUpdate     = "idp.update"
	ActionIdPDelete     = "idp.delete"
	ActionMappingCreate = "idp.mapping.create"
	ActionMappingDelete = "idp.mapping.delete"
	ActionPolicySet     = "policy.set"
	ActionSecretsRotate = "secrets.rotate"
)

// Lifetimes and limits (§9.3, §10.1).
const (
	StateTTL          = 10 * time.Minute
	LinkTicketTTL     = 10 * time.Minute
	MaxLiveStates     = 1000
	DefaultSSOSession = 7 * 24 * time.Hour
)

// Error is a refusal with a §9.11 code.
type Error struct {
	Status int
	Code   string
	Reason string // sso_token_invalid detail (§9.5 reason)
}

func (e *Error) Error() string { return "sso: " + e.Code }

func fail(status int, code string) *Error { return &Error{Status: status, Code: code} }

// ErrStateInvalid is an unknown, used, expired or unbound state: the
// callback renders a static page and never redirects (T11).
var ErrStateInvalid = fail(http.StatusBadRequest, "sso_state_invalid")

// Options configure the service.
type Options struct {
	PublicBaseURL  string   // LUMI_PUBLIC_BASE_URL: redirect_uri base
	AllowedOrigins []string // LUMI_ALLOWED_ORIGINS: web return_to
	Net            NetPolicy
	Secrets        *Secrets
	Logger         zerolog.Logger
	TosVersion     string
	PrivacyVersion string
	// Registration is LUMI_REGISTRATION, the default while the panel has
	// not set the registration policy; anything but open is invite-only.
	Registration auth.RegistrationPolicy
	// GraphBaseURL overrides Microsoft Graph (tests); "" = DefaultGraphBase.
	GraphBaseURL string
}

// Service runs single sign-on.
type Service struct {
	store    Store
	auth     *auth.Service
	audit    Audit
	opts     Options
	client   *http.Client
	oidc     *oidcRuntime
	listener SessionListener
	now      func() time.Time

	rlStartIP     *auth.RateLimiter
	rlStartGlobal *auth.RateLimiter
	// rlProviderTest is the "test connection" budget per administrator.
	rlProviderTest *auth.RateLimiter

	// passwordLogin is what password_login falls back on when unreadable.
	passwordLogin lastPolicy
	// policyWarnAt throttles the unreadable-policy warning (unix time).
	policyWarnAt atomic.Int64

	linkMu sync.Mutex
	links  map[string]pendingLink

	// ex is the token exchange (exchange.go); nil while
	// LUMI_TOKEN_EXCHANGE is not on.
	ex *exchangeState
}

// NewService builds the service.
func NewService(store Store, authSvc *auth.Service, audit Audit, opts Options) *Service {
	c := opts.Net.Client()
	s := &Service{
		store: store, auth: authSvc, audit: audit, opts: opts, client: c, now: time.Now,
		rlStartIP:      auth.NewRateLimiter(20, time.Minute, 10*time.Minute),
		rlStartGlobal:  auth.NewRateLimiter(600, time.Minute, 10*time.Minute),
		rlProviderTest: auth.NewRateLimiter(providerTestBurst, time.Minute, 10*time.Minute),
		links:          map[string]pendingLink{},
	}
	s.oidc = newOIDCRuntime(c, func() time.Time { return s.now() })
	return s
}

// SetSessionListener wires the account feed (session.ended on provider
// disable).
func (s *Service) SetSessionListener(l SessionListener) { s.listener = l }

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func pkceS256(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func auditEntry(uid *uuid.UUID, action string, payload map[string]any, ip string) domain.AuditEntry {
	b, _ := json.Marshal(payload)
	e := domain.AuditEntry{UserID: uid, Action: action, Payload: b}
	if ip != "" {
		e.IP = &ip
	}
	return e
}

func (s *Service) record(ctx context.Context, uid *uuid.UUID, action string, payload map[string]any, ip string) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Record(ctx, auditEntry(uid, action, payload, ip)); err != nil {
		s.opts.Logger.Warn().Str("action", action).Msg("sso: audit record failed")
	}
}

// last4 is how a subject appears in audit payloads (§16.1).
func last4(sub string) string {
	if len(sub) <= 4 {
		return "…"
	}
	return "…" + sub[len(sub)-4:]
}

// settingsTimeout bounds every read of a live setting and of the public
// provider list: handlers run on a background context, and a stalled
// database or an exhausted pool must not hang a request that has a safe
// answer (registration: closed).
const settingsTimeout = 2 * time.Second

// PolicyWriteTimeout bounds a policy change from the admin API, its guard
// and its wait for another writer included.
const PolicyWriteTimeout = 5 * time.Second

func (s *Service) setting(ctx context.Context, key string) (string, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, settingsTimeout)
	defer cancel()
	return s.store.GetSetting(ctx, key)
}

// SSOSessionTTL is sso_session_ttl (server_settings, default 7 days,
// bounded 1 h–30 d).
func (s *Service) SSOSessionTTL(ctx context.Context) time.Duration {
	v, ok, err := s.setting(ctx, PolicySSOSessionTTL)
	if err != nil || !ok {
		return DefaultSSOSession
	}
	return sessionTTLOf(v)
}

func sessionTTLOf(v string) time.Duration {
	d, err := time.ParseDuration(v)
	if err != nil || d < time.Hour || d > 30*24*time.Hour {
		return DefaultSSOSession
	}
	return d
}

// ReadPasswordLogin is password_login (default enabled) and whether it
// could be read.
func (s *Service) ReadPasswordLogin(ctx context.Context) (string, error) {
	gen := s.passwordLogin.generation()
	v, ok, err := s.setting(ctx, PolicyPasswordLogin)
	if err != nil {
		return "", err
	}
	if !ok {
		v = auth.PasswordEnabled
	}
	s.passwordLogin.read(v, gen)
	return v, nil
}

// PasswordLogin is password_login as enforced; auth reads it on every
// login. When it cannot be read it is admin_only, or disabled when that
// was the last value read: a stalled database must not reopen a password
// login the policy closed.
func (s *Service) PasswordLogin(ctx context.Context) string {
	v, err := s.ReadPasswordLogin(ctx)
	if err != nil {
		if s.passwordLogin.last() == auth.PasswordDisabled {
			return auth.PasswordDisabled
		}
		return auth.PasswordAdminOnly
	}
	return v
}

// lastPolicy remembers the last value of a policy this process saw. A
// read that began before a write never replaces what was written.
type lastPolicy struct {
	mu    sync.Mutex
	value string
	gen   uint64
}

func (l *lastPolicy) generation() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.gen
}

func (l *lastPolicy) read(v string, gen uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.gen == gen {
		l.value = v
	}
}

func (l *lastPolicy) written(v string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.gen++
	l.value = v
}

func (l *lastPolicy) last() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.value
}

// The server_settings keys of the policies. The values of
// PolicyRegistration are auth.PolicyOpen and auth.PolicyInviteOnly.
const (
	PolicyPasswordLogin = "password_login"
	PolicySSOSessionTTL = "sso_session_ttl"
	PolicyRegistration  = "registration"
)

var policyKeys = []string{PolicyPasswordLogin, PolicySSOSessionTTL, PolicyRegistration}

// Where the registration policy in force comes from.
const (
	SourcePanel = "panel"
	SourceEnv   = "env"
)

func validRegistration(v string) bool {
	return v == string(auth.PolicyOpen) || v == string(auth.PolicyInviteOnly)
}

// Registration is the registration policy in force (docs/SPEC-ADMIN.md
// §3.9): a valid server_settings row, else the env default. It needs
// neither a provider nor an organization nor the secret key. When the
// store cannot be read in time it is invite-only (fail closed), whatever
// the env says: the row that cannot be read may have closed registration.
func (s *Service) Registration(ctx context.Context) auth.RegistrationPolicy {
	v, _, err := s.setting(ctx, PolicyRegistration)
	if err != nil {
		// At most one line a minute: every signup and /api/info lands here.
		now := s.now().Unix()
		if last := s.policyWarnAt.Load(); now-last >= 60 && s.policyWarnAt.CompareAndSwap(last, now) {
			s.opts.Logger.Warn().Err(err).Msg("registration policy unreadable: registration closed")
		}
		return auth.PolicyInviteOnly
	}
	p, _ := s.registrationOf(v)
	return p
}

// registrationOf is the policy in force for a stored value ("" = none).
func (s *Service) registrationOf(stored string) (auth.RegistrationPolicy, string) {
	switch {
	case validRegistration(stored):
		return auth.RegistrationPolicy(stored), SourcePanel
	case s.opts.Registration == auth.PolicyOpen:
		return auth.PolicyOpen, SourceEnv
	}
	return auth.PolicyInviteOnly, SourceEnv
}

// ---- public provider list ------------------------------------------------------

// PublicProvider is the GET /api/auth/sso/providers entry.
type PublicProvider struct {
	ID          uuid.UUID `json:"id"`
	Slug        string    `json:"slug"`
	DisplayName string    `json:"display_name"`
	Kind        string    `json:"kind"`
	// Icon is microsoft, google, github or generic.
	Icon string `json:"icon"`
}

// EnabledProviders lists enabled providers (none when the secret key is
// missing: they refuse logins anyway, §9.8).
func (s *Service) EnabledProviders(ctx context.Context) ([]PublicProvider, error) {
	ctx, cancel := context.WithTimeout(ctx, settingsTimeout)
	defer cancel()
	ps, err := s.store.ListProviders(ctx)
	if err != nil {
		return nil, err
	}
	out := []PublicProvider{}
	if !s.opts.Secrets.Available() {
		return out, nil
	}
	for _, p := range ps {
		if p.Enabled && p.Kind != "saml" {
			out = append(out, PublicProvider{ID: p.ID, Slug: p.Slug, DisplayName: p.DisplayName, Kind: p.Kind, Icon: p.icon()})
		}
	}
	return out, nil
}

// ---- start ---------------------------------------------------------------------

// StartInput is GET /api/auth/sso/:id/start.
type StartInput struct {
	Client    string // web | apple
	Challenge string // S256 of the app's verifier
	ReturnTo  string
	IP        string
	link      *uuid.UUID
	linkRef   string
}

// StartResult is where to send the browser and the binding cookie value.
type StartResult struct {
	Location string
	Binding  string
}

func (s *Service) redirectURI(p ProviderRow) string {
	return strings.TrimRight(s.opts.PublicBaseURL, "/") + "/api/auth/sso/" + p.ID.String() + "/callback"
}

// ReturnToAllowed is the allow-list of §9.3: an origin of
// LUMI_ALLOWED_ORIGINS followed by "/" (web), or exactly lumi://sso
// (apple).
func (s *Service) ReturnToAllowed(client, rt string) bool {
	switch client {
	case "apple":
		return rt == "lumi://sso"
	case "web":
		for _, o := range s.opts.AllowedOrigins {
			o = strings.TrimRight(o, "/")
			if o != "" && o != "*" && rt == o+"/" {
				return true
			}
		}
	}
	return false
}

func validChallenge(c string) bool {
	if len(c) != 43 {
		return false
	}
	for i := 0; i < len(c); i++ {
		ch := c[i]
		if !(ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_') {
			return false
		}
	}
	return true
}

// usable loads an enabled provider that can sign people in.
func (s *Service) usable(ctx context.Context, id uuid.UUID) (ProviderRow, error) {
	p, err := s.store.GetProvider(ctx, id)
	if err != nil || !p.Enabled || (p.Kind != "oidc" && p.Kind != "github") {
		return ProviderRow{}, fail(http.StatusNotFound, "not_found")
	}
	if !s.opts.Secrets.Available() {
		return ProviderRow{}, fail(http.StatusConflict, "secret_key_missing")
	}
	return p, nil
}

// Start writes the state row and returns the IdP authorization URL.
func (s *Service) Start(ctx context.Context, id uuid.UUID, in StartInput) (StartResult, error) {
	if !s.ReturnToAllowed(in.Client, in.ReturnTo) {
		return StartResult{}, fail(http.StatusBadRequest, "return_to_invalid")
	}
	if !validChallenge(in.Challenge) {
		return StartResult{}, fail(http.StatusBadRequest, "challenge_invalid")
	}
	if !s.rlStartGlobal.Allow("all") || (in.IP != "" && !s.rlStartIP.Allow(in.IP)) {
		return StartResult{}, fail(http.StatusTooManyRequests, "rate_limited")
	}
	p, err := s.usable(ctx, id)
	if err != nil {
		return StartResult{}, err
	}
	var authz string
	if p.Kind == "oidc" {
		d, err := s.oidc.discover(ctx, p)
		if err != nil {
			s.opts.Logger.Warn().Str("provider", p.Slug).Err(err).Msg("sso: discovery failed")
			return StartResult{}, fail(http.StatusBadGateway, "sso_provider_unavailable")
		}
		authz = d.AuthorizationEndpoint
	} else {
		authz = githubAuthorize(p)
	}
	state, err := randomToken(32)
	if err != nil {
		return StartResult{}, err
	}
	nonce, _ := randomToken(32)
	verifier, _ := randomToken(48)
	binding, _ := randomToken(32)
	hash := sha(state)
	enc, _, err := s.opts.Secrets.Seal("sso_states", hash, "pkce_verifier_enc", []byte(verifier))
	if err != nil {
		return StartResult{}, fail(http.StatusConflict, "secret_key_missing")
	}
	now := s.now().UTC()
	st := State{
		StateHash: hash, ProviderID: p.ID, Audience: "app", Nonce: nonce, PKCEVerifierEnc: enc,
		BrowserBindingHash: sha(binding), ReturnTo: in.ReturnTo, Client: in.Client,
		ClientChallenge: in.Challenge, LinkUserID: in.link, LinkSessionRef: in.linkRef, CreatedAt: now, ExpiresAt: now.Add(StateTTL),
	}
	if err := s.store.CreateState(ctx, st, MaxLiveStates); err != nil {
		if errors.Is(err, domain.ErrRateLimited) {
			return StartResult{}, fail(http.StatusTooManyRequests, "rate_limited")
		}
		return StartResult{}, err
	}
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {p.ClientID},
		"redirect_uri":          {s.redirectURI(p)},
		"state":                 {state},
		"code_challenge":        {pkceS256(verifier)},
		"code_challenge_method": {"S256"},
	}
	if p.Kind == "oidc" {
		scopes := []string{"openid", "email", "profile"}
		for _, sc := range p.Scopes {
			if sc != "openid" && sc != "email" && sc != "profile" {
				scopes = append(scopes, sc)
			}
		}
		q.Set("scope", strings.Join(scopes, " "))
		q.Set("nonce", nonce)
		q.Set("response_mode", "query")
	} else {
		q.Set("scope", githubScopes(p))
	}
	sep := "?"
	if strings.Contains(authz, "?") {
		sep = "&"
	}
	return StartResult{Location: authz + sep + q.Encode(), Binding: binding}, nil
}

// linkStartTTL bounds the single-use start URL of a link (§9.3).
const linkStartTTL = 60 * time.Second

type pendingLink struct {
	user       uuid.UUID
	sessionRef string
	provider   uuid.UUID
	client     string
	challenge  string
	returnTo   string
	expires    time.Time
}

// LinkStart is POST /api/auth/sso/:id/link-start: a signed-in session
// authenticated within 5 minutes (or with a fresh step-up) gets a
// single-use start URL (60 s) that carries the link binding, because a
// browser navigation cannot send the session header (§10.2). The
// binding lives in memory: a restart only asks the user to start again.
func (s *Service) LinkStart(ctx context.Context, sess domain.Session, steppedUp bool, id uuid.UUID, in StartInput) (string, error) {
	if !steppedUp && !auth.FreshlyAuthenticated(sess, s.now()) {
		return "", fail(http.StatusForbidden, "reauth_required")
	}
	if !s.ReturnToAllowed(in.Client, in.ReturnTo) {
		return "", fail(http.StatusBadRequest, "return_to_invalid")
	}
	if !validChallenge(in.Challenge) {
		return "", fail(http.StatusBadRequest, "challenge_invalid")
	}
	if _, err := s.usable(ctx, id); err != nil {
		return "", err
	}
	tok, err := randomToken(32)
	if err != nil {
		return "", err
	}
	s.linkMu.Lock()
	now := s.now()
	for k, v := range s.links {
		if !v.expires.After(now) {
			delete(s.links, k)
		}
	}
	if len(s.links) >= MaxLiveStates {
		s.linkMu.Unlock()
		return "", fail(http.StatusTooManyRequests, "rate_limited")
	}
	s.links[sha(tok)] = pendingLink{user: sess.UserID, sessionRef: auth.SessionRef(sess.Token), provider: id, client: in.Client, challenge: in.Challenge, returnTo: in.ReturnTo, expires: now.Add(linkStartTTL)}
	s.linkMu.Unlock()
	return strings.TrimRight(s.opts.PublicBaseURL, "/") + "/api/auth/sso/" + id.String() + "/start?link=" + url.QueryEscape(tok), nil
}

// StartLink is the navigation to a link-start URL: it spends the
// single-use token and starts a link flow.
func (s *Service) StartLink(ctx context.Context, id uuid.UUID, token, ip string) (StartResult, error) {
	s.linkMu.Lock()
	pl, ok := s.links[sha(token)]
	delete(s.links, sha(token))
	s.linkMu.Unlock()
	if !ok || pl.provider != id || !pl.expires.After(s.now()) {
		return StartResult{}, fail(http.StatusBadRequest, "sso_state_invalid")
	}
	uid := pl.user
	return s.Start(ctx, id, StartInput{Client: pl.client, Challenge: pl.challenge, ReturnTo: pl.returnTo, IP: ip, link: &uid, linkRef: pl.sessionRef})
}

// ---- callback ------------------------------------------------------------------

// CallbackInput is the IdP's redirect back.
type CallbackInput struct {
	Code     string
	State    string
	IdPError string
	Binding  string // __Host-lumi_sso cookie
	IP       string
}

// Callback finishes a sign-in and returns where to send the browser:
// return_to with #sso=<handoff>, #sso_error=<code>[&sso_pending=<t>] or
// #sso_linked=1. An invalid state is ErrStateInvalid (static page).
func (s *Service) Callback(ctx context.Context, id uuid.UUID, in CallbackInput) (string, error) {
	if in.State == "" || in.Binding == "" || len(in.State) > 256 {
		return "", ErrStateInvalid
	}
	st, err := s.store.ConsumeState(ctx, sha(in.State))
	if err != nil {
		return "", ErrStateInvalid
	}
	if st.ProviderID != id || st.Audience != "app" ||
		subtle.ConstantTimeCompare([]byte(st.BrowserBindingHash), []byte(sha(in.Binding))) != 1 ||
		!st.ExpiresAt.After(s.now()) {
		return "", ErrStateInvalid
	}
	back := func(frag string) string { return st.ReturnTo + "#" + frag }
	p, err := s.usable(ctx, id)
	if err != nil {
		var e *Error
		if errors.As(err, &e) && e.Code == "secret_key_missing" {
			return back("sso_error=sso_provider_unavailable"), nil
		}
		return back("sso_error=sso_provider_unavailable"), nil
	}
	if in.IdPError != "" || in.Code == "" {
		s.record(ctx, nil, ActionLoginFailed, map[string]any{"provider": p.Slug, "reason": "idp_error"}, in.IP)
		return back("sso_error=sso_cancelled"), nil
	}
	verifier, err := s.opts.Secrets.Open("sso_states", st.StateHash, "pkce_verifier_enc", st.PKCEVerifierEnc)
	if err != nil {
		return back("sso_error=sso_provider_unavailable"), nil
	}
	id2, err := s.identify(ctx, p, in.Code, string(verifier), st.Nonce)
	if err != nil {
		var e *Error
		if errors.As(err, &e) {
			s.record(ctx, nil, ActionLoginFailed, map[string]any{"provider": p.Slug, "reason": nz(e.Reason, e.Code)}, in.IP)
			return back("sso_error=" + e.Code), nil
		}
		s.opts.Logger.Warn().Str("provider", p.Slug).Err(err).Msg("sso: provider call failed")
		s.record(ctx, nil, ActionLoginFailed, map[string]any{"provider": p.Slug, "reason": "provider_unavailable"}, in.IP)
		return back("sso_error=sso_provider_unavailable"), nil
	}
	return s.finish(ctx, p, st, id2, in.IP)
}

func nz(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// identify exchanges the code and validates what comes back.
func (s *Service) identify(ctx context.Context, p ProviderRow, code, verifier, nonce string) (identity, error) {
	secret := ""
	if p.SecretEnc != nil {
		b, err := s.opts.Secrets.Open("identity_providers", p.ID.String(), "client_secret_enc", p.SecretEnc)
		if err != nil {
			return identity{}, fail(http.StatusBadGateway, "sso_provider_unavailable")
		}
		secret = string(b)
	}
	if p.Kind == "github" {
		at, err := githubExchange(ctx, s.client, p, secret, code, s.redirectURI(p), verifier)
		if err != nil {
			return identity{}, err
		}
		id, reason, err := githubIdentity(ctx, s.client, p, at)
		at = "" // the access token is discarded after this request (T13)
		_ = at
		if err != nil {
			return identity{}, err
		}
		if reason == "org_not_allowed" {
			return identity{}, fail(http.StatusForbidden, "org_not_allowed")
		}
		if reason != "" {
			return identity{}, &Error{Status: http.StatusUnauthorized, Code: "sso_token_invalid", Reason: reason}
		}
		return id, nil
	}
	d, err := s.oidc.discover(ctx, p)
	if err != nil {
		return identity{}, err
	}
	tr, err := exchange(ctx, s.client, d.TokenEndpoint, p.ClientID, secret, code, s.redirectURI(p), verifier)
	if err != nil {
		return identity{}, err
	}
	claims, reason, err := s.oidc.ValidateRaw(ctx, p, d, tr.IDToken, nonce)
	if err != nil {
		return identity{}, err
	}
	switch reason {
	case "ok":
	case "tenant_not_allowed", "hd_mismatch":
		return identity{}, &Error{Status: http.StatusForbidden, Code: reason, Reason: reason}
	default:
		return identity{}, &Error{Status: http.StatusUnauthorized, Code: "sso_token_invalid", Reason: reason}
	}
	str := func(k string) string { v, _ := claims[k].(string); return v }
	uc := p.Config.UsernameClaim
	if uc == "" {
		uc = "preferred_username"
	}
	id := identity{
		Issuer: str("iss"), Subject: str("sub"), Email: str("email"),
		EmailVerified: claims["email_verified"], XmsEdov: claims["xms_edov"],
		Name: str("name"), UsernameClaim: str(uc),
		TID: str("tid"), OID: str("oid"), Claims: claims,
	}
	id.AMR = amrClaim(claims["amr"])
	gc := p.groupsClaim()
	if v, ok := claims[gc]; ok {
		id.Groups = ClaimValues(v)
	} else if names, ok := claims["_claim_names"].(map[string]any); ok {
		if _, over := names[gc]; over {
			// Overage: the groups live behind Graph. lumi never follows
			// the URL in _claim_sources (T3); for Entra it asks Graph
			// with its own app-only token; a failure (or any other
			// vendor) fails closed when the provider has mappings.
			id.Overage = true
			if p.Config.Vendor == "entra" {
				if gs, err := s.graphGroups(ctx, d, p, secret, str("oid")); err == nil {
					id.Groups, id.Overage = gs, false
				} else {
					s.opts.Logger.Warn().Str("provider", p.Slug).Err(err).Msg("sso: graph overage failed")
				}
			}
		}
	}
	return id, nil
}

// emailDomainOK is the JIT email allow-list rule checked on every login
// when JIT relies on it (§9.6).
func emailDomainOK(p ProviderRow, verified string) bool {
	if !p.Config.JIT || len(p.Config.AllowedEmailDomains) == 0 {
		return true
	}
	return verified != "" && domainAllowed(p.rules(), verified)
}

func (s *Service) finish(ctx context.Context, p ProviderRow, st State, id identity, ip string) (string, error) {
	back := func(frag string) string { return st.ReturnTo + "#" + frag }
	refuse := func(code, reason string) (string, error) {
		s.record(ctx, nil, ActionLoginFailed, map[string]any{"provider": p.Slug, "reason": reason, "subject": last4(id.Subject)}, ip)
		return back("sso_error=" + code), nil
	}
	rules := p.rules()
	verified := VerifiedEmail(rules, Identity{Email: id.Email, EmailVerified: id.EmailVerified, XmsEdov: id.XmsEdov})
	proven := PersonDomain(rules, id.Claims).Domain
	// admit is step 4 of §10.1: what happens to an identity nobody has.
	admit := func(create func(groups []uuid.UUID, admitted *string) (string, error)) (string, error) {
		a := Admit(rules, p.ruleSet(), p.AccessRequests, false, id.Claims)
		switch {
		case a.Outcome == "request":
			return s.requestAccess(ctx, p, id, verified, proven, refuse)
		case a.Outcome == "create" && len(p.Rules) > 0:
			groups := []uuid.UUID{}
			for _, g := range a.Groups {
				groups = append(groups, uuid.MustParse(g))
			}
			return create(groups, &proven)
		case a.Outcome == "create":
			return create(nil, nil)
		case len(p.Rules) > 0:
			return refuse("sso_not_provisioned", "rule_block")
		}
		return refuse("sso_not_provisioned", "not_provisioned")
	}
	if !emailDomainOK(p, verified) {
		row, err := s.store.FindIdentity(ctx, id.Issuer, id.Subject)
		unknown := errors.Is(err, domain.ErrNotFound) && st.LinkUserID == nil
		switch {
		case err == nil && row.ProviderID == p.ID && row.admits(proven):
			// An administrator or a rule let this identity in.
		case unknown && len(p.Rules) > 0:
			// The rules, not the list, decide about a new account.
		case unknown:
			return admit(func([]uuid.UUID, *string) (string, error) {
				return refuse("sso_not_provisioned", "email_domain")
			})
		default:
			return refuse("sso_not_provisioned", "email_domain")
		}
	}
	mappings, err := s.store.ListMappings(ctx, p.ID)
	if err != nil {
		return "", err
	}
	if id.Overage && len(mappings) > 0 {
		return refuse("sso_groups_unavailable", "groups_overage")
	}

	// Build the reference inputs from the rows that can matter.
	linked := []Linked{}
	accounts := []Account{}
	seen := map[uuid.UUID]bool{}
	addUser := func(u UserInfo) {
		if seen[u.ID] {
			return
		}
		seen[u.ID] = true
		state := "active"
		if u.Disabled {
			state = "disabled"
		}
		accounts = append(accounts, Account{Username: u.ID.String(), Email: u.Email, State: state})
		if rows, err := s.store.IdentitiesOfUser(ctx, u.ID); err == nil {
			for _, r := range rows {
				if r.ConfirmedAt == nil {
					continue
				}
				slug := ""
				if r.ProviderID == p.ID {
					slug = p.Slug
				}
				linked = append(linked, Linked{Provider: slug, Issuer: r.Issuer, Subject: r.Subject, User: r.UserID.String()})
			}
		}
	}
	userOf := func(uid uuid.UUID) {
		if u, err := s.store.UserInfo(ctx, uid); err == nil {
			addUser(u)
		}
	}
	existing, ferr := s.store.FindIdentity(ctx, id.Issuer, id.Subject)
	if ferr == nil && existing.ConfirmedAt == nil {
		// A request's link that its user did not confirm in 7 days no
		// longer holds the identity (§7.4).
		if err := s.store.ExpireRequestLinks(ctx); err != nil {
			return "", err
		}
		existing, ferr = s.store.FindIdentity(ctx, id.Issuer, id.Subject)
	}
	switch {
	case ferr == nil && existing.ProviderID != p.ID:
		// The link belongs to the provider it was made with: a second
		// provider that names the same issuer inherits nobody.
		return refuse(map[bool]string{true: "identity_in_use", false: "sso_not_provisioned"}[st.LinkUserID != nil], "linked_elsewhere")
	case ferr == nil && existing.ConfirmedAt != nil:
		userOf(existing.UserID)
	case ferr == nil:
		// A pending pre-link (§7.4) holds the identity but does not sign
		// in until the user confirms it.
		return refuse("sso_not_provisioned", "prelink_pending")
	case !errors.Is(ferr, domain.ErrNotFound):
		return "", ferr
	}
	linkUser := ""
	if st.LinkUserID != nil {
		linkUser = st.LinkUserID.String()
		userOf(*st.LinkUserID)
	}
	if verified != "" && p.Config.EmailLinking {
		if us, err := s.store.ActiveUsersByEmail(ctx, verified); err == nil {
			for _, u := range us {
				addUser(u)
			}
		}
	}
	out := Resolve(rules, Identity{Issuer: id.Issuer, Subject: id.Subject, Email: id.Email, EmailVerified: id.EmailVerified, XmsEdov: id.XmsEdov}, linked, accounts, linkUser)
	if st.LinkUserID != nil && out.Outcome != "link" {
		// A link flow never signs anyone in: an identity already linked
		// to this account is a no-op, anything else is in use.
		if out.Outcome == "login" && out.User == linkUser {
			return back("sso_linked=1"), nil
		}
		return refuse("identity_in_use", "identity_in_use")
	}

	switch out.Outcome {
	case "login":
		uid := uuid.MustParse(out.User)
		if e := s.checkStableSubject(ctx, p, existing, id); e != nil {
			return refuse(e.Code, e.Reason)
		}
		if existing.AdmittedDomain != nil && existing.LastLoginAt == nil {
			// An administrator made the account; the person accepts the
			// terms by signing in, as in JIT (§16.3).
			if err := s.store.RecordFirstConsent(ctx, uid, s.consent(p, ip)); err != nil {
				return "", err
			}
		}
		_ = s.store.TouchIdentity(ctx, existing.ID)
		if err := s.syncGroups(ctx, p, uid, id, mappings); err != nil {
			return "", err
		}
		return s.handoff(ctx, p, st, uid, id, ip)
	case "link":
		// Never link here (link CSRF): the browser that came back may not
		// belong to the person who started the link. Park the identity;
		// the initiating session completes it with its PKCE verifier
		// (POST /api/auth/sso/link/complete, §10.2).
		if st.LinkSessionRef == "" {
			return refuse("sso_state_invalid", "link_without_session")
		}
		code, err := randomToken(32)
		if err != nil {
			return "", err
		}
		if err := s.store.CreatePendingLink(ctx, PendingLink{
			CodeHash: sha(code), ProviderID: p.ID, Issuer: id.Issuer, Subject: id.Subject,
			UserID: uuid.MustParse(out.User), SessionRef: st.LinkSessionRef, ClientChallenge: st.ClientChallenge,
			ExpiresAt: s.now().UTC().Add(LinkTicketTTL),
		}); err != nil {
			return "", err
		}
		return back("sso_link=" + code), nil
	case "link_confirm_required":
		ticket, _ := randomToken(32)
		err := s.store.CreateLinkTicket(ctx, LinkTicket{
			TicketHash: sha(ticket), ProviderID: p.ID, Issuer: id.Issuer, Subject: id.Subject,
			UserID: uuid.MustParse(out.User), Client: st.Client, ClientChallenge: st.ClientChallenge,
			ExpiresAt: s.now().UTC().Add(LinkTicketTTL),
		})
		if err != nil {
			return "", err
		}
		return back("sso_error=link_confirm_required&sso_pending=" + ticket), nil
	case "identity_in_use":
		return refuse("identity_in_use", "identity_in_use")
	}
	if !errors.Is(ferr, domain.ErrNotFound) {
		return refuse("sso_not_provisioned", "not_provisioned") // a disabled account
	}
	return admit(func(groups []uuid.UUID, admitted *string) (string, error) {
		uid, err := s.provision(ctx, p, id, verified, ip, groups, admitted)
		if err != nil {
			var e *Error
			if errors.As(err, &e) {
				return refuse(e.Code, nz(e.Reason, e.Code))
			}
			return "", err
		}
		if row, err := s.store.FindIdentity(ctx, id.Issuer, id.Subject); err == nil {
			if e := s.checkStableSubject(ctx, p, row, id); e != nil {
				return refuse(e.Code, e.Reason)
			}
		}
		if err := s.syncGroups(ctx, p, uid, id, mappings); err != nil {
			return "", err
		}
		return s.handoff(ctx, p, st, uid, id, ip)
	})
}

func (s *Service) handoff(ctx context.Context, p ProviderRow, st State, uid uuid.UUID, id identity, ip string) (string, error) {
	now := s.now().UTC()
	rootExp := now.Add(s.SSOSessionTTL(ctx))
	audit := map[string]any{"provider": p.Slug, "subject": last4(id.Subject)}
	// MFA (§13.3, T22): the IdP's MFA counts only for a provider trusted
	// for it whose ID token says so in amr; GitHub never counts.
	if idpMFA(p, id.AMR) {
		audit["mfa"] = "idp"
		s.record(ctx, &uid, ActionLogin, audit, ip)
		return s.issueHandoff(ctx, p, uid, st.ClientChallenge, rootExp, now, "", st.ReturnTo)
	}
	challenged, enrol, err := s.auth.SSOMFAState(ctx, uid)
	if err != nil {
		return "", err
	}
	if challenged {
		// No handoff yet: the app passes a lumi factor at
		// POST /api/auth/sso/mfa, which issues the handoff with this
		// SSO lineage.
		ch, err := s.mfaChallenge(ctx, uid, st.Client, ssoBound{Kind: "login", Provider: p.ID, Challenge: st.ClientChallenge, RootExpires: rootExp, AuthAt: now})
		if err != nil {
			return "", err
		}
		return st.ReturnTo + "#sso_mfa=" + url.QueryEscape(ch.Token) + "&sso_methods=" + url.QueryEscape(strings.Join(ch.Methods, ",")), nil
	}
	restricted := ""
	if enrol {
		restricted = domain.SessionRestrictedMFAEnrolment
		audit["mfa"] = "enrolment_only"
	}
	s.record(ctx, &uid, ActionLogin, audit, ip)
	return s.issueHandoff(ctx, p, uid, st.ClientChallenge, rootExp, now, restricted, st.ReturnTo)
}

func (s *Service) issueHandoff(ctx context.Context, p ProviderRow, uid uuid.UUID, challenge string, rootExp, authAt time.Time, restricted, returnTo string) (string, error) {
	code, err := s.auth.IssueSSOHandoffWith(ctx, uid, challenge, "sso:"+p.Slug, rootExp, auth.SSOHandoffOpts{AuthenticatedAt: &authAt, Restricted: restricted})
	if err != nil {
		return "", err
	}
	if returnTo == "" {
		return code, nil
	}
	return returnTo + "#sso=" + code, nil
}

// provision creates a just-in-time account (§10.3) in groups, as a plain
// member. admitted is the domain a rule let in (nil: plain JIT). An
// identity an administrator blocked never gets one.
func (s *Service) provision(ctx context.Context, p ProviderRow, id identity, verified, ip string, groups []uuid.UUID, admitted *string) (uuid.UUID, error) {
	email := id.Email
	if verified == "" {
		email = ""
	} else if us, err := s.store.ActiveUsersByEmail(ctx, verified); err == nil && len(us) > 0 {
		email = "" // never attach, and never take an email another account holds
	}
	pw, _ := randomToken(32)
	hash, err := s.auth.HashPassword(pw)
	if err != nil {
		return uuid.Nil, err
	}
	name := PersonName(id.Name)
	if len([]rune(name)) > 80 {
		name = string([]rune(name)[:80])
	}
	now := s.now().UTC()
	var u domain.User
	err = s.withFreeUsername(ctx, Claims{UsernameClaim: id.UsernameClaim, Email: id.Email, Name: id.Name}, func(username string) (err error) {
		u, err = s.store.CreateJITUser(ctx, NewUser{
			Username: username, PasswordHash: hash, DisplayName: name, Email: email, OrgRole: p.Config.DefaultOrgRole, Groups: groups, ProviderUpdatedAt: p.UpdatedAt,
		}, IdentityRow{ProviderID: p.ID, Issuer: id.Issuer, Subject: id.Subject, ConfirmedAt: &now, LastLoginAt: &now, AdmittedDomain: admitted},
			s.consent(p, ip))
		return err
	})
	if errors.Is(err, domain.ErrConflict) {
		return uuid.Nil, fail(http.StatusConflict, "identity_in_use")
	}
	if err != nil {
		return uuid.Nil, err
	}
	uid := u.ID
	entry := map[string]any{"provider": p.Slug, "subject": last4(id.Subject), "username": u.Username}
	if admitted != nil {
		entry["rule"], entry["groups"] = *admitted, groups
	}
	s.record(ctx, &uid, ActionProvision, entry, ip)
	return u.ID, nil
}

// usernameTries bounds withFreeUsername. Each failed try means that somebody
// else got an account in that moment.
const usernameTries = 20

// withFreeUsername calls create with a derived username until no other new
// account took that name first (create answers ErrUsernameTaken).
func (s *Service) withFreeUsername(ctx context.Context, claims Claims, create func(username string) error) error {
	for try := 1; ; try++ {
		username, err := s.freeUsername(ctx, claims)
		if err != nil {
			return err
		}
		if err := create(username); !errors.Is(err, ErrUsernameTaken) || try == usernameTries {
			return err
		}
	}
}

// freeUsername derives a username nobody has (§10.3). When every numbered
// name is taken it ends in random digits instead.
func (s *Service) freeUsername(ctx context.Context, claims Claims) (string, error) {
	var taken []string
	for range MaxSuffix + 2 {
		u, code := DeriveUsername(claims, taken)
		if code != "" {
			break
		}
		t, err := s.store.UsernameTaken(ctx, u)
		if err != nil {
			return "", err
		}
		if !t {
			return u, nil
		}
		taken = append(taken, u)
	}
	const digits = 8
	stem, _ := DeriveUsername(claims, nil)
	if len(stem) > MaxUsername-1-digits {
		stem = strings.Trim(stem[:MaxUsername-1-digits], "-._")
	}
	return stem + "-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:digits], nil
}

func (s *Service) consent(p ProviderRow, ip string) domain.Consent {
	return domain.Consent{TosVersion: nz(s.opts.TosVersion, "sso:"+p.Slug), PrivacyVersion: nz(s.opts.PrivacyVersion, "sso:"+p.Slug),
		AcceptedAt: s.now().UTC(), IP: strPtr(ip)}
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// syncGroups applies the provider's mappings on every login (§10.4):
// exact, case-sensitive values of the configured claim only; member role
// only.
func (s *Service) syncGroups(ctx context.Context, p ProviderRow, uid uuid.UUID, id identity, mappings []MappingRow) error {
	if len(mappings) == 0 {
		return nil
	}
	claim := p.groupsClaim()
	want := []uuid.UUID{}
	seen := map[uuid.UUID]bool{}
	for _, m := range mappings {
		if m.Claim != claim && !(p.Kind == "github" && m.Claim == "teams") {
			continue
		}
		for _, v := range id.Groups {
			if v == m.Value && !seen[m.GroupID] {
				seen[m.GroupID] = true
				want = append(want, m.GroupID)
			}
		}
	}
	added, removed, err := s.store.SyncGroups(ctx, uid, p.ID, want)
	if err != nil {
		return err
	}
	if added+removed > 0 {
		s.record(ctx, &uid, ActionGroupSync, map[string]any{"provider": p.Slug, "added": added, "removed": removed}, "")
	}
	return nil
}

// ---- link confirm --------------------------------------------------------------

// LinkConfirmInput is POST /api/auth/sso/link/confirm.
type LinkConfirmInput struct {
	Ticket    string
	Username  string
	Password  string
	Verifier  string // the app's PKCE verifier of the start
	Label     string
	IP        string
	UserAgent string
}

// LinkConfirm proves the local account's password, links the identity
// and signs in (§10.1 step 3). A wrong password counts toward the
// account's lockout. The ticket is single use.
func (s *Service) LinkConfirm(ctx context.Context, in LinkConfirmInput) (domain.Session, error) {
	invalid := fail(http.StatusUnauthorized, "invalid_credentials")
	if in.Ticket == "" || len(in.Ticket) > 256 {
		return domain.Session{}, invalid
	}
	t, err := s.store.ConsumeLinkTicket(ctx, sha(in.Ticket))
	if err != nil || !t.ExpiresAt.After(s.now()) {
		return domain.Session{}, invalid
	}
	if subtle.ConstantTimeCompare([]byte(pkceS256(in.Verifier)), []byte(t.ClientChallenge)) != 1 {
		return domain.Session{}, invalid
	}
	p, err := s.usable(ctx, t.ProviderID)
	if err != nil {
		return domain.Session{}, err
	}
	u, err := s.auth.VerifyPassword(ctx, auth.LoginInput{Username: in.Username, Password: in.Password, IP: in.IP, UserAgent: in.UserAgent, Client: t.Client})
	if err != nil {
		if errors.Is(err, domain.ErrRateLimited) {
			return domain.Session{}, fail(http.StatusTooManyRequests, "rate_limited")
		}
		return domain.Session{}, invalid
	}
	if u.ID != t.UserID {
		return domain.Session{}, invalid
	}
	// The password alone never skips a lumi factor (§13.3, T22): with a
	// factor, nothing is linked until it is passed at
	// POST /api/auth/sso/mfa (401 mfa_required here, as a password login).
	challenged, enrol, err := s.auth.SSOMFAState(ctx, u.ID)
	if err != nil {
		return domain.Session{}, err
	}
	now := s.now().UTC()
	if challenged {
		ch, err := s.mfaChallenge(ctx, u.ID, t.Client, ssoBound{Kind: "link", Provider: p.ID, Challenge: t.ClientChallenge,
			RootExpires: now.Add(s.SSOSessionTTL(ctx)), AuthAt: now, Issuer: t.Issuer, Subject: t.Subject})
		if err != nil {
			return domain.Session{}, err
		}
		return domain.Session{}, ch
	}
	if err := s.store.LinkIdentity(ctx, IdentityRow{UserID: u.ID, ProviderID: p.ID, Issuer: t.Issuer, Subject: t.Subject, ConfirmedAt: &now, LastLoginAt: &now}); err != nil {
		if errors.Is(err, domain.ErrConflict) {
			return domain.Session{}, fail(http.StatusConflict, "identity_in_use")
		}
		return domain.Session{}, err
	}
	uid := u.ID
	s.record(ctx, &uid, ActionLink, map[string]any{"provider": p.Slug, "subject": last4(t.Subject), "via": "email_offer"}, in.IP)
	re := now.Add(s.SSOSessionTTL(ctx))
	lin := auth.Lineage{AuthMethod: "sso:" + p.Slug, RootExpiresAt: &re}
	if enrol {
		lin.Restricted = domain.SessionRestrictedMFAEnrolment
	}
	return s.auth.IssueSessionWithLineage(ctx, u.ID, t.Client, lin)
}

// ---- identities of the signed-in user (§10.2) -----------------------------------

// MyIdentity is GET /api/users/me/identities.
type MyIdentity struct {
	ID          uuid.UUID  `json:"id"`
	Provider    string     `json:"provider"`
	Issuer      string     `json:"issuer"`
	Subject     string     `json:"subject_hint"`
	LinkedAt    time.Time  `json:"linked_at"`
	LastLoginAt *time.Time `json:"last_login_at"`
	Pending     bool       `json:"pending,omitempty"`
}

func (s *Service) MyIdentities(ctx context.Context, user uuid.UUID) ([]MyIdentity, error) {
	rows, err := s.store.IdentitiesOfUser(ctx, user)
	if err != nil {
		return nil, err
	}
	names := map[uuid.UUID]string{}
	if ps, err := s.store.ListProviders(ctx); err == nil {
		for _, p := range ps {
			names[p.ID] = p.Slug
		}
	}
	out := []MyIdentity{}
	for _, r := range rows {
		out = append(out, MyIdentity{ID: r.ID, Provider: names[r.ProviderID], Issuer: r.Issuer, Subject: last4(r.Subject),
			LinkedAt: r.LinkedAt, LastLoginAt: r.LastLoginAt, Pending: r.ConfirmedAt == nil})
	}
	return out, nil
}

// Unlink removes an identity unless it is the account's only sign-in.
func (s *Service) Unlink(ctx context.Context, user, id uuid.UUID, ip string) error {
	pw, n, err := s.store.UserSignInMethods(ctx, user)
	if err != nil {
		return err
	}
	if !pw && n <= 1 {
		return fail(http.StatusConflict, "last_sign_in_method")
	}
	prov := s.identityProvider(ctx, user, id)
	if err := s.store.DeleteIdentity(ctx, user, id); err != nil {
		return err
	}
	if prov != uuid.Nil {
		s.endIdentityExchange(ctx, user, prov)
	}
	s.record(ctx, &user, ActionUnlink, map[string]any{"identity": id.String()}, ip)
	return nil
}

// CompleteLink is POST /api/auth/sso/link/complete: the session that
// started the link redeems the code from the callback with its PKCE
// verifier; only then is the identity linked (§10.2, link CSRF).
func (s *Service) CompleteLink(ctx context.Context, sess domain.Session, code, verifier, ip string) error {
	invalid := fail(http.StatusBadRequest, "sso_link_invalid")
	if code == "" || len(code) > 256 {
		return invalid
	}
	l, err := s.store.ConsumePendingLink(ctx, sha(code))
	if err != nil || !l.ExpiresAt.After(s.now()) {
		return invalid
	}
	if subtle.ConstantTimeCompare([]byte(l.SessionRef), []byte(auth.SessionRef(sess.Token))) != 1 ||
		l.UserID != sess.UserID ||
		subtle.ConstantTimeCompare([]byte(pkceS256(verifier)), []byte(l.ClientChallenge)) != 1 {
		return invalid
	}
	p, err := s.usable(ctx, l.ProviderID)
	if err != nil {
		return err
	}
	now := s.now().UTC()
	if err := s.store.LinkIdentity(ctx, IdentityRow{UserID: l.UserID, ProviderID: p.ID, Issuer: l.Issuer, Subject: l.Subject, ConfirmedAt: &now, LastLoginAt: &now}); err != nil {
		if errors.Is(err, domain.ErrConflict) {
			return fail(http.StatusConflict, "identity_in_use")
		}
		return err
	}
	uid := l.UserID
	s.record(ctx, &uid, ActionLink, map[string]any{"provider": p.Slug, "subject": last4(l.Subject)}, ip)
	return nil
}

// identityProvider is the provider of one of user's identities (Nil when
// unknown).
func (s *Service) identityProvider(ctx context.Context, user, id uuid.UUID) uuid.UUID {
	rows, err := s.store.IdentitiesOfUser(ctx, user)
	if err != nil {
		return uuid.Nil
	}
	for _, r := range rows {
		if r.ID == id {
			return r.ProviderID
		}
	}
	return uuid.Nil
}
