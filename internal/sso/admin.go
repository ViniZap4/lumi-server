package sso

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Admin side of providers, mappings and policies
// (docs/SPEC-ENTERPRISE.md §12, §15.1). Secrets are write-only: no
// answer carries one.

// Actor is who changes provider configuration.
type Actor struct {
	UserID       *uuid.UUID // the panel user, nil for an lpa_ token
	AdminTokenID uuid.UUID
	IsSession    bool
	// StepUp reports a fresh step-up, or an lpa_ token (minted on the
	// host, it counts as stepped up).
	StepUp bool
	IP     string
}

// ProviderInput creates or updates a provider. Nil pointers keep the
// current value on update.
type ProviderInput struct {
	Slug         *string   `json:"slug"`
	DisplayName  *string   `json:"display_name"`
	Kind         *string   `json:"kind"`
	Issuer       *string   `json:"issuer"`
	DiscoveryURL *string   `json:"discovery_url"`
	ClientID     *string   `json:"client_id"`
	ClientSecret *string   `json:"client_secret"`
	Scopes       *[]string `json:"scopes"`
	Config       *Config   `json:"config"`
	Enabled      *bool     `json:"enabled"`
	// AccessRequests and Rules decide who gets an account (access.go);
	// Rules is replaced as a whole.
	AccessRequests *bool       `json:"access_requests"`
	Rules          *RulesInput `json:"rules"`
}

// ProviderView is a provider as the admin API shows it.
type ProviderView struct {
	ID              uuid.UUID `json:"id"`
	Slug            string    `json:"slug"`
	DisplayName     string    `json:"display_name"`
	Kind            string    `json:"kind"`
	Issuer          string    `json:"issuer"`
	DiscoveryURL    string    `json:"discovery_url,omitempty"`
	ClientID        string    `json:"client_id"`
	ClientSecretSet bool      `json:"client_secret_set"`
	Scopes          []string  `json:"scopes"`
	Config          Config    `json:"config"`
	Enabled         bool      `json:"enabled"`
	Icon            string    `json:"icon"`
	AccessRequests  bool      `json:"access_requests"`
	Rules           RulesView `json:"rules"`
	Status          string    `json:"status"` // ok | secret_unavailable | disabled
	CallbackURL     string    `json:"callback_url"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func (s *Service) view(p ProviderRow) ProviderView {
	st := "ok"
	switch {
	case !p.Enabled:
		st = "disabled"
	case !s.opts.Secrets.Available():
		st = "secret_unavailable"
	case p.SecretEnc != nil:
		if _, err := s.opts.Secrets.Open("identity_providers", p.ID.String(), "client_secret_enc", p.SecretEnc); err != nil {
			st = "secret_unavailable"
		}
	}
	scopes := p.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	return ProviderView{ID: p.ID, Slug: p.Slug, DisplayName: p.DisplayName, Kind: p.Kind, Issuer: p.Issuer,
		DiscoveryURL: p.DiscoveryURL, ClientID: p.ClientID, ClientSecretSet: p.SecretEnc != nil, Scopes: scopes,
		Config: p.Config, Enabled: p.Enabled, Icon: p.icon(), AccessRequests: p.AccessRequests, Rules: p.rulesView(), Status: st, CallbackURL: s.redirectURI(p), CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt}
}

func (s *Service) ListProviderViews(ctx context.Context) ([]ProviderView, error) {
	ps, err := s.store.ListProviders(ctx)
	if err != nil {
		return nil, err
	}
	out := []ProviderView{}
	for _, p := range ps {
		out = append(out, s.view(p))
	}
	return out, nil
}

func (s *Service) GetProviderView(ctx context.Context, id uuid.UUID) (ProviderView, error) {
	p, err := s.store.GetProvider(ctx, id)
	if err != nil {
		return ProviderView{}, err
	}
	return s.view(p), nil
}

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func bad(detail string) error {
	return &Error{Status: http.StatusUnprocessableEntity, Code: "invalid", Reason: detail}
}

// validate checks a provider row before saving.
func (s *Service) validate(p *ProviderRow) error {
	if !slugRe.MatchString(p.Slug) {
		return bad("slug")
	}
	if n := len([]rune(strings.TrimSpace(p.DisplayName))); n < 1 || n > 120 {
		return bad("display_name")
	}
	switch p.Kind {
	case "oidc", "github":
	case "saml":
		return &Error{Status: http.StatusUnprocessableEntity, Code: "not_supported", Reason: "saml is reserved"}
	default:
		return bad("kind")
	}
	if p.Kind == "github" && p.Issuer == "" {
		p.Issuer = githubDotCom
	}
	if err := CheckURL(p.Issuer); err != nil {
		return bad("issuer must be https")
	}
	if u, _ := url.Parse(p.Issuer); u != nil && (u.RawQuery != "" || u.Fragment != "") {
		return bad("issuer")
	}
	if p.DiscoveryURL != "" {
		if p.Kind != "oidc" || CheckURL(p.DiscoveryURL) != nil {
			return bad("discovery_url must be https")
		}
	}
	if strings.Contains(p.Issuer, "{tenantid}") && (p.Config.Vendor != "entra" || len(p.Config.AllowedTenants) == 0) {
		// Multi-tenant Entra needs allowed_tenants (§9.6, T2).
		return &Error{Status: http.StatusUnprocessableEntity, Code: "tenant_not_allowed", Reason: "multi-tenant issuer needs allowed_tenants"}
	}
	if n := len(p.ClientID); n < 1 || n > 512 {
		return bad("client_id")
	}
	switch p.Config.Vendor {
	case "", "generic", "entra", "google", "keycloak", "authentik":
	default:
		return bad("config.vendor")
	}
	switch p.Config.DefaultOrgRole {
	case "", "member", "guest":
	default:
		return bad("config.default_org_role")
	}
	if p.Kind == "github" {
		f := false
		p.Config.TrustIdPMFA = &f // forced false (§9.1)
	}
	if code := ValidateConfig(p.rules()); code != "" {
		return &Error{Status: http.StatusUnprocessableEntity, Code: code}
	}
	if len(p.Rules) > 0 && strings.TrimRight(p.Issuer, "/") == "https://accounts.google.com" && p.Config.Vendor != "google" {
		// Only vendor google makes the rules ask for hd (PersonDomain).
		return bad("config.vendor")
	}
	if len(p.Rules) > 0 && p.Kind == "oidc" && p.Config.Vendor == "entra" && len(p.Config.AllowedTenants) == 0 {
		// Entra proves a domain only inside a known tenant.
		return &Error{Status: http.StatusUnprocessableEntity, Code: "rules_need_tenants"}
	}
	if len(p.Scopes) > 16 {
		return bad("scopes")
	}
	// Token exchange (§9.12.2, §9.12.4).
	if len(p.Config.ExchangeAudiences) > 4 {
		return bad("config.exchange_audiences")
	}
	for _, a := range p.Config.ExchangeAudiences {
		if a == "" || len(a) > 512 {
			return bad("config.exchange_audiences")
		}
	}
	switch p.Config.StableSubject {
	case "", StableSubjectSub, StableSubjectEntraID:
	default:
		return bad("config.stable_subject")
	}
	if p.Config.Vendor == "entra" {
		p.Config.StableSubject = StableSubjectEntraID // forced (§9.12.4)
	}
	return nil
}

func apply(p *ProviderRow, in ProviderInput) {
	set := func(dst *string, v *string) {
		if v != nil {
			*dst = strings.TrimSpace(*v)
		}
	}
	set(&p.Slug, in.Slug)
	set(&p.DisplayName, in.DisplayName)
	set(&p.Kind, in.Kind)
	set(&p.Issuer, in.Issuer)
	set(&p.DiscoveryURL, in.DiscoveryURL)
	set(&p.ClientID, in.ClientID)
	if in.Scopes != nil {
		p.Scopes = *in.Scopes
	}
	if in.Config != nil {
		p.Config = *in.Config
	}
	if in.Enabled != nil {
		p.Enabled = *in.Enabled
	}
	if in.AccessRequests != nil {
		p.AccessRequests = *in.AccessRequests
	}
}

func (s *Service) sealSecret(p *ProviderRow, secret *string) error {
	if secret == nil {
		return nil
	}
	if *secret == "" {
		p.SecretEnc, p.SecretKeyID = nil, ""
		return nil
	}
	if len(*secret) > 4096 {
		return bad("client_secret")
	}
	enc, kid, err := s.opts.Secrets.Seal("identity_providers", p.ID.String(), "client_secret_enc", []byte(*secret))
	if err != nil {
		return fail(http.StatusConflict, "secret_key_missing")
	}
	p.SecretEnc, p.SecretKeyID = enc, kid
	return nil
}

// CreateProvider saves a provider; refused without LUMI_SECRET_KEY.
func (s *Service) CreateProvider(ctx context.Context, a Actor, in ProviderInput) (ProviderView, error) {
	if !s.opts.Secrets.Available() {
		return ProviderView{}, fail(http.StatusConflict, "secret_key_missing")
	}
	p := ProviderRow{ID: uuid.New(), CreatedBy: a.UserID, AccessRequests: true, RulesUnmatched: "ask"}
	apply(&p, in)
	if err := p.setRules(in.Rules); err != nil {
		return ProviderView{}, err
	}
	if err := s.validate(&p); err != nil {
		return ProviderView{}, err
	}
	if err := s.sealSecret(&p, in.ClientSecret); err != nil {
		return ProviderView{}, err
	}
	out, err := s.store.CreateProvider(ctx, p)
	if err != nil {
		if errors.Is(err, domain.ErrConflict) {
			return ProviderView{}, fail(http.StatusConflict, "slug_taken")
		}
		return ProviderView{}, err
	}
	entry := map[string]any{"provider": out.Slug, "kind": out.Kind, "enabled": out.Enabled, "admin_token": a.AdminTokenID.String()}
	auditRules(entry, ProviderRow{AccessRequests: true, RulesUnmatched: "ask"}, out)
	s.record(ctx, a.UserID, ActionIdPCreate, entry, a.IP)
	return s.view(out), nil
}

// apiToken reports an lpa_ token: no session, so no person, unlike the
// terminal, which has no token at all.
func (a Actor) apiToken() bool { return !a.IsSession && a.AdminTokenID != uuid.Nil }

// changesWhoSignsIn reports a change to where the provider's identities
// come from, or to who gets in through it and as whom. Whoever controls
// that can sign in as every linked account.
func changesWhoSignsIn(old, p ProviderRow) bool {
	c, d := old.Config, p.Config
	return old.Kind != p.Kind || old.Issuer != p.Issuer || old.DiscoveryURL != p.DiscoveryURL || old.ClientID != p.ClientID ||
		c.Vendor != d.Vendor || c.StableSubject != d.StableSubject || !slices.Equal(c.ExchangeAudiences, d.ExchangeAudiences) ||
		c.AllowAdminLogin != d.AllowAdminLogin || c.EmailLinking != d.EmailLinking || c.JITUnrestricted != d.JITUnrestricted ||
		!sameFlag(c.TrustIdPMFA, d.TrustIdPMFA)
}

func sameFlag(a, b *bool) bool { return a == b || a != nil && b != nil && *a == *b }

// UpdateProvider changes a provider. An API token cannot change who signs
// in through one that has linked identities (ErrSessionRequired).
// Disabling it ends every session
// rooted in it, derived ones included (§9.8, T2, T28).
func (s *Service) UpdateProvider(ctx context.Context, a Actor, id uuid.UUID, in ProviderInput) (ProviderView, error) {
	if !s.opts.Secrets.Available() {
		return ProviderView{}, fail(http.StatusConflict, "secret_key_missing")
	}
	p, err := s.store.GetProvider(ctx, id)
	if err != nil {
		return ProviderView{}, err
	}
	old := p
	wasEnabled, oldSlug := p.Enabled, p.Slug
	apply(&p, in)
	if err := p.setRules(in.Rules); err != nil {
		return ProviderView{}, err
	}
	if in.Kind != nil && p.Kind != "" {
		cur, _ := s.store.GetProvider(ctx, id)
		if cur.Kind != p.Kind {
			return ProviderView{}, bad("kind cannot change")
		}
	}
	// Only turning it off is always accepted, even for a row saved before
	// a rule that would refuse it now.
	off := old
	off.Enabled = false
	if in.ClientSecret != nil || !reflect.DeepEqual(off, p) {
		if err := s.validate(&p); err != nil {
			return ProviderView{}, err
		}
	}
	if a.apiToken() && (in.ClientSecret != nil || changesWhoSignsIn(old, p)) {
		n, err := s.store.CountIdentities(ctx, id)
		if err != nil {
			return ProviderView{}, err
		}
		if n > 0 {
			return ProviderView{}, domain.ErrSessionRequired
		}
	}
	if wasEnabled && !p.Enabled {
		if err := s.lastProviderGuard(ctx, id); err != nil {
			return ProviderView{}, err
		}
	}
	if err := s.sealSecret(&p, in.ClientSecret); err != nil {
		return ProviderView{}, err
	}
	if err := s.store.UpdateProvider(ctx, p, in.Rules != nil); err != nil {
		if errors.Is(err, domain.ErrConflict) {
			return ProviderView{}, fail(http.StatusConflict, "slug_taken")
		}
		return ProviderView{}, err
	}
	s.oidc.forget(id)
	ended := 0
	if wasEnabled && !p.Enabled || oldSlug != p.Slug {
		ended = s.endSessions(ctx, "sso:"+oldSlug)
	}
	if wasEnabled && !p.Enabled {
		pid := p.ID
		ended += s.endExchange(ctx, ExchangeSessionFilter{Provider: &pid}, "provider_disabled", map[string]any{"provider": p.Slug})
	}
	entry := map[string]any{"provider": p.Slug, "enabled": p.Enabled,
		"secret_changed": in.ClientSecret != nil, "sessions_ended": ended, "admin_token": a.AdminTokenID.String()}
	auditRules(entry, old, p)
	s.record(ctx, a.UserID, ActionIdPUpdate, entry, a.IP)
	return s.view(p), nil
}

// DeleteProvider removes a provider, its identities, mappings and
// sessions.
func (s *Service) DeleteProvider(ctx context.Context, a Actor, id uuid.UUID) error {
	p, err := s.store.GetProvider(ctx, id)
	if err != nil {
		return err
	}
	if p.Enabled {
		if err := s.lastProviderGuard(ctx, id); err != nil {
			return err
		}
	}
	// Clear the provider marks on group rows first (no FK from
	// group_members to providers).
	if ms, err := s.store.ListMappings(ctx, id); err == nil {
		for _, m := range ms {
			_ = s.store.ClearMappingMarks(ctx, id, m.GroupID)
		}
	}
	// The provider's exchange sessions end in the delete's transaction
	// (the client rows cascade with it), so a session committed while
	// the delete waited still reaches the streams (§9.12.9).
	if s.ex != nil {
		ended, err := s.ex.store.DeleteProviderEndingExchange(ctx, id)
		if err != nil {
			return err
		}
		s.closeEnded(ended)
		if len(ended) > 0 {
			s.record(ctx, nil, ActionExchangeSessionsEnded, map[string]any{"provider": p.Slug, "count": len(ended), "cause": "provider_deleted"}, "")
		}
	} else if err := s.store.DeleteProvider(ctx, id); err != nil {
		return err
	}
	s.oidc.forget(id)
	ended := s.endSessions(ctx, "sso:"+p.Slug)
	s.record(ctx, a.UserID, ActionIdPDelete, map[string]any{"provider": p.Slug, "sessions_ended": ended, "admin_token": a.AdminTokenID.String()}, a.IP)
	return nil
}

// OnlySignIn is how many accounts would lose their only sign-in method
// if the provider went away (§12).
func (s *Service) OnlySignIn(ctx context.Context, id uuid.UUID) (int, error) {
	return s.store.CountOnlySignIn(ctx, id)
}

func (s *Service) lastProviderGuard(ctx context.Context, id uuid.UUID) error {
	if s.PasswordLogin(ctx) == auth.PasswordEnabled {
		return nil
	}
	ps, err := s.store.ListProviders(ctx)
	if err != nil {
		return err
	}
	for _, p := range ps {
		if p.Enabled && p.ID != id {
			return nil
		}
	}
	return fail(http.StatusConflict, "last_provider")
}

func (s *Service) endSessions(ctx context.Context, method string) int {
	users, err := s.store.DeleteSessionsByRoot(ctx, method)
	if err != nil {
		s.opts.Logger.Warn().Err(err).Msg("sso: end provider sessions")
		return 0
	}
	for _, u := range users {
		if s.listener != nil {
			s.listener.UserSessionsEnded(u, "revoked")
		}
	}
	return len(users)
}

// ---- mappings ------------------------------------------------------------------

type MappingInput struct {
	Claim   string    `json:"claim"`
	Value   string    `json:"value"`
	GroupID uuid.UUID `json:"group_id"`
}

func (s *Service) ListMappings(ctx context.Context, provider uuid.UUID) ([]MappingRow, error) {
	if _, err := s.store.GetProvider(ctx, provider); err != nil {
		return nil, err
	}
	return s.store.ListMappings(ctx, provider)
}

// CreateMapping adds an exact-value mapping to a group (member role
// only, §10.4).
func (s *Service) CreateMapping(ctx context.Context, a Actor, provider uuid.UUID, in MappingInput) (MappingRow, error) {
	p, err := s.store.GetProvider(ctx, provider)
	if err != nil {
		return MappingRow{}, err
	}
	if in.Claim == "" {
		in.Claim = p.groupsClaim()
		if p.Kind == "github" {
			in.Claim = "teams"
		}
	}
	if len(in.Claim) > 128 || in.Value == "" || len(in.Value) > 512 || in.GroupID == uuid.Nil {
		return MappingRow{}, bad("claim, value and group_id are required")
	}
	m, err := s.store.CreateMapping(ctx, MappingRow{ProviderID: provider, Claim: in.Claim, Value: in.Value, GroupID: in.GroupID})
	if err != nil {
		if errors.Is(err, domain.ErrConflict) {
			return MappingRow{}, fail(http.StatusConflict, "mapping_exists")
		}
		return MappingRow{}, err
	}
	s.record(ctx, a.UserID, ActionMappingCreate, map[string]any{"provider": p.Slug, "group": in.GroupID.String(), "admin_token": a.AdminTokenID.String()}, a.IP)
	return m, nil
}

func (s *Service) DeleteMapping(ctx context.Context, a Actor, provider, id uuid.UUID) error {
	p, err := s.store.GetProvider(ctx, provider)
	if err != nil {
		return err
	}
	m, err := s.store.DeleteMapping(ctx, provider, id)
	if err != nil {
		return err
	}
	if err := s.store.ClearMappingMarks(ctx, provider, m.GroupID); err != nil {
		return err
	}
	s.record(ctx, a.UserID, ActionMappingDelete, map[string]any{"provider": p.Slug, "group": m.GroupID.String(), "admin_token": a.AdminTokenID.String()}, a.IP)
	return nil
}

// ---- policies ------------------------------------------------------------------

// Policies are the editable sign-in and signup policies.
type Policies struct {
	PasswordLogin string `json:"password_login"`
	SSOSessionTTL string `json:"sso_session_ttl"`
	// Registration is the policy in force, RegistrationSource where it
	// comes from: "panel" (server_settings) or "env" (LUMI_REGISTRATION).
	Registration       auth.RegistrationPolicy `json:"registration"`
	RegistrationSource string                  `json:"registration_source"`
}

// policiesOf is the policies in force for the stored settings.
func (s *Service) policiesOf(set map[string]string) Policies {
	out := Policies{PasswordLogin: auth.PasswordEnabled, SSOSessionTTL: sessionTTLOf(set[PolicySSOSessionTTL]).String()}
	if v, ok := set[PolicyPasswordLogin]; ok {
		out.PasswordLogin = v
	}
	out.Registration, out.RegistrationSource = s.registrationOf(set[PolicyRegistration])
	return out
}

func (p Policies) value(key string) string {
	switch key {
	case PolicyPasswordLogin:
		return p.PasswordLogin
	case PolicySSOSessionTTL:
		return p.SSOSessionTTL
	}
	return string(p.Registration)
}

// GetPolicies reads the policies in force; an unreadable store is an
// error, never a default shown as the real value.
func (s *Service) GetPolicies(ctx context.Context) (Policies, error) {
	ctx, cancel := context.WithTimeout(ctx, settingsTimeout)
	defer cancel()
	set, err := s.store.GetSettings(ctx, policyKeys)
	if err != nil {
		return Policies{}, err
	}
	return s.policiesOf(set), nil
}

// normalisePolicy checks a policy value and returns its stored form.
func normalisePolicy(key, value string) (string, error) {
	switch key {
	case PolicyPasswordLogin:
		switch value {
		case auth.PasswordEnabled, auth.PasswordAdminOnly, auth.PasswordDisabled:
			return value, nil
		}
		return "", bad("password_login must be enabled, admin_only or disabled")
	case PolicySSOSessionTTL:
		d, err := time.ParseDuration(value)
		if err != nil || d < time.Hour || d > 30*24*time.Hour {
			return "", bad("sso_session_ttl must be a duration between 1h and 720h")
		}
		return d.String(), nil
	case PolicyRegistration:
		if !validRegistration(value) {
			return "", bad("registration must be open or invite-only")
		}
		return value, nil
	}
	return "", fail(http.StatusNotFound, "not_found")
}

// SetPolicy changes password_login, sso_session_ttl or registration and
// returns the policies as they are after the change. Moving
// password_login away from enabled needs a server-admin panel session
// that itself signed in through an enabled provider, and at least one
// other server admin or org owner with a linked identity of an enabled
// provider (§12, T19). Re-enabling needs no such guard. Any
// password_login change, and opening registration, needs a step-up
// (§15.2, SPEC-ADMIN §3.9); closing registration never does.
func (s *Service) SetPolicy(ctx context.Context, a Actor, key, value string) (Policies, error) {
	ctx, cancel := context.WithTimeout(ctx, PolicyWriteTimeout)
	defer cancel()
	value, err := normalisePolicy(key, value)
	if err != nil {
		return Policies{}, err
	}
	guarded := false
	if key == PolicyPasswordLogin && value != auth.PasswordEnabled {
		cur, err := s.GetPolicies(ctx)
		if err != nil {
			return Policies{}, err
		}
		if cur.PasswordLogin != value {
			if err := s.ssoAdminGuard(ctx, a); err != nil {
				return Policies{}, err
			}
			guarded = true
		}
	}
	if !a.StepUp && (key == PolicyPasswordLogin || key == PolicyRegistration && value == string(auth.PolicyOpen)) {
		return Policies{}, domain.ErrStepUpRequired
	}
	set, err := s.store.SetSetting(ctx, key, value, a.UserID, policyKeys, func(set map[string]string) (domain.AuditEntry, error) {
		old := s.policiesOf(set).value(key)
		if key == PolicyPasswordLogin && value != auth.PasswordEnabled && old != value && !guarded {
			// Someone re-enabled it since the check above.
			return domain.AuditEntry{}, fmt.Errorf("sso: password_login changed meanwhile: %w", domain.ErrConflict)
		}
		return auditEntry(a.UserID, ActionPolicySet, map[string]any{"key": key, "old": old, "new": value, "admin_token": a.AdminTokenID.String()}, a.IP), nil
	})
	if err != nil {
		return Policies{}, err
	}
	if key == PolicyPasswordLogin {
		s.passwordLogin.written(value)
	}
	return s.policiesOf(set), nil
}

func (s *Service) ssoAdminGuard(ctx context.Context, a Actor) error {
	refuse := fail(http.StatusConflict, "sso_admin_required")
	if !a.IsSession || a.UserID == nil {
		return refuse
	}
	method, err := s.store.AdminSessionAuthMethod(ctx, a.AdminTokenID)
	if err != nil || !strings.HasPrefix(method, "sso:") {
		return refuse
	}
	slug := strings.TrimPrefix(method, "sso:")
	ps, err := s.store.ListProviders(ctx)
	if err != nil {
		return err
	}
	enabled := false
	for _, p := range ps {
		if p.Slug == slug && p.Enabled {
			enabled = true
		}
	}
	if !enabled {
		return refuse
	}
	if n, err := s.store.SSOAdminsElsewhere(ctx, *a.UserID); err != nil || n < 1 {
		return refuse
	}
	return nil
}

// SetPolicyCLI is the host break-glass (`lumi-server policy set`): no
// guard, audited as cli.policy_set (§12).
func (s *Service) SetPolicyCLI(ctx context.Context, key, value string) error {
	value, err := normalisePolicy(key, value)
	if err != nil {
		return err
	}
	_, err = s.store.SetSetting(ctx, key, value, nil, policyKeys, func(set map[string]string) (domain.AuditEntry, error) {
		return auditEntry(nil, "cli.policy_set", map[string]any{"key": key, "old": s.policiesOf(set).value(key), "new": value}, ""), nil
	})
	return err
}

// RotateSecrets re-encrypts every provider secret with the current key
// (`lumi-server secrets rotate`, §9.8), audited as secrets.rotate.
func (s *Service) RotateSecrets(ctx context.Context) (int, error) {
	if !s.opts.Secrets.Available() {
		return 0, fail(http.StatusConflict, "secret_key_missing")
	}
	ps, err := s.store.ListProviders(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, p := range ps {
		if p.SecretEnc == nil || p.SecretKeyID == s.opts.Secrets.KeyID() {
			continue
		}
		enc, kid, err := s.opts.Secrets.Reseal("identity_providers", p.ID.String(), "client_secret_enc", p.SecretEnc)
		if err != nil {
			return n, fmt.Errorf("provider %s: %w", p.Slug, err)
		}
		p.SecretEnc, p.SecretKeyID = enc, kid
		if err := s.store.UpdateProvider(ctx, p, false); err != nil {
			return n, err
		}
		n++
	}
	s.record(ctx, nil, ActionSecretsRotate, map[string]any{"providers": n, "key_id": s.opts.Secrets.KeyID()}, "")
	return n, nil
}

// ---- pre-links (§7.4, §10.1) ------------------------------------------------------

// ActionPrelink is the audit action of an admin pre-link.
const ActionPrelink = "admin.user.identity_prelink"

type noticer interface {
	UserNotice(users []uuid.UUID, reason string, fields map[string]any)
}

// Prelink links an identity of provider to user on an admin's word. The
// link stays pending (it signs nobody in) until the user confirms it
// from their own session; the user's sessions end and they are notified
// (§7.4, T4, R8).
func (s *Service) Prelink(ctx context.Context, a Actor, user, provider uuid.UUID, subject string) (uuid.UUID, error) {
	p, err := s.store.GetProvider(ctx, provider)
	if err != nil {
		return uuid.Nil, err
	}
	if subject == "" || len(subject) > 255 {
		return uuid.Nil, bad("subject")
	}
	if _, err := s.store.UserInfo(ctx, user); err != nil {
		return uuid.Nil, err
	}
	if err := s.store.LinkIdentity(ctx, IdentityRow{UserID: user, ProviderID: p.ID, Issuer: p.Issuer, Subject: subject}); err != nil {
		if errors.Is(err, domain.ErrConflict) {
			return uuid.Nil, fail(http.StatusConflict, "identity_in_use")
		}
		return uuid.Nil, err
	}
	row, err := s.store.FindIdentity(ctx, p.Issuer, subject)
	if err != nil {
		return uuid.Nil, err
	}
	if n, ok := s.listener.(noticer); ok {
		n.UserNotice([]uuid.UUID{user}, "identity_prelink", map[string]any{"provider": p.Slug})
	}
	if err := s.store.EndUserSessions(ctx, user); err != nil {
		return uuid.Nil, err
	}
	if s.listener != nil {
		s.listener.UserSessionsEnded(user, "revoked")
	}
	s.record(ctx, a.UserID, ActionPrelink, map[string]any{"user": user.String(), "provider": p.Slug,
		"subject": last4(subject), "admin_token": a.AdminTokenID.String()}, a.IP)
	return row.ID, nil
}

// AdminUnlink removes an identity of user (admin route), audited.
func (s *Service) AdminUnlink(ctx context.Context, a Actor, user, id uuid.UUID) error {
	prov := s.identityProvider(ctx, user, id)
	if err := s.store.DeleteIdentity(ctx, user, id); err != nil {
		return err
	}
	if prov != uuid.Nil {
		s.endIdentityExchange(ctx, user, prov)
	}
	s.record(ctx, a.UserID, ActionUnlink, map[string]any{"user": user.String(), "identity": id.String(), "admin_token": a.AdminTokenID.String()}, a.IP)
	return nil
}

// ConfirmPrelink is the user accepting a pending pre-link from a session
// authenticated within 5 minutes (or stepped up).
func (s *Service) ConfirmPrelink(ctx context.Context, sess domain.Session, steppedUp bool, id uuid.UUID, ip string) error {
	if !steppedUp && !auth.FreshlyAuthenticated(sess, s.now()) {
		return fail(http.StatusForbidden, "reauth_required")
	}
	if err := s.store.ConfirmIdentity(ctx, sess.UserID, id); err != nil {
		return err
	}
	uid := sess.UserID
	s.record(ctx, &uid, ActionLink, map[string]any{"identity": id.String(), "via": "prelink_confirm"}, ip)
	return nil
}
