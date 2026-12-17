package sso

// Exchange clients, admin side (docs/SPEC-ENTERPRISE.md §9.12.2, §15).
// Only public keys are ever stored or shown; a JWK with private members
// is refused and never echoed.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

var exSlugRe = regexp.MustCompile(`^[a-z0-9-]{2,32}$`)

// ErrExchangeOff is every exchange admin route while
// LUMI_TOKEN_EXCHANGE is not on (404).
var ErrExchangeOff = fail(http.StatusNotFound, "not_found")

// ExchangeClientInput creates or patches a client; nil keeps the value.
type ExchangeClientInput struct {
	Slug               *string          `json:"slug"`
	DisplayName        *string          `json:"display_name"`
	AllowedAZP         *[]string        `json:"allowed_azp"`
	RequiredScope      *string          `json:"required_scope"`
	JWKS               *json.RawMessage `json:"jwks"`
	SessionTTLSeconds  *int             `json:"session_ttl_seconds"`
	MaxTokenAgeSeconds *int             `json:"max_token_age_seconds"`
	MFAAcrValues       *[]string        `json:"mfa_acr_values"`
	RatePerMinute      *int             `json:"rate_per_minute"`
	Enabled            *bool            `json:"enabled"`
}

// ExchangeClientView is a client as the admin API shows it.
type ExchangeClientView struct {
	ID                 uuid.UUID       `json:"id"`
	Slug               string          `json:"slug"`
	ProviderID         uuid.UUID       `json:"provider_id"`
	DisplayName        string          `json:"display_name"`
	AllowedAZP         []string        `json:"allowed_azp"`
	RequiredScope      string          `json:"required_scope"`
	JWKS               json.RawMessage `json:"jwks"`
	SessionTTLSeconds  int             `json:"session_ttl_seconds"`
	MaxTokenAgeSeconds int             `json:"max_token_age_seconds"`
	MFAAcrValues       []string        `json:"mfa_acr_values"`
	RatePerMinute      int             `json:"rate_per_minute"`
	Enabled            bool            `json:"enabled"`
	TokenEndpoint      string          `json:"token_endpoint"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

func (s *Service) exView(r ExchangeClientRow) ExchangeClientView {
	return ExchangeClientView{ID: r.ID, Slug: r.Slug, ProviderID: r.ProviderID, DisplayName: r.DisplayName,
		AllowedAZP: r.AllowedAZP, RequiredScope: r.RequiredScope, JWKS: json.RawMessage(r.JWKS),
		SessionTTLSeconds: r.SessionTTLSeconds, MaxTokenAgeSeconds: r.MaxTokenAgeSeconds, MFAAcrValues: r.MFAAcrValues,
		RatePerMinute: r.RatePerMinute, Enabled: r.Enabled,
		TokenEndpoint: strings.TrimRight(s.opts.PublicBaseURL, "/") + ExchangePath, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
}

// privateMembers are JWK members that only a private key carries.
var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// CheckClientJWKS validates an inline public JWK Set (§9.12.2): 1–4
// keys, unique kid, RSA ≥ 2048 or EC P-256, use absent or sig, and no
// private member (jwk_private). It returns the canonical document.
func CheckClientJWKS(raw []byte) ([]byte, error) {
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if len(raw) == 0 || len(raw) > 32<<10 || json.Unmarshal(raw, &doc) != nil {
		return nil, bad("jwks")
	}
	if len(doc.Keys) < 1 || len(doc.Keys) > 4 {
		return nil, bad("jwks must hold 1 to 4 keys")
	}
	kids := map[string]bool{}
	for _, k := range doc.Keys {
		for _, m := range privateMembers {
			if _, ok := k[m]; ok {
				return nil, &Error{Status: http.StatusUnprocessableEntity, Code: "jwk_private"}
			}
		}
		kid, _ := k["kid"].(string)
		if kid == "" || len(kid) > 128 || kids[kid] {
			return nil, bad("jwks: every key needs a unique kid")
		}
		kids[kid] = true
	}
	parsed, err := parseJWKS(raw)
	if err != nil || len(parsed) != len(doc.Keys) {
		return nil, bad("jwks: keys must be RSA ≥ 2048 bits or EC P-256, use sig")
	}
	out, _ := json.Marshal(doc)
	return out, nil
}

func (s *Service) exProvider(ctx context.Context, provider uuid.UUID) (ProviderRow, error) {
	if s.ex == nil {
		return ProviderRow{}, ErrExchangeOff
	}
	p, err := s.store.GetProvider(ctx, provider)
	if err != nil {
		return ProviderRow{}, err
	}
	return p, nil
}

func (s *Service) exClient(ctx context.Context, provider, id uuid.UUID) (ProviderRow, ExchangeClientRow, error) {
	p, err := s.exProvider(ctx, provider)
	if err != nil {
		return p, ExchangeClientRow{}, err
	}
	c, err := s.ex.store.GetExchangeClient(ctx, id)
	if err != nil || c.ProviderID != p.ID {
		return p, ExchangeClientRow{}, domain.ErrNotFound
	}
	return p, c, nil
}

func applyExchange(r *ExchangeClientRow, in ExchangeClientInput) {
	if in.DisplayName != nil {
		r.DisplayName = strings.TrimSpace(*in.DisplayName)
	}
	if in.AllowedAZP != nil {
		r.AllowedAZP = *in.AllowedAZP
	}
	if in.RequiredScope != nil {
		r.RequiredScope = *in.RequiredScope
	}
	if in.SessionTTLSeconds != nil {
		r.SessionTTLSeconds = *in.SessionTTLSeconds
	}
	if in.MaxTokenAgeSeconds != nil {
		r.MaxTokenAgeSeconds = *in.MaxTokenAgeSeconds
	}
	if in.MFAAcrValues != nil {
		r.MFAAcrValues = *in.MFAAcrValues
	}
	if in.RatePerMinute != nil {
		r.RatePerMinute = *in.RatePerMinute
	}
	if in.Enabled != nil {
		r.Enabled = *in.Enabled
	}
}

func (s *Service) validateExchangeClient(ctx context.Context, p ProviderRow, r *ExchangeClientRow) error {
	if p.Kind != "oidc" {
		return &Error{Status: http.StatusUnprocessableEntity, Code: "not_supported", Reason: "only oidc providers have exchange clients"}
	}
	if len(p.Config.ExchangeAudiences) == 0 {
		return &Error{Status: http.StatusUnprocessableEntity, Code: "exchange_audiences_required"}
	}
	if !exSlugRe.MatchString(r.Slug) {
		return bad("slug")
	}
	if n := len([]rune(r.DisplayName)); n < 1 || n > 120 {
		return bad("display_name")
	}
	if len(r.AllowedAZP) < 1 || len(r.AllowedAZP) > 8 {
		return bad("allowed_azp must hold 1 to 8 values")
	}
	for _, a := range r.AllowedAZP {
		if a == "" || len(a) > 512 || a == p.ClientID {
			return bad("allowed_azp")
		}
	}
	if len(r.RequiredScope) < 1 || len(r.RequiredScope) > 128 || strings.ContainsAny(r.RequiredScope, " \t\n") {
		return bad("required_scope")
	}
	if r.SessionTTLSeconds == 0 {
		r.SessionTTLSeconds = DefaultExchangeTTL
	}
	if r.MaxTokenAgeSeconds == 0 {
		r.MaxTokenAgeSeconds = DefaultMaxTokenAge
	}
	if r.RatePerMinute == 0 {
		r.RatePerMinute = DefaultExchangeRate
	}
	if r.SessionTTLSeconds < 300 || r.SessionTTLSeconds > 43200 {
		return bad("session_ttl_seconds")
	}
	if r.MaxTokenAgeSeconds < 60 || r.MaxTokenAgeSeconds > 3600 {
		return bad("max_token_age_seconds")
	}
	if r.RatePerMinute < 1 || r.RatePerMinute > 6000 {
		return bad("rate_per_minute")
	}
	if r.MFAAcrValues == nil {
		r.MFAAcrValues = []string{}
	}
	if len(r.MFAAcrValues) > 8 {
		return bad("mfa_acr_values")
	}
	for _, v := range r.MFAAcrValues {
		if v == "" || len(v) > 64 {
			return bad("mfa_acr_values")
		}
	}
	jwks, err := CheckClientJWKS(r.JWKS)
	if err != nil {
		return err
	}
	r.JWKS = jwks
	inUse, err := s.ex.store.AZPInUse(ctx, p.ID, r.ID, r.AllowedAZP)
	if err != nil {
		return err
	}
	if inUse {
		return &Error{Status: http.StatusUnprocessableEntity, Code: "azp_in_use"}
	}
	return nil
}

// ListExchangeClients lists a provider's clients.
func (s *Service) ListExchangeClients(ctx context.Context, provider uuid.UUID) ([]ExchangeClientView, error) {
	if _, err := s.exProvider(ctx, provider); err != nil {
		return nil, err
	}
	rows, err := s.ex.store.ListExchangeClients(ctx, provider)
	if err != nil {
		return nil, err
	}
	out := []ExchangeClientView{}
	for _, r := range rows {
		out = append(out, s.exView(r))
	}
	return out, nil
}

// GetExchangeClient shows one client.
func (s *Service) GetExchangeClient(ctx context.Context, provider, id uuid.UUID) (ExchangeClientView, error) {
	_, c, err := s.exClient(ctx, provider, id)
	if err != nil {
		return ExchangeClientView{}, err
	}
	return s.exView(c), nil
}

// CreateExchangeClient registers a backend (enabled by default).
func (s *Service) CreateExchangeClient(ctx context.Context, a Actor, provider uuid.UUID, in ExchangeClientInput) (ExchangeClientView, error) {
	p, err := s.exProvider(ctx, provider)
	if err != nil {
		return ExchangeClientView{}, err
	}
	r := ExchangeClientRow{ID: uuid.Nil, ProviderID: p.ID, Enabled: true, CreatedBy: a.UserID}
	if in.Slug != nil {
		r.Slug = strings.TrimSpace(*in.Slug)
	}
	if in.JWKS != nil {
		r.JWKS = *in.JWKS
	}
	applyExchange(&r, in)
	if err := s.validateExchangeClient(ctx, p, &r); err != nil {
		return ExchangeClientView{}, err
	}
	out, err := s.ex.store.CreateExchangeClient(ctx, r)
	if err != nil {
		if errors.Is(err, domain.ErrConflict) {
			return ExchangeClientView{}, fail(http.StatusConflict, "slug_taken")
		}
		return ExchangeClientView{}, err
	}
	s.record(ctx, a.UserID, ActionExClientCreate, map[string]any{"client": out.Slug, "provider": p.Slug, "enabled": out.Enabled,
		"allowed_azp": out.AllowedAZP, "kids": kidsOf(out.JWKS), "admin_token": a.AdminTokenID.String()}, a.IP)
	return s.exView(out), nil
}

func kidsOf(jwks []byte) []string {
	var doc struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	_ = json.Unmarshal(jwks, &doc)
	out := []string{}
	for _, k := range doc.Keys {
		out = append(out, k.Kid)
	}
	return out
}

// UpdateExchangeClient patches a client. Disabling it, or replacing its
// keys, ends every session of the client (§9.12.9).
func (s *Service) UpdateExchangeClient(ctx context.Context, a Actor, provider, id uuid.UUID, in ExchangeClientInput) (ExchangeClientView, error) {
	p, c, err := s.exClient(ctx, provider, id)
	if err != nil {
		return ExchangeClientView{}, err
	}
	if in.Slug != nil && strings.TrimSpace(*in.Slug) != c.Slug {
		return ExchangeClientView{}, bad("slug cannot change")
	}
	old := c
	applyExchange(&c, in)
	keysChanged := false
	if in.JWKS != nil {
		c.JWKS = *in.JWKS
		keysChanged = true
	}
	return s.saveExchangeClient(ctx, a, p, old, c, keysChanged, ActionExClientUpdate, nil)
}

func (s *Service) saveExchangeClient(ctx context.Context, a Actor, p ProviderRow, old, c ExchangeClientRow, keysChanged bool, action string, extra map[string]any) (ExchangeClientView, error) {
	if err := s.validateExchangeClient(ctx, p, &c); err != nil {
		return ExchangeClientView{}, err
	}
	if err := s.ex.store.UpdateExchangeClient(ctx, c); err != nil {
		return ExchangeClientView{}, err
	}
	switch {
	case old.Enabled && !c.Enabled:
		action = ActionExClientDisable
	case !old.Enabled && c.Enabled && action == ActionExClientUpdate:
		action = ActionExClientEnable
	}
	ended := 0
	if (old.Enabled && !c.Enabled) || keysChanged {
		cid := c.ID
		ended = s.endExchange(ctx, ExchangeSessionFilter{Client: &cid}, action, map[string]any{"client": c.Slug})
	}
	payload := map[string]any{"client": c.Slug, "provider": p.Slug, "enabled": c.Enabled, "sessions_ended": ended,
		"old":         map[string]any{"allowed_azp": old.AllowedAZP, "required_scope": old.RequiredScope, "kids": kidsOf(old.JWKS), "enabled": old.Enabled},
		"new":         map[string]any{"allowed_azp": c.AllowedAZP, "required_scope": c.RequiredScope, "kids": kidsOf(c.JWKS), "enabled": c.Enabled},
		"admin_token": a.AdminTokenID.String()}
	for k, v := range extra {
		payload[k] = v
	}
	s.record(ctx, a.UserID, action, payload, a.IP)
	c2, err := s.ex.store.GetExchangeClient(ctx, c.ID)
	if err != nil {
		return ExchangeClientView{}, err
	}
	return s.exView(c2), nil
}

// DeleteExchangeClient removes a client and its sessions.
func (s *Service) DeleteExchangeClient(ctx context.Context, a Actor, provider, id uuid.UUID) error {
	p, c, err := s.exClient(ctx, provider, id)
	if err != nil {
		return err
	}
	ended, err := s.ex.store.DeleteExchangeClient(ctx, c.ID)
	if err != nil {
		return err
	}
	s.closeEnded(ended)
	s.record(ctx, a.UserID, ActionExClientDelete, map[string]any{"client": c.Slug, "provider": p.Slug, "sessions_ended": len(ended),
		"admin_token": a.AdminTokenID.String()}, a.IP)
	return nil
}

// AddExchangeKey adds one public JWK (at most 4 in all).
func (s *Service) AddExchangeKey(ctx context.Context, a Actor, provider, id uuid.UUID, key json.RawMessage) (ExchangeClientView, error) {
	p, c, err := s.exClient(ctx, provider, id)
	if err != nil {
		return ExchangeClientView{}, err
	}
	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}
	_ = json.Unmarshal(c.JWKS, &doc)
	doc.Keys = append(doc.Keys, key)
	next := c
	next.JWKS, _ = json.Marshal(doc)
	var k struct {
		Kid string `json:"kid"`
	}
	_ = json.Unmarshal(key, &k)
	return s.saveExchangeClient(ctx, a, p, c, next, false, ActionExClientKeyAdd, map[string]any{"kid": k.Kid})
}

// RemoveExchangeKey removes a key and ends every session of the client
// (the key may be stolen; the backend re-exchanges with the new one).
func (s *Service) RemoveExchangeKey(ctx context.Context, a Actor, provider, id uuid.UUID, kid string) (ExchangeClientView, error) {
	p, c, err := s.exClient(ctx, provider, id)
	if err != nil {
		return ExchangeClientView{}, err
	}
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	_ = json.Unmarshal(c.JWKS, &doc)
	kept := []map[string]any{}
	for _, k := range doc.Keys {
		if k["kid"] != kid {
			kept = append(kept, k)
		}
	}
	if len(kept) == len(doc.Keys) {
		return ExchangeClientView{}, domain.ErrNotFound
	}
	if len(kept) == 0 {
		return ExchangeClientView{}, bad("a client keeps at least one key; delete or disable it instead")
	}
	next := c
	next.JWKS, _ = json.Marshal(map[string]any{"keys": kept})
	return s.saveExchangeClient(ctx, a, p, c, next, true, ActionExClientKeyRemove, map[string]any{"kid": kid})
}
