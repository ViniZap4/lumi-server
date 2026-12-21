package sso

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Cache lifetimes (§9.5).
const (
	discoveryTTL   = 24 * time.Hour
	jwksTTL        = time.Hour
	jwksRefreshGap = time.Minute
)

// discovery is the subset of an OpenID Provider configuration lumi reads.
type discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// checkEndpoints: the endpoints a sign-in needs must be https URLs.
func (d discovery) checkEndpoints() error {
	for _, u := range []string{d.AuthorizationEndpoint, d.TokenEndpoint, d.JWKSURI} {
		if err := CheckURL(u); err != nil {
			return err
		}
	}
	return nil
}

type discEntry struct {
	doc discovery
	at  time.Time
}

type jwksEntry struct {
	keys        map[string]pubKey
	at          time.Time
	lastRefresh time.Time
}

// oidcRuntime caches discovery documents and key sets per provider.
type oidcRuntime struct {
	client *http.Client
	now    func() time.Time

	mu   sync.Mutex
	disc map[uuid.UUID]discEntry
	jwks map[uuid.UUID]*jwksEntry
}

func newOIDCRuntime(c *http.Client, now func() time.Time) *oidcRuntime {
	return &oidcRuntime{client: c, now: now, disc: map[uuid.UUID]discEntry{}, jwks: map[uuid.UUID]*jwksEntry{}}
}

// forget drops cached state of a provider (updated or disabled).
func (o *oidcRuntime) forget(id uuid.UUID) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.disc, id)
	delete(o.jwks, id)
}

func discoveryURL(p ProviderRow) string {
	if p.DiscoveryURL != "" {
		return p.DiscoveryURL
	}
	return strings.TrimRight(p.Issuer, "/") + "/.well-known/openid-configuration"
}

// discover returns the provider's discovery document (cached 24 h). The
// document's issuer must equal the configured issuer exactly and its
// endpoints must be https.
func (o *oidcRuntime) discover(ctx context.Context, p ProviderRow) (discovery, error) {
	o.mu.Lock()
	e, ok := o.disc[p.ID]
	o.mu.Unlock()
	if ok && o.now().Sub(e.at) < discoveryTTL {
		return e.doc, nil
	}
	b, err := getJSON(ctx, o.client, discoveryURL(p), capDocument, nil)
	if err != nil {
		return discovery{}, err
	}
	var d discovery
	if err := json.Unmarshal(b, &d); err != nil {
		return discovery{}, fmt.Errorf("%w: discovery is not JSON", ErrUnavailable)
	}
	if d.Issuer != p.Issuer {
		return discovery{}, fmt.Errorf("%w: discovery issuer differs from the configured issuer", ErrUnavailable)
	}
	if err := d.checkEndpoints(); err != nil {
		return discovery{}, err
	}
	if d.UserinfoEndpoint != "" {
		if err := CheckURL(d.UserinfoEndpoint); err != nil {
			d.UserinfoEndpoint = ""
		}
	}
	o.mu.Lock()
	o.disc[p.ID] = discEntry{doc: d, at: o.now()}
	o.mu.Unlock()
	return d, nil
}

// keys returns the provider's key set; refresh forces a fetch, at most
// once per minute per provider (an unknown kid, §9.5 step 2).
func (o *oidcRuntime) keys(ctx context.Context, p ProviderRow, d discovery, refresh bool) (map[string]pubKey, bool, error) {
	o.mu.Lock()
	e := o.jwks[p.ID]
	now := o.now()
	if e != nil && !refresh && now.Sub(e.at) < jwksTTL {
		o.mu.Unlock()
		return e.keys, false, nil
	}
	if e != nil && refresh && now.Sub(e.lastRefresh) < jwksRefreshGap {
		o.mu.Unlock()
		return e.keys, false, nil
	}
	o.mu.Unlock()
	b, err := getJSON(ctx, o.client, d.JWKSURI, capJWKS, nil)
	if err != nil {
		return nil, false, err
	}
	ks, err := parseJWKS(b)
	if err != nil {
		return nil, false, fmt.Errorf("%w: jwks is not JSON", ErrUnavailable)
	}
	o.mu.Lock()
	ne := &jwksEntry{keys: ks, at: now}
	if refresh {
		ne.lastRefresh = now
	} else if e != nil {
		ne.lastRefresh = e.lastRefresh
	}
	o.jwks[p.ID] = ne
	o.mu.Unlock()
	return ks, true, nil
}

// ValidateRaw checks a raw ID token against §9.5 and returns its claims
// or the first failing reason (sso/idtoken.json vocabulary).
func (o *oidcRuntime) ValidateRaw(ctx context.Context, p ProviderRow, d discovery, raw, nonce string) (map[string]any, string, error) {
	t, err := parseJWS(raw)
	if err != nil {
		return nil, "malformed", nil
	}
	if t.Alg != "RS256" && t.Alg != "ES256" {
		return nil, "alg_not_allowed", nil
	}
	tok := Token{Alg: t.Alg, Kid: t.Kid, Key: "unknown", Claims: t.Claims}
	if t.Kid != "" {
		ks, _, err := o.keys(ctx, p, d, false)
		if err != nil {
			return nil, "", err
		}
		k, ok := ks[t.Kid]
		if ok && keyFits(k, t.Alg) {
			tok.Key = "known"
		} else {
			ks, _, err = o.keys(ctx, p, d, true)
			if err != nil {
				return nil, "", err
			}
			if k, ok = ks[t.Kid]; ok && keyFits(k, t.Alg) {
				tok.Key = "after_refresh"
			}
		}
		if tok.Key != "unknown" {
			tok.SignatureValid = verifySig(t, k)
		}
	}
	reason := ValidateIDToken(p.rules(), tok, o.now().Unix(), nonce)
	if reason != "ok" {
		return nil, reason, nil
	}
	return t.Claims, "ok", nil
}

// tokenResponse is the token endpoint's answer.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	TokenType   string `json:"token_type"`
	Error       string `json:"error"`
}

// exchange trades the authorization code at the token endpoint with the
// server's PKCE verifier (client_secret_basic).
func exchange(ctx context.Context, c *http.Client, endpoint, clientID, secret, code, redirectURI, verifier string) (tokenResponse, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
		"client_id":     {clientID},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return tokenResponse{}, fmt.Errorf("%w: %v", ErrBlocked, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if secret != "" {
		req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(secret))
	}
	b, _, err := do(c, req, capDocument)
	if err != nil {
		return tokenResponse{}, err
	}
	var tr tokenResponse
	if err := json.Unmarshal(b, &tr); err != nil || tr.Error != "" {
		return tokenResponse{}, fmt.Errorf("%w: token endpoint refused the code", ErrUnavailable)
	}
	return tr, nil
}
