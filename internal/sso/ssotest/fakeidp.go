// Package ssotest is the in-process fake identity provider of
// docs/SPEC-ENTERPRISE.md §9.9: OIDC discovery, JWKS with rotation,
// authorization, token (PKCE checked), a GitHub stub and a hit counter
// so tests can prove a URL was never called. No test reaches a real IdP.
package ssotest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"
)

type key struct {
	kid string
	alg string
	rsa *rsa.PrivateKey
	ec  *ecdsa.PrivateKey
}

type grant struct {
	challenge string
	nonce     string
	redirect  string
	clientID  string
	github    bool
}

// GitHubUser is what the GitHub stub answers.
type GitHubUser struct {
	ID       int64
	Login    string
	Name     string
	Email    string
	Verified bool
	Orgs     map[string]string // org -> membership state
	Teams    []string          // "org/team-slug"
	NoTeams  bool              // the teams request fails
}

// FakeIdP is one fake provider.
type FakeIdP struct {
	Server   *httptest.Server
	ClientID string
	Secret   string

	mu      sync.Mutex
	keys    []*key
	current int
	codes   map[string]grant
	hits    map[string]int
	// Claims are merged over the defaults of the next ID tokens.
	Claims map[string]any
	// Sub is the subject of the next ID tokens.
	Sub string
	// GitHub is the GitHub stub's account.
	GitHub GitHubUser
	// BadNonce makes the next ID token carry another nonce.
	BadNonce bool
	// GraphGroups is what the Graph stub's getMemberObjects answers.
	GraphGroups []string
}

// New starts a fake IdP with one RS256 key.
func New() *FakeIdP {
	f := &FakeIdP{ClientID: "lumi-app", Secret: "client-s3cret-value", codes: map[string]grant{}, hits: map[string]int{}, Sub: "sub-0001", Claims: map[string]any{}}
	f.Rotate("RS256")
	f.Server = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	return f
}

// Close stops the server.
func (f *FakeIdP) Close() { f.Server.Close() }

// Issuer is the OIDC issuer (the server's base URL).
func (f *FakeIdP) Issuer() string { return f.Server.URL }

// GraphBase is the Microsoft Graph stub's base URL.
func (f *FakeIdP) GraphBase() string { return f.Server.URL + "/graph" }

// GitHubBase is the GitHub Enterprise base URL of the stub.
func (f *FakeIdP) GitHubBase() string { return f.Server.URL + "/gh" }

// Pool trusts the fake's certificate.
func (f *FakeIdP) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(f.Server.Certificate())
	return p
}

// Hits is how many times a path was requested.
func (f *FakeIdP) Hits(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[path]
}

// Rotate adds a new signing key (RS256 or ES256) and makes it current.
func (f *FakeIdP) Rotate(alg string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := &key{kid: fmt.Sprintf("k%d", len(f.keys)+1), alg: alg}
	if alg == "ES256" {
		k.ec, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	} else {
		k.rsa, _ = rsa.GenerateKey(rand.Reader, 2048)
	}
	f.keys = append(f.keys, k)
	f.current = len(f.keys) - 1
	return k.kid
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (f *FakeIdP) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.hits[r.URL.Path]++
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 f.Issuer(),
			"authorization_endpoint": f.Issuer() + "/authorize",
			"token_endpoint":         f.Issuer() + "/token",
			"jwks_uri":               f.Issuer() + "/jwks",
		})
	case "/jwks":
		f.jwks(w)
	case "/token":
		_ = r.ParseForm()
		if r.PostForm.Get("grant_type") == "client_credentials" {
			if r.PostForm.Get("client_id") != f.ClientID || r.PostForm.Get("client_secret") != f.Secret {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "graph-app-token", "token_type": "Bearer"})
			return
		}
		f.token(w, r, false)
	case "/gh/login/oauth/access_token":
		f.token(w, r, true)
	case "/gh/api/v3/":
		_ = json.NewEncoder(w).Encode(map[string]string{"current_user_url": f.GitHubBase() + "/api/v3/user"})
	case "/gh/api/v3/user":
		f.ghAuth(w, r, map[string]any{"id": f.GitHub.ID, "login": f.GitHub.Login, "name": f.GitHub.Name})
	case "/gh/api/v3/user/emails":
		f.ghAuth(w, r, []map[string]any{{"email": f.GitHub.Email, "primary": true, "verified": f.GitHub.Verified}})
	case "/gh/api/v3/user/teams":
		if f.GitHub.NoTeams {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		var out []map[string]any
		for _, t := range f.GitHub.Teams {
			org, slug, _ := strings.Cut(t, "/")
			out = append(out, map[string]any{"slug": slug, "organization": map[string]any{"login": org}})
		}
		f.ghAuth(w, r, out)
	default:
		if strings.HasPrefix(r.URL.Path, "/graph/v1.0/users/") && strings.HasSuffix(r.URL.Path, "/getMemberObjects") {
			if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer graph-app-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"value": f.GraphGroups})
			return
		}
		if org, ok := strings.CutPrefix(r.URL.Path, "/gh/api/v3/user/memberships/orgs/"); ok {
			st, ok := f.GitHub.Orgs[org]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"message":"Not Found"}`))
				return
			}
			f.ghAuth(w, r, map[string]any{"state": st})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *FakeIdP) ghAuth(w http.ResponseWriter, r *http.Request, v any) {
	if r.Header.Get("Authorization") != "Bearer gh-access-token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}

func (f *FakeIdP) jwks(w http.ResponseWriter) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var ks []map[string]string
	for _, k := range f.keys {
		if k.rsa != nil {
			ks = append(ks, map[string]string{"kty": "RSA", "kid": k.kid, "alg": "RS256", "use": "sig",
				"n": b64(k.rsa.N.Bytes()), "e": b64(big.NewInt(int64(k.rsa.E)).Bytes())})
		} else {
			x, y := make([]byte, 32), make([]byte, 32)
			k.ec.X.FillBytes(x)
			k.ec.Y.FillBytes(y)
			ks = append(ks, map[string]string{"kty": "EC", "kid": k.kid, "alg": "ES256", "use": "sig", "crv": "P-256", "x": b64(x), "y": b64(y)})
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": ks})
}

// Authorize plays the browser at the IdP: it reads the authorization URL
// lumi redirected to, and returns the callback URL the IdP would send
// the browser to (with code and state).
func (f *FakeIdP) Authorize(location string) (string, error) {
	u, err := url.Parse(location)
	if err != nil {
		return "", err
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		return "", fmt.Errorf("fakeidp: no PKCE")
	}
	code := b64(randBytes(24))
	f.mu.Lock()
	f.codes[code] = grant{challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), redirect: q.Get("redirect_uri"),
		clientID: q.Get("client_id"), github: strings.Contains(u.Path, "/gh/")}
	f.mu.Unlock()
	cb, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		return "", err
	}
	cq := url.Values{"code": {code}, "state": {q.Get("state")}}
	cb.RawQuery = cq.Encode()
	return cb.String(), nil
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func (f *FakeIdP) token(w http.ResponseWriter, r *http.Request, github bool) {
	_ = r.ParseForm()
	user, pass, ok := r.BasicAuth()
	if github {
		user, pass, ok = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret"), true
	} else if ok {
		user, _ = url.QueryUnescape(user)
		pass, _ = url.QueryUnescape(pass)
	}
	if !ok || user != f.ClientID || pass != f.Secret {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
		return
	}
	code := r.PostForm.Get("code")
	f.mu.Lock()
	g, ok := f.codes[code]
	delete(f.codes, code)
	f.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || b64(sum[:]) != g.challenge || r.PostForm.Get("redirect_uri") != g.redirect {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	if github {
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "gh-access-token", "token_type": "bearer"})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "opaque-access", "token_type": "Bearer", "id_token": f.IDToken(g.nonce)})
}

// IDToken signs an ID token for nonce with the current key.
func (f *FakeIdP) IDToken(nonce string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now().Unix()
	if f.BadNonce {
		nonce = "other-nonce"
	}
	claims := map[string]any{"iss": f.Issuer(), "aud": f.ClientID, "sub": f.Sub, "iat": now, "exp": now + 300, "nonce": nonce}
	for k, v := range f.Claims {
		if v == nil {
			delete(claims, k)
			continue
		}
		claims[k] = v
	}
	k := f.keys[f.current]
	hdr, _ := json.Marshal(map[string]string{"alg": k.alg, "kid": k.kid, "typ": "JWT"})
	body, _ := json.Marshal(claims)
	input := b64(hdr) + "." + b64(body)
	sum := sha256.Sum256([]byte(input))
	var sig []byte
	if k.rsa != nil {
		sig, _ = rsa.SignPKCS1v15(rand.Reader, k.rsa, crypto.SHA256, sum[:])
	} else {
		r, s, _ := ecdsa.Sign(rand.Reader, k.ec, sum[:])
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	}
	return input + "." + b64(sig)
}

// AccessToken signs an access token with exactly claims (header typ
// at+jwt) with the current key: the token-exchange tests' subject tokens
// (docs/SPEC-ENTERPRISE.md §9.12).
func (f *FakeIdP) AccessToken(claims map[string]any) string {
	f.mu.Lock()
	k := f.keys[f.current]
	f.mu.Unlock()
	return SignJWT(k.alg, k.kid, "at+jwt", k.rsa, k.ec, claims)
}

// SignJWT signs claims as a compact JWS (RS256 with r, ES256 with e).
func SignJWT(alg, kid, typ string, r *rsa.PrivateKey, e *ecdsa.PrivateKey, claims map[string]any) string {
	h := map[string]string{"alg": alg, "kid": kid}
	if typ != "" {
		h["typ"] = typ
	}
	hdr, _ := json.Marshal(h)
	body, _ := json.Marshal(claims)
	input := b64(hdr) + "." + b64(body)
	sum := sha256.Sum256([]byte(input))
	var sig []byte
	if r != nil {
		sig, _ = rsa.SignPKCS1v15(rand.Reader, r, crypto.SHA256, sum[:])
	} else {
		rr, s, _ := ecdsa.Sign(rand.Reader, e, sum[:])
		sig = make([]byte, 64)
		rr.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	}
	return input + "." + b64(sig)
}

// PublicJWK is the public JWK of an RSA key.
func PublicJWK(kid string, k *rsa.PublicKey) map[string]any {
	return map[string]any{"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig",
		"n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())}
}
