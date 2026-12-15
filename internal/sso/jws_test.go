package sso

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/sso/ssotest"
)

// TestSSO_JWSForgery (T21): real tokens through the whole pipeline —
// alg none, HS256 with the public key, a tampered payload, an unknown
// kid and a malformed token are refused with the §9.5 reasons; a good
// RS256 and ES256 token pass.
func TestSSO_JWSForgery(t *testing.T) {
	idp := ssotest.New()
	defer idp.Close()
	p := ProviderRow{ID: uuid.New(), Slug: "acme", Kind: "oidc", Issuer: idp.Issuer(), ClientID: idp.ClientID}
	pol := NetPolicy{AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, RootCAs: idp.Pool()}
	clock := time.Now()
	o := newOIDCRuntime(pol.Client(), func() time.Time { return clock })
	ctx := context.Background()
	d, err := o.discover(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	check := func(name, raw, want string) {
		t.Helper()
		_, got, err := o.ValidateRaw(ctx, p, d, raw, "n-1")
		if err != nil || got != want {
			t.Errorf("%s: got %q (%v), want %q", name, got, err, want)
		}
	}
	good := idp.IDToken("n-1")
	check("rs256", good, "ok")
	parts := strings.Split(good, ".")
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	check("none", enc(map[string]string{"alg": "none", "kid": "k1"})+"."+parts[1]+".", "alg_not_allowed")
	check("hs256", enc(map[string]string{"alg": "HS256", "kid": "k1"})+"."+parts[1]+"."+parts[2], "alg_not_allowed")
	check("ps256", enc(map[string]string{"alg": "PS256", "kid": "k1"})+"."+parts[1]+"."+parts[2], "alg_not_allowed")
	var claims map[string]any
	b, _ := base64.RawURLEncoding.DecodeString(parts[1])
	_ = json.Unmarshal(b, &claims)
	claims["sub"] = "someone-else"
	check("tampered", parts[0]+"."+enc(claims)+"."+parts[2], "bad_signature")
	check("unknown kid", enc(map[string]string{"alg": "RS256", "kid": "nope"})+"."+parts[1]+"."+parts[2], "unknown_kid")
	check("no kid", enc(map[string]string{"alg": "RS256"})+"."+parts[1]+"."+parts[2], "unknown_kid")
	check("malformed", "a.b", "malformed")
	check("huge", strings.Repeat("a", MaxIDToken+1), "malformed")
	check("nonce", idp.IDToken("other"), "bad_nonce")
	idp.Rotate("ES256")
	check("es256 within a minute of the last refresh", idp.IDToken("n-1"), "unknown_kid")
	clock = clock.Add(61 * time.Second)
	check("es256 after rotation", idp.IDToken("n-1"), "ok")
	idp.Claims["aud"] = []any{idp.ClientID, "other"}
	check("multi aud no azp", idp.IDToken("n-1"), "bad_azp")
	idp.Claims["azp"] = idp.ClientID
	check("multi aud azp", idp.IDToken("n-1"), "ok")
	idp.Claims["iss"] = "https://evil.example"
	check("issuer", idp.IDToken("n-1"), "bad_issuer")
}
