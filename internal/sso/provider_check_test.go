package sso

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

type oneProvider struct {
	Store
	p ProviderRow
}

func (o oneProvider) GetProvider(_ context.Context, id uuid.UUID) (ProviderRow, error) {
	if id != o.p.ID {
		return ProviderRow{}, domain.ErrNotFound
	}
	return o.p, nil
}

func loopback() []netip.Prefix {
	return []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
}

// outcome is "discovery issuer jwks:no_keys": the checks that ran.
func outcome(r ProviderTest) string {
	var out []string
	for _, c := range r.Checks {
		s := c.ID
		if c.Code != nil {
			s += ":" + *c.Code
		}
		if c.OK != (c.Code == nil) {
			s += "(ok disagrees with code)"
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

// p256Key is the P-256 base point, a valid public key.
const p256Key = `{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","use":"sig","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}]}`

func TestProviderTest_Codes(t *testing.T) {
	const leak = "internal-secret-body"
	doc := func(issuer, jwks string) string { // SELF is the server's own URL
		b, _ := json.Marshal(map[string]string{"issuer": issuer, "authorization_endpoint": "https://a.example/a",
			"token_endpoint": "https://a.example/t", "jwks_uri": jwks})
		return string(b)
	}
	type answer struct {
		status int
		body   string
	}
	good := answer{200, doc("SELF", "SELF/keys")}
	for _, c := range []struct {
		name       string
		disc, keys answer
		kind       string
		blocked    bool
		want       string
	}{
		{name: "good", disc: good, keys: answer{200, p256Key}, want: "discovery issuer jwks"},
		{name: "error status", disc: answer{500, leak}, want: "discovery:unreachable"},
		{name: "redirect", disc: answer{302, leak}, want: "discovery:unreachable"},
		{name: "not json", disc: answer{200, leak}, want: "discovery:invalid_document"},
		{name: "json without endpoints", disc: answer{200, `{"issuer":"SELF"}`}, want: "discovery:invalid_document"},
		{name: "http endpoint", disc: answer{200, doc("SELF", "http://a.example/keys")}, want: "discovery:invalid_document"},
		{name: "no issuer", disc: answer{200, doc("", "SELF/keys")}, want: "discovery:invalid_document"},
		{name: "other issuer", disc: answer{200, doc("https://"+leak+".example", "SELF/keys")}, want: "discovery issuer:issuer_mismatch"},
		{name: "keys gone", disc: good, keys: answer{404, leak}, want: "discovery issuer jwks:unreachable"},
		{name: "keys not json", disc: good, keys: answer{200, leak}, want: "discovery issuer jwks:invalid_document"},
		{name: "empty key set", disc: good, keys: answer{200, `{"keys":[]}`}, want: "discovery issuer jwks:no_keys"},
		{name: "no usable key", disc: good, keys: answer{200, `{"keys":[{"kty":"oct","kid":"x"}]}`}, want: "discovery issuer jwks:no_keys"},
		{name: "private address", disc: good, blocked: true, want: "discovery:address_blocked"},
		{name: "github", kind: "github", disc: answer{200, `{"current_user_url":"x"}`}, want: "discovery"},
		{name: "github enterprise in private mode", kind: "github", disc: answer{401, `{"message":"` + leak + `"}`}, want: "discovery"},
		{name: "github not there", kind: "github", disc: answer{404, leak}, want: "discovery:unreachable"},
		{name: "github is a web page", kind: "github", disc: answer{200, "<html>" + leak}, want: "discovery:invalid_document"},
		{name: "github private address", kind: "github", disc: answer{200, `{}`}, blocked: true, want: "discovery:address_blocked"},
	} {
		t.Run(c.name, func(t *testing.T) {
			hits := 0
			var srv *httptest.Server
			srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits++
				a := c.disc
				if r.URL.Path == "/keys" {
					a = c.keys
				}
				if a.status == 302 {
					w.Header().Set("Location", srv.URL+"/elsewhere")
				}
				w.WriteHeader(a.status)
				_, _ = w.Write([]byte(strings.ReplaceAll(a.body, "SELF", srv.URL)))
			}))
			defer srv.Close()
			net := NetPolicy{RootCAs: poolOf(srv)}
			if !c.blocked {
				net.AllowedCIDRs = loopback()
			}
			kind := c.kind
			if kind == "" {
				kind = "oidc"
			}
			p := ProviderRow{ID: uuid.New(), Kind: kind, Issuer: srv.URL, ClientID: "lumi"} // disabled, no secret
			s := NewService(oneProvider{p: p}, nil, nil, Options{Net: net})
			r, err := s.TestProvider(context.Background(), Actor{}, p.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got := outcome(r); got != c.want || r.OK != !strings.Contains(c.want, ":") {
				t.Fatalf("got %q ok=%v, want %q", got, r.OK, c.want)
			}
			if c.blocked && hits != 0 {
				t.Fatalf("a blocked address got %d requests", hits)
			}
			b, _ := json.Marshal(r)
			for _, bad := range []string{leak, "127.0.0.1", "http"} {
				if strings.Contains(string(b), bad) {
					t.Fatalf("the answer leaks %q: %s", bad, b)
				}
			}
			if len(s.oidc.disc) != 0 || len(s.oidc.jwks) != 0 {
				t.Fatal("the test filled the login's cache")
			}
		})
	}
}

func TestProviderTest_NothingListening(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	p := ProviderRow{ID: uuid.New(), Kind: "oidc", Issuer: srv.URL}
	srv.Close()
	s := NewService(oneProvider{p: p}, nil, nil, Options{Net: NetPolicy{AllowedCIDRs: loopback()}})
	r, err := s.TestProvider(context.Background(), Actor{}, p.ID)
	if err != nil || outcome(r) != "discovery:unreachable" {
		t.Fatalf("%s %v", outcome(r), err)
	}
}

// TestProviderTest_RateLimited: the budget is per administrator, and an
// unknown provider is a plain 404.
func TestProviderTest_RateLimited(t *testing.T) {
	p := ProviderRow{ID: uuid.New(), Kind: "oidc", Issuer: "https://127.0.0.1:1"}
	s := NewService(oneProvider{p: p}, nil, nil, Options{})
	a, b := uuid.New(), uuid.New()
	run := func(u, id uuid.UUID) error {
		_, err := s.TestProvider(context.Background(), Actor{UserID: &u}, id)
		return err
	}
	if err := run(a, uuid.New()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unknown provider: %v", err)
	}
	for range providerTestBurst {
		if err := run(a, p.ID); err != nil {
			t.Fatal(err)
		}
	}
	var e *Error
	if err := run(a, p.ID); !errors.As(err, &e) || e.Status != 429 || e.Code != "rate_limited" {
		t.Fatalf("over the budget: %v", err)
	}
	if err := run(b, p.ID); err != nil {
		t.Fatalf("another administrator: %v", err)
	}
}
