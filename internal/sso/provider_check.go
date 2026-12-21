package sso

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/google/uuid"
)

// "Test connection" of a provider (POST /admin/v1/providers/{id}/test):
// a read-only dry run of the fetches a sign-in makes, through the same
// guarded client (§9.7). It never proves the client secret, and it never
// repeats what the provider answered nor where its host resolves.

// Codes of a failed check; stable, part of the admin API.
const (
	checkUnreachable     = "unreachable"
	checkAddressBlocked  = "address_blocked"
	checkIssuerMismatch  = "issuer_mismatch"
	checkInvalidDocument = "invalid_document"
	checkNoKeys          = "no_keys"
)

// Each administrator has providerTestBurst tests a minute; one more frees
// up every ProviderTestRetryAfter seconds.
const (
	providerTestBurst      = 10
	ProviderTestRetryAfter = 60 / providerTestBurst
)

// ProviderCheck is one step: discovery, issuer or jwks. Code is nil when
// it passed.
type ProviderCheck struct {
	ID   string  `json:"id"`
	OK   bool    `json:"ok"`
	Code *string `json:"code"`
}

// ProviderTest lists the steps that ran, in order; the first failure is
// the last one listed.
type ProviderTest struct {
	OK     bool            `json:"ok"`
	Checks []ProviderCheck `json:"checks"`
}

func (t *ProviderTest) add(id, code string) bool {
	c := ProviderCheck{ID: id, OK: code == ""}
	if code != "" {
		c.Code = &code
	}
	t.Checks = append(t.Checks, c)
	t.OK = c.OK
	return c.OK
}

// TestProvider checks a saved provider, enabled or not. It neither reads
// nor fills the caches of the login.
func (s *Service) TestProvider(ctx context.Context, a Actor, id uuid.UUID) (ProviderTest, error) {
	p, err := s.store.GetProvider(ctx, id)
	if err != nil {
		return ProviderTest{}, err
	}
	key := a.AdminTokenID.String()
	if a.UserID != nil {
		key = a.UserID.String()
	}
	if !s.rlProviderTest.Allow(key) {
		return ProviderTest{}, fail(http.StatusTooManyRequests, "rate_limited")
	}
	if p.Kind == "github" {
		return testGitHub(ctx, s.client, p), nil
	}
	return testOIDC(ctx, s.client, p), nil
}

func testOIDC(ctx context.Context, c *http.Client, p ProviderRow) ProviderTest {
	var t ProviderTest
	b, _, code := probe(ctx, c, discoveryURL(p), capDocument)
	var d discovery
	if code == "" && (json.Unmarshal(b, &d) != nil || d.Issuer == "" || d.checkEndpoints() != nil) {
		code = checkInvalidDocument
	}
	if !t.add("discovery", code) {
		return t
	}
	if d.Issuer != p.Issuer {
		code = checkIssuerMismatch
	}
	if !t.add("issuer", code) {
		return t
	}
	b, _, code = probe(ctx, c, d.JWKSURI, capJWKS)
	if code == "" {
		if ks, err := parseJWKS(b); err != nil {
			code = checkInvalidDocument
		} else if len(ks) == 0 {
			code = checkNoKeys
		}
	}
	t.add("jwks", code)
	return t
}

// testGitHub asks the API root. There is no discovery document, so this
// is the only check. A private GitHub Enterprise answers 401 and a spent
// anonymous quota 403: both still prove the API is there.
func testGitHub(ctx context.Context, c *http.Client, p ProviderRow) ProviderTest {
	var t ProviderTest
	b, status, code := probe(ctx, c, githubAPI(p)+"/", capDocument)
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		code = ""
	}
	var doc map[string]any
	if code == "" && json.Unmarshal(b, &doc) != nil {
		code = checkInvalidDocument
	}
	t.add("discovery", code)
	return t
}

// probe is one guarded GET with its failure reduced to a code. A refused
// address never got an answer (status 0); a redirect did, and counts as
// not reachable, as it does for the login.
func probe(ctx context.Context, c *http.Client, url string, limit int64) ([]byte, int, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, checkUnreachable
	}
	req.Header.Set("Accept", "application/json")
	b, status, err := do(c, req, limit)
	switch {
	case err == nil:
		return b, status, ""
	case status == 0 && errors.Is(err, ErrBlocked):
		return nil, 0, checkAddressBlocked
	}
	return b, status, checkUnreachable
}
