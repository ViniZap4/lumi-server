package sso

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// GitHub adapter (docs/SPEC-ENTERPRISE.md §9.4): OAuth, not OIDC. The
// subject is the numeric account id, never the login; the email used is
// the primary one with verified true; allowed_orgs need an active
// membership; group values are "org/team-slug".

const githubDotCom = "https://github.com"

func githubBase(p ProviderRow) string { return strings.TrimRight(p.Issuer, "/") }

func githubAPI(p ProviderRow) string {
	if githubBase(p) == githubDotCom {
		return "https://api.github.com"
	}
	return githubBase(p) + "/api/v3"
}

func githubAuthorize(p ProviderRow) string { return githubBase(p) + "/login/oauth/authorize" }
func githubToken(p ProviderRow) string     { return githubBase(p) + "/login/oauth/access_token" }

func githubScopes(p ProviderRow) string {
	s := []string{"read:user", "user:email"}
	if len(p.Config.AllowedOrgs) > 0 {
		s = append(s, "read:org")
	}
	return strings.Join(s, " ")
}

// identity is a validated sign-in from any provider kind.
type identity struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified any
	XmsEdov       any
	Name          string
	UsernameClaim string
	Groups        []string
	Overage       bool
	// AMR is the OIDC ID token's amr (RFC 8176), strings only; nil for
	// GitHub, a missing claim, or a malformed one (§13.3).
	AMR []string
	// TID and OID are Entra's tenant and object ids (§9.12.4), "" when
	// absent.
	TID, OID string
	// Claims are what the domain rules read (PersonDomain): the ID
	// token's, or for GitHub the primary address. Never stored.
	Claims map[string]any
}

func ghGet(ctx context.Context, c *http.Client, p ProviderRow, path, token string, v any) error {
	b, err := getJSON(ctx, c, githubAPI(p)+path, capDocument, map[string]string{
		"Authorization":        "Bearer " + token,
		"Accept":               "application/vnd.github+json",
		"X-GitHub-Api-Version": "2022-11-28",
	})
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%w: github answer is not JSON", ErrUnavailable)
	}
	return nil
}

// githubIdentity reads the account behind an access token. reason is ""
// or a §9.11 refusal (org_not_allowed).
func githubIdentity(ctx context.Context, c *http.Client, p ProviderRow, token string) (identity, string, error) {
	var u struct {
		ID    json.Number `json:"id"`
		Login string      `json:"login"`
		Name  string      `json:"name"`
	}
	if err := ghGet(ctx, c, p, "/user", token, &u); err != nil {
		return identity{}, "", err
	}
	sub := u.ID.String()
	if _, err := strconv.ParseInt(sub, 10, 64); err != nil || sub == "" {
		return identity{}, "bad_subject", nil
	}
	id := identity{Issuer: githubBase(p), Subject: sub, Name: u.Name, UsernameClaim: u.Login}
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := ghGet(ctx, c, p, "/user/emails", token, &emails); err == nil {
		for _, e := range emails {
			if e.Primary && e.Verified {
				id.Email, id.EmailVerified = e.Email, true
			}
		}
	}
	id.Claims = map[string]any{"email": id.Email, "email_verified": id.EmailVerified}
	if len(p.Config.AllowedOrgs) > 0 {
		ok := false
		for _, org := range p.Config.AllowedOrgs {
			var m struct {
				State string `json:"state"`
			}
			if err := ghGet(ctx, c, p, "/user/memberships/orgs/"+url.PathEscape(org), token, &m); err == nil && m.State == "active" {
				ok = true
				break
			}
		}
		if !ok {
			return identity{}, "org_not_allowed", nil
		}
	}
	var teams []struct {
		Slug string `json:"slug"`
		Org  struct {
			Login string `json:"login"`
		} `json:"organization"`
	}
	if err := ghGet(ctx, c, p, "/user/teams?per_page=100", token, &teams); err == nil {
		for _, t := range teams {
			if t.Org.Login != "" && t.Slug != "" {
				id.Groups = append(id.Groups, t.Org.Login+"/"+t.Slug)
			}
		}
	} else {
		// Unknown, not none: with mappings the sign-in is refused, else it
		// would take the person out of every mapped group.
		id.Overage = true
	}
	return id, "", nil
}

// githubExchange trades the code (GitHub answers JSON when asked).
func githubExchange(ctx context.Context, c *http.Client, p ProviderRow, secret, code, redirectURI, verifier string) (string, error) {
	form := url.Values{
		"client_id":     {p.ClientID},
		"client_secret": {secret},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, githubToken(p), strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrBlocked, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	b, _, err := do(c, req, capDocument)
	if err != nil {
		return "", err
	}
	var tr tokenResponse
	if err := json.Unmarshal(b, &tr); err != nil || tr.Error != "" || tr.AccessToken == "" {
		return "", fmt.Errorf("%w: github refused the code", ErrUnavailable)
	}
	return tr.AccessToken, nil
}
