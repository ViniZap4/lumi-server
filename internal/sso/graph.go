package sso

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// DefaultGraphBase is Microsoft Graph. The overage call goes here and
// never to the URL inside _claim_sources (§9.6, T3).
const DefaultGraphBase = "https://graph.microsoft.com"

// graphGroups resolves an Entra groups overage with an app-only token
// (client credentials, GroupMember.Read.All): POST
// /v1.0/users/{oid}/getMemberObjects. Any failure is an error; the
// caller fails closed when the provider has mappings.
func (s *Service) graphGroups(ctx context.Context, d discovery, p ProviderRow, secret, oid string) ([]string, error) {
	if oid == "" || strings.ContainsAny(oid, "/?#%") || len(oid) > 64 {
		return nil, fmt.Errorf("%w: overage without a usable oid", ErrUnavailable)
	}
	base := strings.TrimRight(s.opts.GraphBaseURL, "/")
	if base == "" {
		base = DefaultGraphBase
	}
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {p.ClientID},
		"client_secret": {secret},
		"scope":         {base + "/.default"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	b, _, err := do(s.client, req, capDocument)
	if err != nil {
		return nil, err
	}
	var tr tokenResponse
	if err := json.Unmarshal(b, &tr); err != nil || tr.AccessToken == "" {
		return nil, fmt.Errorf("%w: no app-only token for Graph", ErrUnavailable)
	}
	body, _ := json.Marshal(map[string]bool{"securityEnabledOnly": false})
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1.0/users/"+url.PathEscape(oid)+"/getMemberObjects", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tr.AccessToken)
	b, _, err = do(s.client, req, capDocument)
	tr.AccessToken = "" // discarded after this request (T13)
	if err != nil {
		return nil, err
	}
	var out struct {
		Value    []string `json:"value"`
		NextLink string   `json:"@odata.nextLink"`
	}
	if err := json.Unmarshal(b, &out); err != nil || out.NextLink != "" {
		return nil, fmt.Errorf("%w: Graph answer not usable", ErrUnavailable)
	}
	return out.Value, nil
}
