// Code copied from lumi-spec go/sso/exchange.go (docs/SPEC-ENTERPRISE.md §9.12);
// keep in step with spec/go/sso/exchange.go, byte for byte below this header.

package sso

// Token exchange for trusted backends (docs/SPEC-ENTERPRISE.md §9.12,
// RFC 8693). This is the pure reference of the request checks: the
// signature and key lookups are inputs (as for ValidateIDToken), the
// replay store, identities and accounts are in-memory lists. Vectors:
// vectors/sso/exchange.json. Stdlib only.

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

// RFC 8693 / RFC 7523 identifiers.
const (
	GrantTokenExchange   = "urn:ietf:params:oauth:grant-type:token-exchange"
	TokenTypeAccess      = "urn:ietf:params:oauth:token-type:access_token"
	TokenTypeJWT         = "urn:ietf:params:oauth:token-type:jwt"
	TokenTypeIDToken     = "urn:ietf:params:oauth:token-type:id_token"
	ClientAssertionType  = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	ExchangePath         = "/api/auth/exchange"
	AssertionMaxLifetime = 300
	ExchangeMaxLifetime  = 86400
	ExchangeMinSession   = 60
)

// Exchange limits (§9.12.3).
const (
	MaxExchangeBody      = 32 << 10
	MaxSubjectToken      = 16 << 10
	MaxClientAssertion   = 8 << 10
	MinJTI, MaxJTI       = 16, 128
	DefaultExchangeTTL   = 3600
	DefaultMaxTokenAge   = 900
	DefaultExchangeRate  = 300
	StableSubjectSub     = "sub"
	StableSubjectEntraID = "entra_oid"
)

// ExchangeProvider is a provider as the exchange reads it: the §9.5
// fields plus config.exchange_audiences, config.stable_subject and
// config.trust_idp_mfa.
type ExchangeProvider struct {
	Provider
	ExchangeAudiences []string `json:"exchange_audiences,omitempty"`
	StableSubject     string   `json:"stable_subject,omitempty"`
	TrustIdPMFA       bool     `json:"trust_idp_mfa,omitempty"`
	Disabled          bool     `json:"disabled,omitempty"`
}

// StableMode is the provider's effective stable_subject: forced to
// entra_oid for vendor entra, sub otherwise unless set.
func (p ExchangeProvider) StableMode() string {
	if p.Vendor == "entra" {
		return StableSubjectEntraID
	}
	if p.StableSubject == StableSubjectEntraID {
		return StableSubjectEntraID
	}
	return StableSubjectSub
}

// ExchangeClient is one exchange_clients row (§9.12.2).
type ExchangeClient struct {
	Slug               string   `json:"slug,omitempty"`
	Provider           string   `json:"provider"`
	AllowedAZP         []string `json:"allowed_azp"`
	RequiredScope      string   `json:"required_scope"`
	SessionTTLSeconds  int64    `json:"session_ttl_seconds,omitempty"`
	MaxTokenAgeSeconds int64    `json:"max_token_age_seconds,omitempty"`
	MFAAcrValues       []string `json:"mfa_acr_values,omitempty"`
	Enabled            bool     `json:"enabled"`
}

// TTL is session_ttl_seconds with its default.
func (c ExchangeClient) TTL() int64 {
	if c.SessionTTLSeconds <= 0 {
		return DefaultExchangeTTL
	}
	return c.SessionTTLSeconds
}

// MaxAge is max_token_age_seconds with its default.
func (c ExchangeClient) MaxAge() int64 {
	if c.MaxTokenAgeSeconds <= 0 {
		return DefaultMaxTokenAge
	}
	return c.MaxTokenAgeSeconds
}

// ExchangeForm is the request body (§9.12.3 table), already decoded.
type ExchangeForm struct {
	Origin              string `json:"origin,omitempty"` // the Origin header
	GrantType           string `json:"grant_type"`
	SubjectToken        string `json:"subject_token,omitempty"`
	SubjectTokenType    string `json:"subject_token_type"`
	ClientID            string `json:"client_id"`
	ClientAssertionType string `json:"client_assertion_type"`
	ClientAssertion     string `json:"client_assertion,omitempty"`
	RequestedTokenType  string `json:"requested_token_type,omitempty"`
	Audience            string `json:"audience,omitempty"`
	Resource            string `json:"resource,omitempty"`
	ActorToken          string `json:"actor_token,omitempty"`
	ActorTokenType      string `json:"actor_token_type,omitempty"`
	Scope               string `json:"scope,omitempty"`
}

// CheckExchangeForm is step 1 without the feature gate: "" or the
// answer ("invalid_request", "invalid_request/browser_origin",
// "unsupported_token_type", "invalid_target").
func CheckExchangeForm(f ExchangeForm, baseURL string) string {
	if f.Origin != "" {
		return "invalid_request/browser_origin"
	}
	if f.ActorToken != "" || f.ActorTokenType != "" || f.Scope != "" {
		return "invalid_request"
	}
	if f.GrantType != GrantTokenExchange || f.ClientID == "" || f.SubjectToken == "" || f.ClientAssertion == "" {
		return "invalid_request"
	}
	if f.ClientAssertionType != ClientAssertionType {
		return "invalid_request"
	}
	switch f.SubjectTokenType {
	case TokenTypeAccess, TokenTypeJWT:
	default:
		return "unsupported_token_type"
	}
	if f.RequestedTokenType != "" && f.RequestedTokenType != TokenTypeAccess {
		return "invalid_request"
	}
	base := strings.TrimRight(baseURL, "/")
	for _, t := range []string{f.Audience, f.Resource} {
		if t != "" && strings.TrimRight(t, "/") != base {
			return "invalid_target"
		}
	}
	return ""
}

// Assertion is a decoded client assertion plus the facts the caller
// established (key found by kid with a fitting kty, signature).
type Assertion struct {
	Alg      string         `json:"alg"`
	KeyFound bool           `json:"key_found"`
	SigValid bool           `json:"signature_valid"`
	Claims   map[string]any `json:"claims"`
}

// AssertionReason is step 2 after the client lookup: "" when the
// assertion authenticates clientID, else the audited reason.
func AssertionReason(a Assertion, clientID, baseURL string, now int64) string {
	if a.Alg != "RS256" && a.Alg != "ES256" {
		return "assertion_alg"
	}
	if !a.KeyFound {
		return "assertion_kid"
	}
	if !a.SigValid {
		return "assertion_signature"
	}
	c := a.Claims
	if str(c["iss"]) != clientID || str(c["sub"]) != clientID {
		return "assertion_iss"
	}
	aud, ok := singleAud(c["aud"])
	if !ok || aud != strings.TrimRight(baseURL, "/")+ExchangePath {
		return "assertion_aud"
	}
	exp, ok1 := num(c["exp"])
	iat, ok2 := num(c["iat"])
	if !ok1 || !ok2 || int64(exp) <= now || int64(exp)-int64(iat) > AssertionMaxLifetime || int64(iat) > now+Skew {
		return "assertion_time"
	}
	if j := str(c["jti"]); len(j) < MinJTI || len(j) > MaxJTI {
		return "assertion_jti"
	}
	return ""
}

// AssertionReplayKey is the replay-store key of an assertion (§9.12.3a).
func AssertionReplayKey(c map[string]any) string { return "assertion:" + str(c["jti"]) }

// singleAud reads aud as exactly one value (a string, or an array of
// length 1).
func singleAud(v any) (string, bool) {
	switch a := v.(type) {
	case string:
		return a, a != ""
	case []any:
		if len(a) == 1 {
			s, ok := a[0].(string)
			return s, ok && s != ""
		}
	}
	return "", false
}

// SubjectToken is the decoded subject token plus the caller's facts.
type SubjectToken struct {
	Alg            string         `json:"alg"`
	Typ            string         `json:"typ,omitempty"`
	Kid            string         `json:"kid,omitempty"`
	Key            string         `json:"key"` // known | after_refresh | unknown
	SignatureValid bool           `json:"signature_valid"`
	Malformed      bool           `json:"malformed,omitempty"`
	Raw            string         `json:"raw,omitempty"` // for the hash replay key
	Claims         map[string]any `json:"claims"`
}

var guidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func guidOK(s string) bool { return guidRe.MatchString(s) }

// EntraStableSubject is "entra:<tid>:<oid>" (lower case) from claims, or
// "" when either is missing or not canonical (§9.12.4).
func EntraStableSubject(c map[string]any) string {
	tid, oid := str(c["tid"]), str(c["oid"])
	if !guidOK(tid) || !guidOK(oid) {
		return ""
	}
	return "entra:" + strings.ToLower(tid) + ":" + strings.ToLower(oid)
}

func hasScope(c map[string]any, want string) (bool, bool) {
	present := false
	for _, k := range []string{"scp", "scope"} {
		v, ok := c[k]
		if !ok {
			continue
		}
		present = true
		var parts []string
		switch x := v.(type) {
		case string:
			parts = strings.Fields(x)
		case []any:
			for _, e := range x {
				if s, ok := e.(string); ok {
					parts = append(parts, s)
				}
			}
		}
		for _, p := range parts {
			if p == want {
				return true, true
			}
		}
	}
	return false, present
}

// SubjectTokenReason is steps 3 to 11: "ok" or the first failing reason.
func SubjectTokenReason(p ExchangeProvider, cl ExchangeClient, tok SubjectToken, now int64) string {
	// 3. Form.
	if tok.Malformed || len(tok.Raw) > MaxSubjectToken {
		return "malformed"
	}
	switch tok.Typ {
	case "", "JWT", "at+jwt", "application/at+jwt":
	default:
		return "bad_type"
	}
	if tok.Alg != "RS256" && tok.Alg != "ES256" {
		return "alg_not_allowed"
	}
	// 4. Key.
	if tok.Key == "unknown" || tok.Key == "" {
		return "unknown_kid"
	}
	if !tok.SignatureValid {
		return "bad_signature"
	}
	c := tok.Claims
	// 5. Issuer (Entra template; tid allow-list).
	iss := str(c["iss"])
	want := p.Issuer
	tmpl := strings.Contains(want, "{tenantid}")
	if tmpl {
		if str(c["tid"]) == "" {
			return "bad_issuer"
		}
		want = strings.ReplaceAll(want, "{tenantid}", str(c["tid"]))
	}
	if iss == "" || iss != want {
		return "bad_issuer"
	}
	if (tmpl || len(p.AllowedTenants) > 0) && !contains(p.AllowedTenants, str(c["tid"])) {
		return "tenant_not_allowed"
	}
	// 6. Audience: exactly one, in exchange_audiences.
	aud, ok := singleAud(c["aud"])
	if !ok || !contains(p.ExchangeAudiences, aud) {
		return "bad_audience"
	}
	// 7. Authorised party.
	azp := str(c["azp"])
	if azp == "" || !contains(cl.AllowedAZP, azp) || azp == p.ClientID {
		return "bad_azp"
	}
	// 8. Delegated, for this purpose.
	scoped, hasScp := hasScope(c, cl.RequiredScope)
	_, hasRoles := c["roles"]
	if str(c["idtyp"]) == "app" || hasRoles && !hasScp {
		return "app_only_token"
	}
	if !scoped {
		return "bad_scope"
	}
	// 9. Time.
	exp, ok := num(c["exp"])
	if !ok || int64(exp) <= now {
		return "expired"
	}
	if nbf, present := c["nbf"]; present {
		n, ok := num(nbf)
		if !ok || int64(n) > now+Skew {
			return "not_yet_valid"
		}
	}
	iat, ok := num(c["iat"])
	if !ok || int64(iat) > now+Skew {
		return "bad_iat"
	}
	if int64(iat) < now-cl.MaxAge() {
		return "token_too_old"
	}
	if int64(exp)-int64(iat) > ExchangeMaxLifetime {
		return "lifetime_too_long"
	}
	// 10. Subject.
	if sub := str(c["sub"]); sub == "" || len(sub) > MaxSubject {
		return "bad_subject"
	}
	if p.StableMode() == StableSubjectEntraID && EntraStableSubject(c) == "" {
		return "missing_stable_subject"
	}
	// 11. Provider restrictions.
	if p.HostedDomain != "" && str(c["hd"]) != p.HostedDomain {
		return "hd_mismatch"
	}
	return "ok"
}

// SubjectReplayKey is jti, else uti, else the SHA-256 of the raw token.
func SubjectReplayKey(tok SubjectToken) string {
	if j := str(tok.Claims["jti"]); j != "" {
		return "subject:" + j
	}
	if u := str(tok.Claims["uti"]); u != "" {
		return "subject:" + u
	}
	sum := sha256.Sum256([]byte(tok.Raw))
	return "subject:sha256:" + hex.EncodeToString(sum[:])
}

// amrMFA mirrors §13.3: the amr values that are a second factor alone.
var amrMFA = map[string]bool{"mfa": true, "otp": true, "hwk": true, "fido": true, "sc": true}

// AMRSatisfies is the §13.3 amr rule (≤ 16 values; swk counts only with
// another value).
func AMRSatisfies(amr []string) bool {
	if len(amr) > 16 {
		return false
	}
	swk, other := false, false
	for _, v := range amr {
		if amrMFA[v] {
			return true
		}
		if v == "swk" {
			swk = true
		} else if v != "" {
			other = true
		}
	}
	return swk && other
}

func strList(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := []string{}
	for _, x := range arr {
		s, ok := x.(string)
		if !ok || len(s) > 64 {
			return nil
		}
		out = append(out, s)
	}
	return out
}

// IdPMFAProven is §9.12.6 item 1.
func IdPMFAProven(p ExchangeProvider, cl ExchangeClient, c map[string]any) bool {
	if !p.TrustIdPMFA {
		return false
	}
	if amr := strList(c["amr"]); amr != nil && AMRSatisfies(amr) {
		return true
	}
	if a := str(c["acr"]); a != "" && contains(cl.MFAAcrValues, a) {
		return true
	}
	acrs := strList(c["acrs"])
	if len(acrs) > 16 {
		return false
	}
	for _, a := range acrs {
		if contains(cl.MFAAcrValues, a) {
			return true
		}
	}
	return false
}

// ExchangeExpiry is §9.12.5: min(now + ttl, token exp, now + sso ttl),
// ok false when under ExchangeMinSession away.
func ExchangeExpiry(now, ttl, tokenExp, ssoTTL int64) (int64, bool) {
	e := now + ttl
	if tokenExp < e {
		e = tokenExp
	}
	if ssoTTL > 0 && now+ssoTTL < e {
		e = now + ssoTTL
	}
	return e, e-now >= ExchangeMinSession
}

// ---- whole-request reference (vectors) -----------------------------------------

// ExchangeIdentity is a linked identity of a provider.
type ExchangeIdentity struct {
	Provider      string `json:"provider"`
	Subject       string `json:"subject"`
	StableSubject string `json:"stable_subject,omitempty"`
	User          string `json:"user"`
	Confirmed     bool   `json:"confirmed"`
}

// ExchangeAccount is an account the exchange may reach.
type ExchangeAccount struct {
	User        string `json:"user"`
	State       string `json:"state"` // active | disabled | erased
	Email       string `json:"email,omitempty"`
	Factor      bool   `json:"factor"`
	ServerAdmin bool   `json:"server_admin"`
	OrgAdmin    bool   `json:"org_admin,omitempty"`
}

// ExchangePolicy is the server policy the exchange reads.
type ExchangePolicy struct {
	MFA           string `json:"mfa"` // optional | required | required_for_admins
	SSOSessionTTL int64  `json:"sso_session_ttl"`
}

// ExchangeWorld is everything ValidateExchange reads.
type ExchangeWorld struct {
	Now        int64                       `json:"now"`
	BaseURL    string                      `json:"base_url"`
	Providers  map[string]ExchangeProvider `json:"providers"`
	Clients    map[string]ExchangeClient   `json:"clients"`
	Identities []ExchangeIdentity          `json:"identities"`
	Accounts   []ExchangeAccount           `json:"accounts"`
	Policy     ExchangePolicy              `json:"policy"`
	Seen       []string                    `json:"seen"`
}

// ExchangeRequest is one request: the form plus the decoded assertion
// and subject token.
type ExchangeRequest struct {
	Form      ExchangeForm `json:"form"`
	Assertion Assertion    `json:"assertion"`
	Token     SubjectToken `json:"token"`
}

// ExchangeSession is the session an accepted exchange issues.
type ExchangeSession struct {
	User       string `json:"user"`
	AuthMethod string `json:"auth_method"`
	Client     string `json:"client"`
	ExpiresAt  int64  `json:"expires_at"`
	Fresh      bool   `json:"fresh"`
}

// ExchangeResult is "ok" or "<oauth error>[/<reason>]", plus the session
// and the audited mfa (idp | none) on success, and the audited reason of
// a step-2 failure.
type ExchangeResult struct {
	Result  string           `json:"result"`
	Session *ExchangeSession `json:"session,omitempty"`
	MFA     string           `json:"mfa,omitempty"`
	Audit   string           `json:"-"`
}

// ValidateExchange applies §9.12.3 steps 1 to 15 in order.
func ValidateExchange(w ExchangeWorld, r ExchangeRequest) ExchangeResult {
	if res := CheckExchangeForm(r.Form, w.BaseURL); res != "" {
		return ExchangeResult{Result: res}
	}
	seen := map[string]bool{}
	for _, k := range w.Seen {
		seen[k] = true
	}
	// 2. Client authentication.
	cl, ok := w.Clients[r.Form.ClientID]
	if !ok || !cl.Enabled {
		return ExchangeResult{Result: "invalid_client", Audit: "unknown_client"}
	}
	p, ok := w.Providers[cl.Provider]
	if !ok || p.Disabled || p.Kind != "" && p.Kind != "oidc" {
		return ExchangeResult{Result: "invalid_client", Audit: "provider_unusable"}
	}
	if reason := AssertionReason(r.Assertion, r.Form.ClientID, w.BaseURL, w.Now); reason != "" {
		return ExchangeResult{Result: "invalid_client", Audit: reason}
	}
	if k := AssertionReplayKey(r.Assertion.Claims); seen[k] {
		return ExchangeResult{Result: "invalid_client", Audit: "assertion_replayed"}
	}
	// 3–11.
	if reason := SubjectTokenReason(p, cl, r.Token, w.Now); reason != "ok" {
		return ExchangeResult{Result: "invalid_grant/" + reason}
	}
	// 12. Replay.
	if seen[SubjectReplayKey(r.Token)] {
		return ExchangeResult{Result: "invalid_grant/replayed"}
	}
	// 13. Resolve.
	c := r.Token.Claims
	var user string
	for _, id := range w.Identities {
		if id.Provider != cl.Provider || !id.Confirmed {
			continue
		}
		if p.StableMode() == StableSubjectEntraID {
			if id.StableSubject != "" && id.StableSubject == EntraStableSubject(c) {
				user = id.User
			}
		} else if id.Subject == str(c["sub"]) {
			user = id.User
		}
	}
	var acct *ExchangeAccount
	for i := range w.Accounts {
		if w.Accounts[i].User == user {
			acct = &w.Accounts[i]
		}
	}
	if user == "" || acct == nil || acct.State != "active" {
		return ExchangeResult{Result: "invalid_grant/not_linked"}
	}
	if acct.ServerAdmin {
		return ExchangeResult{Result: "invalid_grant/subject_not_allowed"}
	}
	// 14. MFA.
	mfa := "none"
	required := acct.Factor || w.Policy.MFA == "required" || w.Policy.MFA == "required_for_admins" && acct.OrgAdmin
	if IdPMFAProven(p, cl, c) {
		mfa = "idp"
	} else if required {
		return ExchangeResult{Result: "invalid_grant/mfa_required"}
	}
	// 15. Issue.
	exp, _ := num(c["exp"])
	ssoTTL := w.Policy.SSOSessionTTL
	if ssoTTL <= 0 {
		ssoTTL = 7 * 24 * 3600
	}
	at, ok := ExchangeExpiry(w.Now, cl.TTL(), int64(exp), ssoTTL)
	if !ok {
		return ExchangeResult{Result: "invalid_grant/expired"}
	}
	slug := cl.Slug
	if slug == "" {
		slug = r.Form.ClientID
	}
	return ExchangeResult{Result: "ok", MFA: mfa, Session: &ExchangeSession{
		User: user, AuthMethod: "exchange:" + slug, Client: "exchange", ExpiresAt: at, Fresh: false,
	}}
}
