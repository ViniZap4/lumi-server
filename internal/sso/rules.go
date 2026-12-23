// Code copied from lumi-spec go/sso (docs/SPEC-ENTERPRISE.md §9.5, §10); keep in step with
// spec/go/sso/sso.go. The only change is the import of the ops NFD helper.

// Package sso is the reference for the claim rules of lumi's SSO
// (docs/SPEC-ENTERPRISE.md §9.5, §10): ID token claim validation (the
// signature and key lookup are inputs, not computed here), how a
// validated identity resolves to an account, username derivation for
// just-in-time provisioning, and group-claim mapping. Vectors:
// vectors/sso.
package sso

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// Skew is the clock tolerance, in seconds; MaxAge bounds iat.
const (
	Skew       = 60
	MaxAge     = 600
	MaxSubject = 255
)

// Provider is what validation and resolution read from a provider row.
type Provider struct {
	Slug                string   `json:"slug"`
	Kind                string   `json:"kind"`             // oidc | github
	Vendor              string   `json:"vendor,omitempty"` // entra | google | "" (generic)
	Issuer              string   `json:"issuer"`
	ClientID            string   `json:"client_id"`
	AllowedTenants      []string `json:"allowed_tenants,omitempty"`
	HostedDomain        string   `json:"hosted_domain,omitempty"`
	EmailLinking        bool     `json:"email_linking,omitempty"`
	AllowedEmailDomains []string `json:"allowed_email_domains,omitempty"`
	AllowedOrgs         []string `json:"allowed_orgs,omitempty"`
	JIT                 bool     `json:"jit,omitempty"`
	JITUnrestricted     bool     `json:"jit_unrestricted,omitempty"`
}

// PersonalTenant is the Microsoft tenant that holds every personal
// account (outlook.com, hotmail.com, ...): allowing it allows anyone.
const PersonalTenant = "9188040d-6c67-4c5b-b112-36a304b66dad"

// Restricted reports whether the provider limits who it signs in
// (§9.1). A restriction counts only where the login can enforce it:
// allowed tenants for vendor entra, a hosted domain for vendor google,
// allowed orgs for kind github, and an email domain allow-list for all.
func (p Provider) Restricted() bool {
	switch {
	case len(p.AllowedEmailDomains) > 0:
		return true
	case p.Kind == "github":
		return len(p.AllowedOrgs) > 0
	case p.Vendor == "entra":
		return len(p.AllowedTenants) > 0
	case p.Vendor == "google":
		return p.HostedDomain != ""
	}
	return false
}

// ValidateConfig is the save-time check of §9.1 and §9.6: Microsoft's
// tenant for personal accounts is never allowed, and JIT needs a
// restriction or an explicit jit_unrestricted. Returns "" or an error
// code.
func ValidateConfig(p Provider) string {
	if strings.Contains(strings.ToLower(p.Issuer), PersonalTenant) {
		return "tenant_not_allowed"
	}
	for _, t := range p.AllowedTenants {
		if strings.EqualFold(strings.TrimSpace(t), PersonalTenant) {
			return "tenant_not_allowed"
		}
	}
	if p.JIT && !p.Restricted() && !p.JITUnrestricted {
		return "jit_needs_restriction"
	}
	return ""
}

// Token is a decoded ID token plus the facts the caller established.
type Token struct {
	Alg            string         `json:"alg"`
	Kid            string         `json:"kid,omitempty"`
	Key            string         `json:"key"` // known | after_refresh | unknown
	SignatureValid bool           `json:"signature_valid"`
	Claims         map[string]any `json:"claims"`
}

func num(v any) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// ValidateIDToken applies §9.5 in order and returns "ok" or the first
// failing reason.
func ValidateIDToken(p Provider, tok Token, now int64, nonce string) string {
	if tok.Alg != "RS256" && tok.Alg != "ES256" {
		return "alg_not_allowed"
	}
	if tok.Kid == "" || tok.Key == "unknown" {
		return "unknown_kid"
	}
	if !tok.SignatureValid {
		return "bad_signature"
	}
	c := tok.Claims
	iss := str(c["iss"])
	wantIss := p.Issuer
	if strings.Contains(wantIss, "{tenantid}") {
		wantIss = strings.ReplaceAll(wantIss, "{tenantid}", str(c["tid"]))
		if str(c["tid"]) == "" {
			return "bad_issuer"
		}
	}
	if iss == "" || iss != wantIss {
		return "bad_issuer"
	}
	var auds []string
	switch a := c["aud"].(type) {
	case string:
		auds = []string{a}
	case []any:
		for _, x := range a {
			if s, ok := x.(string); ok {
				auds = append(auds, s)
			}
		}
	}
	found := false
	for _, a := range auds {
		if a == p.ClientID {
			found = true
		}
	}
	if !found {
		return "bad_audience"
	}
	azp, hasAzp := c["azp"]
	if len(auds) > 1 && !hasAzp {
		return "bad_azp"
	}
	if hasAzp && str(azp) != p.ClientID {
		return "bad_azp"
	}
	exp, ok := num(c["exp"])
	if !ok || int64(exp) <= now-Skew {
		return "expired"
	}
	iat, ok := num(c["iat"])
	if !ok || int64(iat) > now+Skew || int64(iat) < now-MaxAge {
		return "bad_iat"
	}
	if nbf, present := c["nbf"]; present {
		n, ok := num(nbf)
		if !ok || int64(n) > now+Skew {
			return "not_yet_valid"
		}
	}
	if str(c["nonce"]) == "" || str(c["nonce"]) != nonce {
		return "bad_nonce"
	}
	if sub := str(c["sub"]); sub == "" || len(sub) > MaxSubject {
		return "bad_subject"
	}
	// Whenever allowed_tenants is set, and always for the issuer template.
	if strings.Contains(p.Issuer, "{tenantid}") || len(p.AllowedTenants) > 0 {
		if tid := str(c["tid"]); tid == "" || !contains(p.AllowedTenants, tid) {
			return "tenant_not_allowed"
		}
	}
	if p.HostedDomain != "" && str(c["hd"]) != p.HostedDomain {
		return "hd_mismatch"
	}
	return "ok"
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// Identity is a validated sign-in.
type Identity struct {
	Issuer        string `json:"issuer"`
	Subject       string `json:"sub"`
	Email         string `json:"email,omitempty"`
	EmailVerified any    `json:"email_verified,omitempty"`
	XmsEdov       any    `json:"xms_edov,omitempty"`
}

// VerifiedEmail is §10.5: the email when it counts as verified, else "".
func VerifiedEmail(p Provider, id Identity) string {
	if id.Email == "" {
		return ""
	}
	if b, ok := id.EmailVerified.(bool); ok && b {
		return id.Email
	}
	if p.Vendor == "entra" {
		if b, ok := id.XmsEdov.(bool); ok && b {
			return id.Email
		}
	}
	return ""
}

// Linked is a row of external_identities.
type Linked struct {
	Provider string `json:"provider"`
	Issuer   string `json:"issuer"`
	Subject  string `json:"sub"`
	User     string `json:"user"`
}

// Account is a local account.
type Account struct {
	Username string `json:"username"`
	Email    string `json:"email,omitempty"`
	State    string `json:"state"` // active | disabled | locked
}

// Outcome is how a sign-in resolves.
type Outcome struct {
	Outcome string `json:"outcome"` // login|link|link_confirm_required|provision|not_provisioned|identity_in_use
	User    string `json:"user,omitempty"`
}

func emailDomain(e string) string {
	at := strings.LastIndex(e, "@")
	if at < 0 {
		return ""
	}
	return strings.ToLower(e[at+1:])
}

func domainAllowed(p Provider, email string) bool {
	d := emailDomain(email)
	for _, a := range p.AllowedEmailDomains {
		if strings.ToLower(a) == d && d != "" {
			return true
		}
	}
	return false
}

// Resolve is §10.1. linkUser is the signed-in user of a link flow, or "".
func Resolve(p Provider, id Identity, linked []Linked, accounts []Account, linkUser string) Outcome {
	state := map[string]string{}
	for _, a := range accounts {
		state[a.Username] = a.State
	}
	for _, l := range linked {
		if l.Issuer == id.Issuer && l.Subject == id.Subject {
			if linkUser != "" && l.User != linkUser {
				return Outcome{Outcome: "identity_in_use"}
			}
			// The password lockout never blocks SSO (§10.1): only a
			// disabled account is refused.
			if state[l.User] == "disabled" || state[l.User] == "" {
				return Outcome{Outcome: "not_provisioned"}
			}
			return Outcome{Outcome: "login", User: l.User}
		}
	}
	hasIdentityOf := func(user string) bool {
		for _, l := range linked {
			if l.User == user && l.Provider == p.Slug {
				return true
			}
		}
		return false
	}
	if linkUser != "" {
		if hasIdentityOf(linkUser) {
			return Outcome{Outcome: "identity_in_use"}
		}
		return Outcome{Outcome: "link", User: linkUser}
	}
	email := VerifiedEmail(p, id)
	if p.EmailLinking && email != "" && domainAllowed(p, email) {
		var match []string
		for _, a := range accounts {
			if a.State == "active" && a.Email != "" && strings.EqualFold(a.Email, email) {
				match = append(match, a.Username)
			}
		}
		if len(match) == 1 && !hasIdentityOf(match[0]) {
			return Outcome{Outcome: "link_confirm_required", User: match[0]}
		}
	}
	if p.JIT {
		if ValidateConfig(p) != "" {
			return Outcome{Outcome: "not_provisioned"} // fail closed on a config that should not exist
		}
		if len(p.AllowedEmailDomains) > 0 && (email == "" || !domainAllowed(p, email)) {
			return Outcome{Outcome: "not_provisioned"}
		}
		return Outcome{Outcome: "provision"}
	}
	return Outcome{Outcome: "not_provisioned"}
}

// Reserved usernames are never assigned by provisioning.
var Reserved = []string{"admin", "root", "system", "lumi", "api", "support", "owner", "null", "anonymous"}

// MaxUsername is the username limit in bytes; MaxSuffix the last suffix tried.
const (
	MaxUsername = 32
	MaxSuffix   = 50
)

// NormalizeUsername is the §10.3 normalisation of one candidate.
func NormalizeUsername(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	dash := false
	for _, r := range ops.NFDKey(s) {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
			dash = false
			continue
		}
		if !dash {
			b.WriteByte('-')
			dash = true
		}
	}
	out := strings.Trim(b.String(), "-._")
	if len(out) > MaxUsername {
		out = strings.Trim(out[:MaxUsername], "-._")
	}
	return out
}

// Claims are the values username derivation reads.
type Claims struct {
	UsernameClaim string `json:"username_claim,omitempty"`
	Email         string `json:"email,omitempty"`
	Name          string `json:"name,omitempty"`
}

// localName is the part of a candidate that may become a username (§10.3).
// Everybody sees a username, so an address gives only what comes before its
// first "@". Entra names a guest <address at home>#EXT#@<tenant>, with "_"
// for the "@": the part before the last "_" is the guest's.
func localName(s string) string {
	s, _, _ = strings.Cut(strings.ToLower(s), "@")
	if guest, _, ok := strings.Cut(s, "#ext#"); ok {
		s = guest
		if i := strings.LastIndex(s, "_"); i >= 0 {
			s = s[:i]
		}
	}
	return s
}

// DeriveUsername is §10.3: the first usable candidate, then suffixes.
// It returns "" and "username_exhausted" when no name is free.
func DeriveUsername(c Claims, taken []string) (string, string) {
	base := ""
	for _, cand := range []string{c.UsernameClaim, c.Email, c.Name, "user"} {
		if n := NormalizeUsername(localName(cand)); len(n) >= 2 {
			base = n
			break
		}
	}
	busy := func(u string) bool { return contains(Reserved, u) || contains(taken, u) }
	if !busy(base) {
		return base, ""
	}
	for i := 2; i <= MaxSuffix; i++ {
		suffix := fmt.Sprintf("-%d", i)
		stem := base
		if len(stem)+len(suffix) > MaxUsername {
			stem = strings.Trim(stem[:MaxUsername-len(suffix)], "-._")
		}
		if u := stem + suffix; !busy(u) {
			return u, ""
		}
	}
	return "", "username_exhausted"
}

// Mapping maps one claim value to a group.
type Mapping struct {
	Value string `json:"value"`
	Group string `json:"group"`
}

// Row is a user's membership of a group.
type Row struct {
	Role   string  `json:"role"`
	Manual bool    `json:"manual"`
	IdP    *string `json:"idp"`
}

// ClaimValues reads a groups claim: a string or an array of strings;
// anything else contributes nothing.
func ClaimValues(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// SyncGroups is §10.4 for one user and provider. rows maps group -> row
// and is updated in place.
func SyncGroups(provider string, values []string, mappings []Mapping, rows map[string]*Row) {
	want := map[string]bool{}
	for _, m := range mappings {
		if contains(values, m.Value) {
			want[m.Group] = true
		}
	}
	for g := range want {
		r, ok := rows[g]
		if !ok {
			p := provider
			rows[g] = &Row{Role: "member", IdP: &p}
			continue
		}
		if r.IdP == nil {
			p := provider
			r.IdP = &p
		}
	}
	for g, r := range rows {
		if want[g] || r.IdP == nil || *r.IdP != provider {
			continue
		}
		r.IdP = nil
		if !r.Manual {
			delete(rows, g)
		}
	}
}
