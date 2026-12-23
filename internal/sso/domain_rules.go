// Code copied from lumi-spec go/sso (docs/SPEC-ENTERPRISE.md §10.7); keep in step with
// spec/go/sso/rules.go. No change besides this header.

package sso

import (
	"strings"
	"unicode"
)

// MaxRules is the most domain rules a provider may have (§10.7).
const MaxRules = 200

// Rule is one domain rule of a provider.
type Rule struct {
	Domain string   `json:"domain"`
	Action string   `json:"action"` // create | ask | block
	Groups []string `json:"groups,omitempty"`
}

// Rules are a provider's domain rules, in order.
type Rules struct {
	Unmatched string `json:"unmatched,omitempty"` // ask (default) | block
	Items     []Rule `json:"items,omitempty"`
}

// Evidence is the person's domain (§10.7.1). Verified says that it comes
// from a verified email; a domain read from preferred_username is not.
type Evidence struct {
	Domain   string
	Verified bool
}

// Admission is step 4 of §10.1 for an identity that no account holds.
type Admission struct {
	// Outcome is create, request (nobody gets in; an admin decides) or
	// refused (sso_not_provisioned).
	Outcome  string   `json:"outcome"`
	Domain   string   `json:"domain"`
	Verified bool     `json:"verified"`
	Groups   []string `json:"groups"`
}

// asciiDomain is s in its ASCII form, or "" when it is not a plain host
// name with at least two labels. Only ASCII letters are lower-cased:
// Unicode lower-casing turns the Kelvin sign into k. Other characters
// must already be lower-case letters that no mapping changes. This
// reference is stricter than IDNA for scripts with combining marks; an
// IDNA library does the round trip of §10.7.1.
func asciiDomain(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	labels := strings.Split(string(b), ".")
	if len(labels) < 2 {
		return ""
	}
	for i, l := range labels {
		ascii := true
		for _, r := range l {
			if r < 0x80 {
				if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
					return ""
				}
				continue
			}
			ascii = false
			// Letters with a compatibility mapping: ligatures and full
			// width, letter-like symbols, mathematical letters.
			if !unicode.IsLower(r) && !unicode.Is(unicode.Lo, r) || unicode.ToLower(r) != r ||
				r >= 0xFB00 && r <= 0xFFFF || r >= 0x2000 && r <= 0x2BFF || r >= 0x1D400 && r <= 0x1D7FF ||
				r == 0xAA || r == 0xBA {
				return ""
			}
		}
		if !ascii {
			l = "xn--" + punycode([]rune(l))
			labels[i] = l
		}
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return ""
		}
	}
	d := strings.Join(labels, ".")
	if len(d) > 253 {
		return ""
	}
	return d
}

// punycode encodes a label (RFC 3492 §6.3).
func punycode(in []rune) string {
	var out []byte
	for _, r := range in {
		if r < 0x80 {
			out = append(out, byte(r))
		}
	}
	basic := len(out)
	if basic > 0 {
		out = append(out, '-')
	}
	n, delta, bias, first := rune(0x80), 0, 72, true
	for h := basic; h < len(in); {
		m := rune(unicode.MaxRune)
		for _, r := range in {
			if r >= n && r < m {
				m = r
			}
		}
		delta += int(m-n) * (h + 1)
		n = m
		for _, r := range in {
			if r < n {
				delta++
			}
			if r != n {
				continue
			}
			q := delta
			for k := 36; ; k += 36 {
				t := min(max(k-bias, 1), 26)
				if q < t {
					break
				}
				out = append(out, digit(t+(q-t)%(36-t)))
				q = (q - t) / (36 - t)
			}
			out = append(out, digit(q))
			d := delta / 2
			if first {
				d = delta / 700
			}
			first = false
			d += d / (h + 1)
			k := 0
			for ; d > 455; k += 36 {
				d /= 35
			}
			bias = k + 36*d/(d+38)
			delta = 0
			h++
		}
		delta++
		n++
	}
	return string(out)
}

func digit(d int) byte {
	if d < 26 {
		return byte('a' + d)
	}
	return byte('0' + d - 26)
}

// addressDomain is the domain of an address with exactly one @, in ASCII.
func addressDomain(a string) string {
	local, domain, ok := strings.Cut(a, "@")
	if !ok || local == "" {
		return ""
	}
	return asciiDomain(domain)
}

// PersonDomain is the domain the rules compare (§10.7.1), from the claims
// of a token that already passed ValidateIDToken. For kind github the
// claims are email and email_verified of the primary address.
func PersonDomain(p Provider, claims map[string]any) Evidence {
	id := Identity{Email: str(claims["email"]), EmailVerified: claims["email_verified"], XmsEdov: claims["xms_edov"]}
	if email := VerifiedEmail(p, id); email != "" {
		d := addressDomain(email)
		// A personal Google account can hold a company address, and keeps
		// it after the person leaves: only hd says the domain manages it.
		if d == "" || p.Vendor == "google" && d != "gmail.com" && asciiDomain(str(claims["hd"])) != d {
			return Evidence{}
		}
		return Evidence{Domain: d, Verified: true}
	}
	if p.Vendor != "entra" || !contains(p.AllowedTenants, str(claims["tid"])) || entraGuest(claims) {
		return Evidence{}
	}
	return Evidence{Domain: addressDomain(str(claims["preferred_username"]))}
}

// entraGuest reports a sign-in whose home is not the token's tenant. A
// guest's preferred_username is usually the address at home, without
// #EXT#, so idp and acct are read too. A claim of another type counts
// as a guest.
func entraGuest(c map[string]any) bool {
	if v, has := c["idp"]; has && (str(v) == "" || str(v) != str(c["iss"])) {
		return true
	}
	if v, has := c["acct"]; has {
		if n, ok := num(v); (!ok || n != 0) && str(v) != "0" {
			return true
		}
	}
	for _, k := range []string{"preferred_username", "upn"} {
		if strings.Contains(strings.ToUpper(str(c[k])), "#EXT#") {
			return true
		}
	}
	return false
}

// ValidateRules is the save-time check of §10.7.2: "" or the 422 code.
func ValidateRules(rs Rules) string {
	if rs.Unmatched != "" && rs.Unmatched != "ask" && rs.Unmatched != "block" {
		return "rule_action_invalid"
	}
	if len(rs.Items) > MaxRules {
		return "too_many_rules"
	}
	seen := map[string]bool{}
	for _, r := range rs.Items {
		d := asciiDomain(strings.TrimSpace(r.Domain))
		switch {
		case d == "":
			return "rule_domain_invalid"
		case seen[d]:
			return "rule_domain_duplicate"
		case r.Action != "create" && r.Action != "ask" && r.Action != "block":
			return "rule_action_invalid"
		case len(r.Groups) > 0 && r.Action != "create":
			return "rule_groups_need_create"
		}
		seen[d] = true
	}
	return ""
}

// Admit is step 4 of §10.1 for an identity that steps 1 to 3 left without
// an account. record is the provider's access_requests; blocked is true
// when an admin blocked this identity.
func Admit(p Provider, rs Rules, record, blocked bool, claims map[string]any) Admission {
	e := PersonDomain(p, claims)
	a := Admission{Outcome: "refused", Domain: e.Domain, Verified: e.Verified, Groups: []string{}}
	if blocked || ValidateRules(rs) != "" {
		return a
	}
	action := "ask"
	if len(rs.Items) == 0 {
		id := Identity{Email: str(claims["email"]), EmailVerified: claims["email_verified"], XmsEdov: claims["xms_edov"]}
		if Resolve(p, id, nil, nil, "").Outcome == "provision" {
			action = "create"
		}
	} else {
		if rs.Unmatched != "" {
			action = rs.Unmatched
		}
		for _, r := range rs.Items {
			if e.Domain != "" && asciiDomain(strings.TrimSpace(r.Domain)) == e.Domain {
				action = r.Action
				a.Groups = append(a.Groups, r.Groups...)
				break
			}
		}
	}
	switch {
	case action == "create":
		a.Outcome = "create"
	case action == "ask" && record:
		a.Outcome = "request"
	}
	return a
}
