package mfa

// amrMFA are the RFC 8176 `amr` values that count on their own as a
// second factor done at the identity provider (docs/SPEC-ENTERPRISE.md
// §13.3): mfa (multiple factors), otp, hwk (hardware-held key), fido,
// sc (smart card). swk (a software-held key) counts only next to another
// method value, because on its own it is one possession factor.
var amrMFA = map[string]bool{"mfa": true, "otp": true, "hwk": true, "fido": true, "sc": true}

// MaxAMR bounds the amr values read from an ID token; a longer list is
// treated as absent.
const MaxAMR = 16

// SSOSatisfiesMFA reports whether an SSO sign-in already carries a second
// factor: only when the provider is trusted for it (trust_idp_mfa) and the
// ID token's amr names one of the values above (exact, case-sensitive),
// or swk together with another distinct value. Panel logins of server
// admins and GitHub providers never trust the IdP's MFA (§9.1, §9.10):
// pass trustIdPMFA=false there. Otherwise the SSO callback must ask a
// lumi factor (when the user has one or the policy requires one) before
// issuing the handoff code (T22).
func SSOSatisfiesMFA(trustIdPMFA bool, amr []string) bool {
	if !trustIdPMFA || len(amr) > MaxAMR {
		return false
	}
	swk, other := false, false
	for _, v := range amr {
		if amrMFA[v] {
			return true
		}
		switch {
		case v == "swk":
			swk = true
		case v != "":
			other = true
		}
	}
	return swk && other
}
