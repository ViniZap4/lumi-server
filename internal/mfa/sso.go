package mfa

// amrMFA are the RFC 8176 `amr` values that count as a second factor done
// at the identity provider (docs/SPEC-ENTERPRISE.md §13.3).
var amrMFA = map[string]bool{"mfa": true, "otp": true, "hwk": true, "swk": true, "fido": true, "sc": true}

// SSOSatisfiesMFA reports whether an SSO sign-in already carries a second
// factor: only when the provider is trusted for it (trust_idp_mfa) and the
// ID token's amr names one of the values above. Panel logins of server
// admins never trust the IdP's MFA (§9.10): pass trustIdPMFA=false there.
// Otherwise the SSO callback must ask a lumi factor (when the user has one
// or the policy requires one) before issuing the handoff code (T22).
func SSOSatisfiesMFA(trustIdPMFA bool, amr []string) bool {
	if !trustIdPMFA {
		return false
	}
	for _, v := range amr {
		if amrMFA[v] {
			return true
		}
	}
	return false
}
