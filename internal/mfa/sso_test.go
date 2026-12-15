package mfa

import "testing"

// TestMFA_SSOWithoutAMRNeedsFactor (T22): SSO counts as the second factor
// only for a provider trusted for MFA whose token says so in amr. The
// SSO callback itself lands with wave E2, which calls SSOSatisfiesMFA.
func TestMFA_SSOWithoutAMRNeedsFactor(t *testing.T) {
	for _, c := range []struct {
		trust bool
		amr   []string
		want  bool
	}{
		{true, []string{"pwd"}, false},
		{true, nil, false},
		{false, []string{"mfa"}, false},
		{false, []string{"hwk", "otp"}, false},
		{true, []string{"pwd", "mfa"}, true},
		{true, []string{"otp"}, true},
		{true, []string{"fido"}, true},
		{true, []string{"MFA"}, false}, // exact values only
		{true, []string{"kba", "sms"}, false},
		{true, []string{"swk"}, false},
		{true, []string{"swk", "swk"}, false},
		{true, []string{"swk", "pin"}, true},
		{true, []string{"hwk"}, true},
		{true, []string{"sc"}, true},
		{true, make([]string, MaxAMR+1), false},
		{true, append(make([]string, MaxAMR), "mfa"), false},
	} {
		if got := SSOSatisfiesMFA(c.trust, c.amr); got != c.want {
			t.Fatalf("trust=%v amr=%v: %v, want %v", c.trust, c.amr, got, c.want)
		}
	}
}
