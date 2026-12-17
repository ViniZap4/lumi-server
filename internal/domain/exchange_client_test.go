package domain

import "testing"

// TestExchange_ClientKindNotDeclarable: no login, register or redeem
// body can declare client = exchange (docs/SPEC-ENTERPRISE.md §9.12.5).
func TestExchange_ClientKindNotDeclarable(t *testing.T) {
	for _, c := range []string{"exchange", "EXCHANGE", " exchange "} {
		if _, err := NormaliseClient(c); err == nil {
			t.Fatalf("%q was accepted", c)
		}
	}
	if !(Session{Client: ClientExchange}).IsExchange() || (Session{Client: ClientWeb}).IsExchange() {
		t.Fatal("IsExchange")
	}
}
