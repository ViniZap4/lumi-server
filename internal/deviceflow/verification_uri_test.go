package deviceflow

import (
	"strings"
	"testing"
)

// TestDeviceFlow_VerificationURIValidation is the table of §11.6 (T35).
func TestDeviceFlow_VerificationURIValidation(t *testing.T) {
	allowed := []string{"https://lumi.example", "http://localhost:5173"}
	for _, c := range []struct {
		uri string
		ok  bool
	}{
		{"https://lumi.example/#/dispositivo", true},
		{"https://lumi.example/dispositivo", true},
		{"http://lumi.example/#/dispositivo", false},
		{"http://localhost:5173/#/dispositivo", true},
		{"https://user:pw@lumi.example/#/dispositivo", false},
		{"https://lumi.example/dispositivo?x=1", false},
		{"https://lumi.example/?#/dispositivo", false},
		{"https://evil.example/#/dispositivo", false},
		{"https://lumi.example.evil.example/", false},
		{"lumi://device", false},
		{"/#/dispositivo", false},
		{"https://lumi.example/" + strings.Repeat("a", 600), false},
		{"", false},
	} {
		err := CheckVerificationURI(c.uri, allowed)
		if (err == nil) != c.ok {
			t.Errorf("%q: err %v, want ok=%v", c.uri, err, c.ok)
		}
	}
	if got := CompleteURI("https://lumi.example/#/dispositivo", "ABCD-EFGH"); got != "https://lumi.example/#/dispositivo?code=ABCD-EFGH" {
		t.Fatal(got)
	}
	if got := CompleteURI("https://lumi.example/dispositivo", "ABCD-EFGH"); got != "https://lumi.example/dispositivo?code=ABCD-EFGH" {
		t.Fatal(got)
	}
}
