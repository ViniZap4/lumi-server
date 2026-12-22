package sso

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestExchange_RulesInStepWithSpec fails when exchange_rules.go drifts
// from lumi-spec go/sso/exchange.go.
func TestExchange_RulesInStepWithSpec(t *testing.T) {
	spec := filepath.Join(filepath.Dir(vectorDir(t)), "..", "go", "sso", "exchange.go")
	want, err := os.ReadFile(spec)
	if err != nil {
		t.Skip("spec checkout not found")
	}
	got, err := os.ReadFile("exchange_rules.go")
	if err != nil {
		t.Fatal(err)
	}
	_, body, ok := strings.Cut(string(got), "\n\n")
	if !ok || body != string(want) {
		t.Fatal("internal/sso/exchange_rules.go differs from spec/go/sso/exchange.go: copy it again")
	}
}

// TestSSO_RulesInStepWithSpec fails when rules.go drifts from lumi-spec
// go/sso/sso.go.
func TestSSO_RulesInStepWithSpec(t *testing.T) {
	want, err := os.ReadFile(filepath.Join(filepath.Dir(vectorDir(t)), "..", "go", "sso", "sso.go"))
	if err != nil {
		t.Skip("spec checkout not found")
	}
	got, err := os.ReadFile("rules.go")
	if err != nil {
		t.Fatal(err)
	}
	_, body, _ := strings.Cut(string(got), "\n\n")
	if body != strings.ReplaceAll(string(want), "lumi-spec/go/ops", "lumi-server/internal/specops/ops") {
		t.Fatal("internal/sso/rules.go differs from spec/go/sso/sso.go: copy it again")
	}
}

// TestExchange_BodyCaps pins the caps of §9.12.3 (32/16/8 KiB).
func TestExchange_BodyCaps(t *testing.T) {
	if MaxExchangeBody != 32<<10 || MaxSubjectToken != 16<<10 || MaxClientAssertion != 8<<10 {
		t.Fatal("caps changed")
	}
	tok := SubjectToken{Raw: strings.Repeat("a", MaxSubjectToken+1), Alg: "RS256", Key: "known", SignatureValid: true}
	if r := SubjectTokenReason(ExchangeProvider{}, ExchangeClient{}, tok, 0); r != "malformed" {
		t.Fatal(r)
	}
}
