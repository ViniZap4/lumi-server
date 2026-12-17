// Copied from lumi-spec go/sso/exchange_test.go (vector loader).

package sso

import (
	"encoding/json"
	"reflect"
	"testing"
)

// merge deep-merges patch over base: objects merge key by key, null
// deletes, anything else replaces.
func merge(base, patch any) any {
	pm, ok := patch.(map[string]any)
	bm, ok2 := base.(map[string]any)
	if !ok || !ok2 {
		return patch
	}
	out := map[string]any{}
	for k, v := range bm {
		out[k] = v
	}
	for k, v := range pm {
		if v == nil {
			delete(out, k)
			continue
		}
		out[k] = merge(out[k], v)
	}
	return out
}

// mergeAccounts patches accounts by user (a patch list replaces the
// rows it names; an empty list erases every account).
func mergeAccounts(base, patch []any) []any {
	if len(patch) == 0 {
		return []any{}
	}
	out := []any{}
	for _, b := range base {
		row := b
		for _, p := range patch {
			if p.(map[string]any)["user"] == b.(map[string]any)["user"] {
				row = merge(b, p)
			}
		}
		out = append(out, row)
	}
	return out
}

func recast(v, dst any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dst)
}

// ExchangeCase is one built case of vectors/sso/exchange.json.
type ExchangeCase struct {
	Name    string
	World   ExchangeWorld
	Request ExchangeRequest
	Expect  ExchangeResult
}

// BuildExchangeCases reads the vector document (shared with the
// server's copy of this test).
func BuildExchangeCases(raw []byte) ([]ExchangeCase, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var out []ExchangeCase
	for _, c := range doc["cases"].([]any) {
		cm := c.(map[string]any)
		w := map[string]any{}
		for _, k := range []string{"now", "base_url", "providers", "clients", "identities", "accounts", "policy", "seen"} {
			w[k] = doc[k]
		}
		if wp, ok := cm["world"].(map[string]any); ok {
			for k, v := range wp {
				switch k {
				case "accounts":
					w[k] = mergeAccounts(w[k].([]any), v.([]any))
				case "identities", "seen":
					w[k] = v
				default:
					w[k] = merge(w[k], v)
				}
			}
		}
		req := doc["default_request"]
		if rp, ok := cm["request"]; ok {
			req = merge(req, rp)
		}
		ec := ExchangeCase{Name: cm["name"].(string)}
		if err := recast(w, &ec.World); err != nil {
			return nil, err
		}
		if err := recast(req, &ec.Request); err != nil {
			return nil, err
		}
		if err := recast(cm["expect"], &ec.Expect); err != nil {
			return nil, err
		}
		out = append(out, ec)
	}
	return out, nil
}

// CheckExchangeCase compares a result with the case's expectation.
func CheckExchangeCase(c ExchangeCase, got ExchangeResult) string {
	if got.Result != c.Expect.Result {
		return "result " + got.Result + ", want " + c.Expect.Result
	}
	if c.Expect.Session != nil && !reflect.DeepEqual(got.Session, c.Expect.Session) {
		b, _ := json.Marshal(got.Session)
		return "session " + string(b)
	}
	if c.Expect.MFA != "" && got.MFA != c.Expect.MFA {
		return "mfa " + got.MFA + ", want " + c.Expect.MFA
	}
	return ""
}

// TestExchange_Vectors runs vectors/sso/exchange.json through the
// server's copy of the reference (exchange_rules.go), which the real
// exchange path calls step by step.
func TestExchange_Vectors(t *testing.T) {
	var raw json.RawMessage
	load(t, "exchange.json", &raw)
	cases, err := BuildExchangeCases(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) < 37 {
		t.Fatalf("only %d cases", len(cases))
	}
	for _, c := range cases {
		if msg := CheckExchangeCase(c, ValidateExchange(c.World, c.Request)); msg != "" {
			t.Errorf("%s: %s", c.Name, msg)
		}
	}
}
