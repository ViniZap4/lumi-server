package sso

import "testing"

// TestExchange_JSONDuplicateKeysRefused: a repeated key (parameter
// smuggling) is refused, never "last one wins".
func TestExchange_JSONDuplicateKeysRefused(t *testing.T) {
	for _, c := range []struct {
		body string
		ok   bool
	}{
		{`{"client_id":"a","grant_type":"g"}`, true},
		{`{"client_assertion":"garbage","client_assertion":"valid"}`, false},
		{`{"client_id":"a"}{"client_id":"b"}`, false},
		{`{"client_id":1}`, false},
		{`{"client_id":{"x":"y"}}`, false},
		{`["client_id"]`, false},
		{`{"client_id":"a"`, false},
	} {
		if _, ok := decodeFlatJSON([]byte(c.body)); ok != c.ok {
			t.Errorf("%s: ok=%v", c.body, ok)
		}
	}
}
