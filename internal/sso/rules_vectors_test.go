package sso

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func load(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vectorDir(t), name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

// TestIDTokenVectors runs vectors/sso/idtoken.json.
func TestSSO_IDTokenVectors(t *testing.T) {
	var doc struct {
		Now       int64               `json:"now"`
		Nonce     string              `json:"nonce"`
		Providers map[string]Provider `json:"providers"`
		Cases     []struct {
			Name     string `json:"name"`
			Provider string `json:"provider"`
			Token    Token  `json:"token"`
			Expect   string `json:"expect"`
		} `json:"cases"`
	}
	load(t, "idtoken.json", &doc)
	for _, c := range doc.Cases {
		if got := ValidateIDToken(doc.Providers[c.Provider], c.Token, doc.Now, doc.Nonce); got != c.Expect {
			t.Errorf("%s: got %s, want %s", c.Name, got, c.Expect)
		}
	}
}

// TestLinkingVectors runs vectors/sso/linking.json.
func TestSSO_LinkingVectors(t *testing.T) {
	var doc struct {
		Providers map[string]Provider `json:"providers"`
		Accounts  []Account           `json:"accounts"`
		Linked    []Linked            `json:"linked"`
		Cases     []struct {
			Name     string   `json:"name"`
			Provider string   `json:"provider"`
			Identity Identity `json:"identity"`
			LinkUser string   `json:"link_user"`
			Expect   Outcome  `json:"expect"`
		} `json:"cases"`
	}
	load(t, "linking.json", &doc)
	for _, c := range doc.Cases {
		p, ok := doc.Providers[c.Provider]
		if !ok {
			t.Fatalf("%s: unknown provider", c.Name)
		}
		if got := Resolve(p, c.Identity, doc.Linked, doc.Accounts, c.LinkUser); got != c.Expect {
			t.Errorf("%s: got %+v, want %+v", c.Name, got, c.Expect)
		}
	}
}

// TestUsernameVectors runs vectors/sso/username.json.
func TestSSO_UsernameVectors(t *testing.T) {
	var doc struct {
		Reserved []string `json:"reserved"`
		Cases    []struct {
			Name   string   `json:"name"`
			Claims Claims   `json:"claims"`
			Taken  []string `json:"taken"`
			Expect struct {
				Username string `json:"username"`
				Error    string `json:"error"`
			} `json:"expect"`
		} `json:"cases"`
	}
	load(t, "username.json", &doc)
	if !reflect.DeepEqual(doc.Reserved, Reserved) {
		t.Errorf("reserved list differs: %v", doc.Reserved)
	}
	for _, c := range doc.Cases {
		u, e := DeriveUsername(c.Claims, c.Taken)
		if u != c.Expect.Username || e != c.Expect.Error {
			t.Errorf("%s: got %q %q, want %q %q", c.Name, u, e, c.Expect.Username, c.Expect.Error)
		}
	}
}

// TestMappingVectors runs vectors/sso/mapping.json.
func TestSSO_MappingVectors(t *testing.T) {
	var doc struct {
		Mappings []Mapping `json:"mappings"`
		Cases    []struct {
			Name     string `json:"name"`
			Provider string `json:"provider"`
			Claim    any    `json:"claim"`
			Overage  *struct {
				Graph      []string `json:"graph"`
				GraphError bool     `json:"graph_error"`
			} `json:"overage"`
			Rows   map[string]*Row `json:"rows"`
			Expect struct {
				Rows  map[string]*Row `json:"rows"`
				Error string          `json:"error"`
			} `json:"expect"`
		} `json:"cases"`
	}
	load(t, "mapping.json", &doc)
	for _, c := range doc.Cases {
		values := ClaimValues(c.Claim)
		if c.Overage != nil {
			if c.Overage.GraphError {
				if c.Expect.Error != "sso_groups_unavailable" {
					t.Errorf("%s: a Graph failure must fail closed", c.Name)
				}
				continue
			}
			values = c.Overage.Graph
		}
		SyncGroups(c.Provider, values, doc.Mappings, c.Rows)
		if !reflect.DeepEqual(c.Rows, c.Expect.Rows) {
			got, _ := json.Marshal(c.Rows)
			want, _ := json.Marshal(c.Expect.Rows)
			t.Errorf("%s: got %s, want %s", c.Name, got, want)
		}
	}
}

func TestSSO_JITNeedsRestrictionRule(t *testing.T) {
	if ValidateConfig(Provider{JIT: true}) != "jit_needs_restriction" {
		t.Error("open JIT must be refused")
	}
	if ValidateConfig(Provider{JIT: true, JITUnrestricted: true}) != "" || ValidateConfig(Provider{JIT: true, Vendor: "google", HostedDomain: "x.com"}) != "" {
		t.Error("restricted or explicit JIT must pass")
	}
}

// TestSSO_ConfigVectors runs vectors/sso/config.json.
func TestSSO_ConfigVectors(t *testing.T) {
	var doc struct {
		Cases []struct {
			Name     string   `json:"name"`
			Provider Provider `json:"provider"`
			Expect   string   `json:"expect"`
		} `json:"cases"`
	}
	load(t, "config.json", &doc)
	if len(doc.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range doc.Cases {
		got := ValidateConfig(c.Provider)
		if got == "" {
			got = "ok"
		}
		if got != c.Expect {
			t.Errorf("%s: got %s, want %s", c.Name, got, c.Expect)
		}
	}
}

// vectorDir is spec/vectors/sso, read in place (LUMI_SPEC_DIR or the
// umbrella checkout next to the server); the tests skip without it.
func vectorDir(t *testing.T) string {
	t.Helper()
	if d := os.Getenv("LUMI_SPEC_DIR"); d != "" {
		return filepath.Join(d, "vectors", "sso")
	}
	d := filepath.Join("..", "..", "..", "spec", "vectors", "sso")
	if _, err := os.Stat(filepath.Join(d, "idtoken.json")); err != nil {
		t.Skip("spec/vectors/sso not found (server checked out without the umbrella repo)")
	}
	return d
}
