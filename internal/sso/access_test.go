package sso

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// TestSSO_RulesVectors runs vectors/sso/rules.json: the domain rules, access
// requests and blocks of §10.7, and the save-time check of the rules.
func TestSSO_RulesVectors(t *testing.T) {
	var doc struct {
		Providers map[string]Provider `json:"providers"`
		RuleSets  map[string]Rules    `json:"rule_sets"`
		Cases     []struct {
			Name     string         `json:"name"`
			Provider string         `json:"provider"`
			Rules    string         `json:"rules"`
			Record   *bool          `json:"access_requests"`
			Blocked  bool           `json:"blocked"`
			Claims   map[string]any `json:"claims"`
			Expect   Admission      `json:"expect"`
		} `json:"cases"`
		Save []struct {
			Name   string `json:"name"`
			Rules  Rules  `json:"rules"`
			Expect string `json:"expect"`
		} `json:"save"`
	}
	if _, err := os.Stat(filepath.Join(vectorDir(t), "rules.json")); err != nil {
		t.Skip("spec/vectors/sso/rules.json not found (older spec)")
	}
	load(t, "rules.json", &doc)
	if len(doc.Cases) == 0 || len(doc.Save) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range doc.Cases {
		p, ok := doc.Providers[c.Provider]
		rs, ok2 := doc.RuleSets[c.Rules]
		if !ok || !ok2 {
			t.Fatalf("%s: unknown provider or rule set", c.Name)
		}
		if got := Admit(p, rs, c.Record == nil || *c.Record, c.Blocked, c.Claims); !reflect.DeepEqual(got, c.Expect) {
			t.Errorf("%s: got %+v, want %+v", c.Name, got, c.Expect)
		}
	}
	for _, c := range doc.Save {
		got := ValidateRules(c.Rules)
		if got == "" {
			got = "ok"
		}
		if got != c.Expect {
			t.Errorf("save, %s: got %s, want %s", c.Name, got, c.Expect)
		}
	}
	many := Rules{Items: make([]Rule, MaxRules+1)}
	if got := ValidateRules(many); got != "too_many_rules" {
		t.Errorf("%d rules: got %q", len(many.Items), got)
	}
}

// TestSSO_SetRulesMatchesVectors: the save path of the admin API gives
// the same code as the reference, names the place, and stores ASCII.
func TestSSO_SetRulesMatchesVectors(t *testing.T) {
	if _, err := os.Stat(filepath.Join(vectorDir(t), "rules.json")); err != nil {
		t.Skip("spec/vectors/sso/rules.json not found (older spec)")
	}
	var doc struct {
		Save []struct {
			Name   string `json:"name"`
			Rules  Rules  `json:"rules"`
			Expect string `json:"expect"`
		} `json:"save"`
	}
	load(t, "rules.json", &doc)
	for _, c := range doc.Save {
		items := []DomainRuleInput{}
		for _, r := range c.Rules.Items {
			in := DomainRuleInput{Domain: r.Domain, Action: r.Action}
			for range r.Groups {
				in.GroupIDs = append(in.GroupIDs, uuid.New())
			}
			items = append(items, in)
		}
		var p ProviderRow
		got := "ok"
		if err := p.setRules(&RulesInput{Unmatched: c.Rules.Unmatched, Items: &items}); err != nil {
			var e *Error
			if !errors.As(err, &e) || e.Status != 422 || !strings.HasPrefix(e.Reason, "rules.") {
				t.Errorf("%s: %v", c.Name, err)
				continue
			}
			got = e.Code
		}
		if got != c.Expect {
			t.Errorf("%s: got %s, want %s", c.Name, got, c.Expect)
		}
	}
}

func TestSSO_SetRulesKeepsIDsAndASCII(t *testing.T) {
	known, foreign := uuid.New(), uuid.New()
	p := ProviderRow{Rules: []DomainRule{{ID: known, Domain: "example.com", Action: "ask"}}}
	items := []DomainRuleInput{{ID: &foreign, Domain: " BÜCHER.example", Action: "ask"}, {ID: &known, Domain: "Example.COM", Action: "block"}}
	if err := p.setRules(&RulesInput{Items: &items}); err == nil {
		t.Fatal("upper-case non-ASCII accepted") // only ASCII letters are lower-cased
	}
	items[0].Domain = " bücher.example"
	if err := p.setRules(&RulesInput{Items: &items}); err != nil {
		t.Fatal(err)
	}
	if p.Rules[0].Domain != "xn--bcher-kva.example" || p.Rules[0].ID == foreign || p.Rules[1].ID != known || p.Rules[1].Domain != "example.com" || p.RulesUnmatched != "ask" {
		t.Fatalf("%+v", p)
	}
	items = make([]DomainRuleInput, MaxRules+1)
	var e *Error
	if err := p.setRules(&RulesInput{Items: &items}); !errors.As(err, &e) || e.Code != "too_many_rules" {
		t.Fatalf("201 rules: %v", err)
	}
	if err := p.setRules(&RulesInput{Unmatched: "ask"}); !errors.As(err, &e) || e.Code != "invalid" {
		t.Fatalf("no items: %v", err)
	}
	items = []DomainRuleInput{{Domain: "example.com", Action: "create"}}
	for range maxGroupsPerRule + 1 {
		items[0].GroupIDs = append(items[0].GroupIDs, uuid.New())
	}
	if err := p.setRules(&RulesInput{Items: &items}); !errors.As(err, &e) || e.Code != "invalid" || e.Reason != "rules.items[0].group_ids" {
		t.Fatalf("21 groups: %v", err)
	}
}

// TestSSO_RequestTextIsData: what the provider says is cut and stripped
// of characters that change how other text reads.
func TestSSO_RequestTextIsData(t *testing.T) {
	for in, want := range map[string]string{
		"Ana\u202e\u2066 Lima\u200b\x00\r\n": "Ana Lima",
		"a\xffb":                             "ab",
		"<b>x</b>":                           "<b>x</b>",
		strings.Repeat("é", 100):             strings.Repeat("é", 80),
	} {
		if got := cleanText(in, 80); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestSSO_ProviderIcon(t *testing.T) {
	for want, p := range map[string]ProviderRow{
		"github": {Kind: "github"}, "microsoft": {Kind: "oidc", Config: Config{Vendor: "entra"}},
		"google": {Kind: "oidc", Config: Config{Vendor: "google"}}, "generic": {Kind: "oidc", Config: Config{Vendor: "generic"}},
	} {
		if got := p.icon(); got != want {
			t.Errorf("%+v: %s", p, got)
		}
	}
}

func TestPersonName(t *testing.T) {
	for in, want := range map[string]string{
		"Ana Lima": "Ana Lima", " Ana ": "Ana", "Ana@Example.com": "ana", "@example.com": "", "": "",
		"ana_example.com#EXT#@tenant.example": "ana", "ana_example.com#EXT#": "ana", "Ana #1": "Ana #1",
	} {
		if got := PersonName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestStoredSuggestionMadeOfTheAddress(t *testing.T) {
	for _, c := range []struct{ email, stored, want string }{
		{"ana@example.com", "ana-example.com", "ana"},
		{"Ana.Lima@Example.com", "ana.lima-example.com", "ana.lima"},
		{"ana@example.com", "analima", "analima"},                                                          // from the username claim
		{"ana@a-very-long-name.example.com", NormalizeUsername("ana@a-very-long-name.example.com"), "ana"}, // was cut
		{"", "ana", "ana"},
	} {
		if got, _ := DeriveUsername(AccessRequest{Email: c.email, SuggestedUsername: c.stored}.usernameClaims(), nil); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}
