package access

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// The conformance vectors live in the umbrella repo's spec submodule
// (spec/vectors/access). They are read in place; the tests skip when the
// server is checked out alone.
func vectorDir(t *testing.T) string {
	t.Helper()
	if d := os.Getenv("LUMI_SPEC_DIR"); d != "" {
		return filepath.Join(d, "vectors", "access")
	}
	d := filepath.Join("..", "..", "..", "spec", "vectors", "access")
	if _, err := os.Stat(filepath.Join(d, "resolve.json")); err != nil {
		t.Skip("spec/vectors/access not found (server checked out without the umbrella repo)")
	}
	return d
}

func loadVector(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vectorDir(t), name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

// id maps a vector name to a stable uuid.
func id(kind, name string) uuid.UUID {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(kind+":"+name))
}

type vecGroup struct {
	ID      string            `json:"id"`
	Parent  *string           `json:"parent"`
	Members map[string]string `json:"members"`
}

type vecWorld struct {
	Org     map[string]string   `json:"org"`
	Groups  []vecGroup          `json:"groups"`
	Roles   map[string][]string `json:"roles"`
	Members map[string]string   `json:"members"`
	Grants  []struct {
		Subject   string `json:"subject"`
		Role      string `json:"role"`
		NoInherit bool   `json:"no_inherit"`
	} `json:"grants"`
	Book struct {
		Kind       string `json:"kind"`
		Owner      string `json:"owner"`
		OwnerGroup string `json:"owner_group"`
		ReadOnly   bool   `json:"read_only"`
		Archived   bool   `json:"archived"`
		Mirror     bool   `json:"mirror"`
	} `json:"book"`
}

// build turns a vector world into the resolver's inputs.
func (w vecWorld) build() (*Snapshot, *Book, map[string]domain.Role) {
	s := &Snapshot{Exists: w.Org != nil, OrgRoles: map[uuid.UUID]string{}, Groups: map[uuid.UUID]*Group{},
		Memberships: map[uuid.UUID]map[uuid.UUID]string{}}
	for u, r := range w.Org {
		s.OrgRoles[id("user", u)] = r
	}
	for _, g := range w.Groups {
		grp := &Group{ID: id("group", g.ID), Slug: g.ID, Name: g.ID}
		if g.Parent != nil {
			p := id("group", *g.Parent)
			grp.ParentID = &p
		}
		s.Groups[grp.ID] = grp
		for u, r := range g.Members {
			uid := id("user", u)
			if s.Memberships[uid] == nil {
				s.Memberships[uid] = map[uuid.UUID]string{}
			}
			s.Memberships[uid][grp.ID] = r
		}
	}
	bookID := id("book", "b")
	b := &Book{ID: bookID, Kind: w.Book.Kind, Owner: id("user", w.Book.Owner), ReadOnly: w.Book.ReadOnly,
		Archived: w.Book.Archived, Roles: map[uuid.UUID]domain.Role{}}
	if w.Book.OwnerGroup != "" {
		g := id("group", w.Book.OwnerGroup)
		b.OwnerGroup = &g
	}
	byName := map[string]domain.Role{}
	for name, caps := range w.Roles {
		cs := domain.CapabilitySet{}
		for _, c := range caps {
			cs = append(cs, domain.Capability(c))
		}
		seed := map[string]bool{"Admin": true, "Editor": true, "Viewer": true, "Commenter": true}[name]
		r := domain.Role{ID: id("role", name), VaultID: bookID, Name: name, Capabilities: cs, IsSeed: seed}
		b.Roles[r.ID] = r
		byName[name] = r
	}
	for _, g := range w.Grants {
		gr := Grant{RoleID: id("role", g.Role), NoInherit: g.NoInherit}
		switch {
		case g.Subject == "org":
			gr.SubjectKind = "org"
		case strings.HasPrefix(g.Subject, "group:"):
			gr.SubjectKind, gr.SubjectID = "group", id("group", strings.TrimPrefix(g.Subject, "group:"))
		}
		b.Grants = append(b.Grants, gr)
	}
	return s, b, byName
}

func (w vecWorld) direct(user string, byName map[string]domain.Role) *domain.Role {
	if r, ok := w.Members[user]; ok {
		role := byName[r]
		return &role
	}
	return nil
}

func capStrings(cs domain.CapabilitySet) []string {
	out := []string{}
	for _, c := range Expand(cs) {
		out = append(out, string(c))
	}
	return out
}

// TestResolveVectors runs spec/vectors/access/resolve.json against
// Resolve (+ ApplyAgent). Path levels are wave E5 (restricted folders)
// and are not compared here.
func TestResolveVectors(t *testing.T) {
	var doc struct {
		Worlds map[string]vecWorld `json:"worlds"`
		Cases  []struct {
			Name  string `json:"name"`
			World string `json:"world"`
			Input struct {
				User  string `json:"user"`
				Agent *struct {
					Scope  string `json:"scope"`
					Policy string `json:"policy"`
				} `json:"agent"`
			} `json:"input"`
			Expect struct {
				Caps     []string `json:"caps"`
				Level    string   `json:"level"`
				ReadOnly bool     `json:"read_only"`
				Via      []string `json:"via"`
				Ceilings []string `json:"ceilings"`
			} `json:"expect"`
		} `json:"cases"`
	}
	loadVector(t, "resolve.json", &doc)
	if len(doc.Cases) < 30 {
		t.Fatalf("only %d cases", len(doc.Cases))
	}
	for _, c := range doc.Cases {
		w, ok := doc.Worlds[c.World]
		if !ok {
			t.Errorf("%s: unknown world %q", c.Name, c.World)
			continue
		}
		s, b, byName := w.build()
		eff := Resolve(s, b, id("user", c.Input.User), w.direct(c.Input.User, byName), w.Book.Mirror)
		got := struct {
			Caps     []string
			Level    string
			ReadOnly bool
			Via      []string
			Ceilings []string
		}{Caps: []string{}, Level: "none", Via: []string{}, Ceilings: []string{}}
		if eff.Found {
			role := eff.Role
			if c.Input.Agent != nil {
				scope, err := domain.NormaliseAIScope([]string{c.Input.Agent.Scope})
				if err != nil {
					t.Fatalf("%s: %v", c.Name, err)
				}
				role = ApplyAgent(role, domain.AgentCeiling(scope, c.Input.Agent.Policy))
			}
			got.Caps = capStrings(role.Capabilities)
			got.Level = role.Access.Level
			got.ReadOnly = role.Access.ReadOnly
			got.Via = role.Access.Via
			got.Ceilings = role.Access.Ceilings
		}
		want := c.Expect
		if want.Caps == nil {
			want.Caps = []string{}
		}
		if want.Via == nil {
			want.Via = []string{}
		}
		if want.Ceilings == nil {
			want.Ceilings = []string{}
		}
		sort.Strings(want.Via)
		if !reflect.DeepEqual(got.Caps, want.Caps) || got.Level != want.Level || got.ReadOnly != want.ReadOnly ||
			!reflect.DeepEqual(got.Via, want.Via) || !reflect.DeepEqual(got.Ceilings, want.Ceilings) {
			t.Errorf("%s:\n got  %+v\n want %+v", c.Name, got, want)
		}
	}
}

// TestGrantVectors runs spec/vectors/access/grants.json against
// AuthorizeGrant.
func TestGrantVectors(t *testing.T) {
	var doc struct {
		Worlds map[string]vecWorld `json:"worlds"`
		Cases  []struct {
			Name  string `json:"name"`
			World string `json:"world"`
			Actor string `json:"actor"`
			Grant struct {
				Subject string `json:"subject"`
				Role    string `json:"role"`
			} `json:"grant"`
			Expect string `json:"expect"`
		} `json:"cases"`
	}
	loadVector(t, "grants.json", &doc)
	if len(doc.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range doc.Cases {
		w := doc.Worlds[c.World]
		s, b, byName := w.build()
		actor := id("user", c.Actor)
		eff := Resolve(s, b, actor, w.direct(c.Actor, byName), w.Book.Mirror)
		var effCaps domain.CapabilitySet
		if eff.Found {
			effCaps = Expand(eff.Role.Capabilities)
		}
		var kind string
		var subject uuid.UUID
		switch {
		case c.Grant.Subject == "org":
			kind = "org"
		case strings.HasPrefix(c.Grant.Subject, "group:"):
			kind, subject = "group", id("group", strings.TrimPrefix(c.Grant.Subject, "group:"))
		default:
			kind = c.Grant.Subject
		}
		var role *domain.Role
		if r, ok := byName[c.Grant.Role]; ok {
			role = &r
		}
		if got := AuthorizeGrant(s, b, actor, effCaps, kind, subject, role); got != c.Expect {
			t.Errorf("%s: got %s want %s", c.Name, got, c.Expect)
		}
	}
}

// TestTreeVectors runs spec/vectors/access/tree.json against ApplyTree
// (TestGroups_CycleRefused and TestGroups_DepthCap cover the service).
func TestTreeVectors(t *testing.T) {
	var doc struct {
		Nodes []struct {
			ID     string  `json:"id"`
			Parent *string `json:"parent"`
		} `json:"nodes"`
		Cases []struct {
			Name string `json:"name"`
			Op   struct {
				Kind   string  `json:"kind"`
				ID     string  `json:"id"`
				Parent *string `json:"parent"`
			} `json:"op"`
			Expect struct {
				Error  string         `json:"error"`
				Depths map[string]int `json:"depths"`
			} `json:"expect"`
		} `json:"cases"`
	}
	loadVector(t, "tree.json", &doc)
	for _, c := range doc.Cases {
		parents := map[uuid.UUID]*uuid.UUID{}
		names := map[uuid.UUID]string{}
		for _, n := range doc.Nodes {
			var p *uuid.UUID
			if n.Parent != nil {
				x := id("group", *n.Parent)
				p = &x
			}
			parents[id("group", n.ID)] = p
			names[id("group", n.ID)] = n.ID
		}
		var parent *uuid.UUID
		if c.Op.Parent != nil {
			x := id("group", *c.Op.Parent)
			parent = &x
		}
		target := id("group", c.Op.ID)
		names[target] = c.Op.ID
		depths, errCode := ApplyTree(parents, c.Op.Kind == "create", target, parent)
		if errCode != c.Expect.Error {
			t.Errorf("%s: error %q want %q", c.Name, errCode, c.Expect.Error)
			continue
		}
		if errCode != "" {
			continue
		}
		got := map[string]int{}
		for g, d := range depths {
			got[names[g]] = d
		}
		if !reflect.DeepEqual(got, c.Expect.Depths) {
			t.Errorf("%s: depths %v want %v", c.Name, got, c.Expect.Depths)
		}
	}
}
