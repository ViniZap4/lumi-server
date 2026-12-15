package folders

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/access"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// TestPathLevelVectors runs the `paths` of spec/vectors/access/resolve.json
// (§8.3) through Compile and View.Level: every folder case of the vectors.
func TestPathLevelVectors(t *testing.T) {
	dir := os.Getenv("LUMI_SPEC_DIR")
	if dir == "" {
		dir = filepath.Join("..", "..", "..", "spec")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "vectors", "access", "resolve.json"))
	if err != nil {
		t.Skip("spec/vectors/access not found")
	}
	type world struct {
		Org    map[string]string `json:"org"`
		Groups []struct {
			ID      string            `json:"id"`
			Parent  *string           `json:"parent"`
			Members map[string]string `json:"members"`
		} `json:"groups"`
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
		Folders []struct {
			Prefix string `json:"prefix"`
			Allow  []struct {
				Subject string `json:"subject"`
				Level   string `json:"level"`
			} `json:"allow"`
		} `json:"folders"`
	}
	var doc struct {
		Worlds map[string]world `json:"worlds"`
		Cases  []struct {
			Name  string `json:"name"`
			World string `json:"world"`
			Input struct {
				User  string   `json:"user"`
				Paths []string `json:"paths"`
				Agent *struct {
					Scope  string `json:"scope"`
					Policy string `json:"policy"`
				} `json:"agent"`
			} `json:"input"`
			Expect struct {
				Paths map[string]string `json:"paths"`
			} `json:"expect"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	id := func(kind, name string) uuid.UUID { return uuid.NewSHA1(uuid.NameSpaceOID, []byte(kind+":"+name)) }
	ran := 0
	for _, c := range doc.Cases {
		if len(c.Input.Paths) == 0 {
			continue
		}
		w := doc.Worlds[c.World]
		snap := &access.Snapshot{Exists: w.Org != nil, OrgRoles: map[uuid.UUID]string{}, Groups: map[uuid.UUID]*access.Group{},
			Memberships: map[uuid.UUID]map[uuid.UUID]string{}}
		for u, r := range w.Org {
			snap.OrgRoles[id("user", u)] = r
		}
		for _, g := range w.Groups {
			grp := &access.Group{ID: id("group", g.ID), Slug: g.ID}
			if g.Parent != nil {
				p := id("group", *g.Parent)
				grp.ParentID = &p
			}
			snap.Groups[grp.ID] = grp
			for u, r := range g.Members {
				if snap.Memberships[id("user", u)] == nil {
					snap.Memberships[id("user", u)] = map[uuid.UUID]string{}
				}
				snap.Memberships[id("user", u)][grp.ID] = r
			}
		}
		bookID := id("book", "b")
		book := &access.Book{ID: bookID, Kind: w.Book.Kind, Owner: id("user", w.Book.Owner), ReadOnly: w.Book.ReadOnly,
			Archived: w.Book.Archived, Roles: map[uuid.UUID]domain.Role{}}
		if w.Book.OwnerGroup != "" {
			g := id("group", w.Book.OwnerGroup)
			book.OwnerGroup = &g
		}
		byName := map[string]domain.Role{}
		for name, caps := range w.Roles {
			cs := domain.CapabilitySet{}
			for _, x := range caps {
				cs = append(cs, domain.Capability(x))
			}
			seed := map[string]bool{"Admin": true, "Editor": true, "Viewer": true, "Commenter": true}[name]
			r := domain.Role{ID: id("role", name), VaultID: bookID, Name: name, Capabilities: cs, IsSeed: seed}
			book.Roles[r.ID] = r
			byName[name] = r
		}
		for _, g := range w.Grants {
			gr := access.Grant{RoleID: id("role", g.Role), NoInherit: g.NoInherit}
			if g.Subject == "org" {
				gr.SubjectKind = "org"
			} else {
				gr.SubjectKind, gr.SubjectID = "group", id("group", strings.TrimPrefix(g.Subject, "group:"))
			}
			book.Grants = append(book.Grants, gr)
		}
		var rules []*Rule
		for _, f := range w.Folders {
			r := &Rule{Prefix: f.Prefix, PrefixFold: Fold(f.Prefix)}
			for _, a := range f.Allow {
				l, _ := ParseLevel(a.Level)
				acl := ACL{Level: l}
				switch {
				case a.Subject == "org":
					acl.SubjectKind = SubjectOrg
				case strings.HasPrefix(a.Subject, "group:"):
					g := id("group", strings.TrimPrefix(a.Subject, "group:"))
					acl.SubjectKind, acl.SubjectID = SubjectGroup, &g
				case strings.HasPrefix(a.Subject, "user:"):
					u := id("user", strings.TrimPrefix(a.Subject, "user:"))
					acl.SubjectKind, acl.SubjectID = SubjectUser, &u
				}
				r.ACL = append(r.ACL, acl)
			}
			rules = append(rules, r)
		}
		user := id("user", c.Input.User)
		var direct *domain.Role
		if rn, ok := w.Members[c.Input.User]; ok {
			r := byName[rn]
			direct = &r
		}
		eff := access.Resolve(snap, book, user, direct, w.Book.Mirror)
		caps := domain.CapabilitySet{}
		if eff.Found {
			role := eff.Role
			if c.Input.Agent != nil {
				scope, err := domain.NormaliseAIScope([]string{c.Input.Agent.Scope})
				if err != nil {
					t.Fatal(err)
				}
				role = access.ApplyAgent(role, domain.AgentCeiling(scope, c.Input.Agent.Policy))
			}
			caps = role.Capabilities
		}
		reach := snap.ReachOf(user)
		sub := Subject{User: user, Groups: map[uuid.UUID]bool{}, OrgMember: snap.ReceivesOrgGrants(user),
			Owner: user == book.Owner && (book.Kind == "standard" || book.Kind == "personal")}
		for g := range reach.Direct {
			sub.Groups[g] = true
		}
		for g := range reach.Inherited {
			sub.Groups[g] = true
		}
		v := Compile(bookID, sub, caps.Has(domain.CapNoteRead), caps.Has(domain.CapNoteEdit), rules)
		for _, p := range c.Input.Paths {
			if got, want := v.Level(p).String(), c.Expect.Paths[p]; got != want {
				t.Errorf("%s: %s = %s, want %s", c.Name, p, got, want)
			}
		}
		ran++
	}
	if ran == 0 {
		t.Fatal("no path cases")
	}
	t.Logf("%d path cases", ran)
}
