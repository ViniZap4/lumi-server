package federation

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/folders"
)

// The document stored here is damaged, and home has dropped folders from its
// own since. A folder that home dropped stays closed until the link has hidden
// what is kept under it; a folder nobody can name any more keeps the whole book
// closed.
func TestFed_DamagedDocumentOpensNoFolder(t *testing.T) {
	const rh, legal = `{"prefix":"RH/","acl":[]}`, `{"prefix":"Legal/","acl":[]}`
	for name, c := range map[string]struct {
		folders string // JSON of the stored document's folders
		members string
		held    []string // nil: the document of home is refused
	}{
		"damage elsewhere":                {`[` + rh + `,` + legal + `]`, `"not a list"`, []string{"rh/", "legal/"}},
		"a damaged allow-list":            {`[{"prefix":"RH/","acl":[{"kind":"user","ref":"bob@https://follower.example","level":"write"},{"kind":7}]},` + legal + `]`, `[]`, []string{"rh/", "legal/"}},
		"no folders":                      {`null`, `"not a list"`, []string{}},
		"one prefix is not readable":      {`[` + rh + `,{"prefix":7,"acl":[]}]`, `[]`, nil},
		"one folder has no prefix":        {`[` + rh + `,{"acl":"x"}]`, `[]`, nil},
		"one folder is not an object":     {`[` + rh + `,"Legal/"]`, `[]`, nil},
		"an impossible prefix":            {`[` + rh + `,{"prefix":"../x","acl":"x"}]`, `[]`, nil},
		"a readable entry without prefix": {`[` + rh + `,{"acl":[]}]`, `[]`, nil},
		"a readable empty prefix":         {`[` + rh + `,{"prefix":"","acl":[]}]`, `[]`, nil},
		"a readable hidden prefix":        {`[` + rh + `,{"prefix":".x/","acl":[]}]`, `[]`, nil},
		"not a list":                      {`{"RH/":[]}`, `[]`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			b := newFollowedBook(t)
			svc := b.cf.follower.svc
			svc.control.Replicated = b.cf.followerRepl // keeps held folders
			row := b.cf.followerRepl.rows[b.id]
			damaged := `{"v":1,"seq":1,"vault_id":"` + b.id.String() + `","members":` + c.members + `,"folders":` + c.folders + `}`
			row.state = []byte(damaged)
			b.cf.followerRepl.rows[b.id] = row
			b.resolver.cache.invalidate(b.id)
			if _, _, err := svc.FollowedRules(ctx, b.id); err == nil {
				t.Fatal("the damaged document was understood")
			}
			_, err := svc.ApplyControlState(ctx, b.id, "https://home.example", b.state, b.sig)
			rules, _, rerr := svc.FollowedRules(ctx, b.id)
			if c.held == nil {
				if err == nil || rerr == nil {
					t.Fatalf("the book opened with folders %v held (apply %v, read %v)", rules, err, rerr)
				}
				if got := string(b.cf.followerRepl.rows[b.id].state); got != damaged {
					t.Fatalf("the damaged document was replaced: %s", got)
				}
				if log := b.log.String(); !strings.Contains(log, b.id.String()) || !strings.Contains(log, "STAYS CLOSED") {
					t.Fatalf("the log does not name the book: %s", log)
				}
				return
			}
			if err != nil || rerr != nil {
				t.Fatalf("apply %v, read %v", err, rerr)
			}
			got := map[string]bool{}
			for _, r := range rules {
				if len(r.ACL) != 0 {
					t.Errorf("%s lets somebody in: %+v", r.Prefix, r.ACL)
				}
				got[r.PrefixFold] = true
			}
			if len(got) != len(c.held) {
				t.Fatalf("held %v, want %v", got, c.held)
			}
			for _, p := range c.held {
				if !got[p] {
					t.Fatalf("%s opened: held %v", p, got)
				}
			}
		})
	}
}

func TestFoldersOfDamaged_NotAnObject(t *testing.T) {
	for _, raw := range []string{`null`, `[]`, `"x"`, `7`, ``, `{`} {
		if f, err := foldersOfDamaged(json.RawMessage(raw)); err == nil {
			t.Errorf("%q gave %v", raw, f)
		}
	}
}

// What docs/ADMIN.md tells the operator to write: home has nothing new, and
// its document is taken all the same, with everybody's access.
func TestFed_DamagedDocumentRepairedByHand(t *testing.T) {
	ctx := context.Background()
	b := newFollowedBook(t)
	svc := b.cf.follower.svc
	svc.control.Replicated = b.cf.followerRepl
	set := func(seq int64, state string) {
		row := b.cf.followerRepl.rows[b.id]
		if seq >= 0 {
			row.seq = seq
		}
		row.state = []byte(state)
		b.cf.followerRepl.rows[b.id] = row
		b.resolver.cache.invalidate(b.id)
	}
	rules := func() map[string]bool {
		t.Helper()
		list, _, err := svc.FollowedRules(ctx, b.id)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, r := range list {
			out[r.PrefixFold] = true
		}
		return out
	}
	set(-1, `null`)
	b.unreadable(t)
	if _, err := svc.ApplyControlState(ctx, b.id, "https://home.example", b.state, b.sig); err == nil {
		t.Fatal("home's document was taken")
	}
	set(0, `{"folders":[{"prefix":"RH/","acl":[]}]}`)
	if role, err := b.resolver.RoleForUser(ctx, b.id, b.bob); err == nil {
		t.Fatalf("somebody is in before home spoke: %+v", role)
	}
	if !rules()["rh/"] {
		t.Fatal("the folder is open before home spoke")
	}
	b.apply(t) // the same document as before the damage
	b.readable(t)
	if !rules()["rh/"] {
		t.Fatal("a folder home dropped opened before the link settled it")
	}
}

// Whatever prefix a home accepts for a rule, a follower can use; and one it
// cannot use is refused before it replaces a good document.
func TestFed_HomePrefixesAreUsable(t *testing.T) {
	for _, raw := range []string{"RH", "/RH/", " RH / x ", "Jurídico/Contratos", "Juri\u0301dico", "a.b/c", "日本/資料", "/ a", "A&B's \"x\"/%41"} {
		p, ok := folders.NormalizePrefix(raw)
		if !ok {
			t.Fatalf("home refuses %q", raw)
		}
		if err := usablePrefixes([]ControlFolder{{Prefix: p}}); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	b := newFollowedBook(t)
	var doc ControlState
	if err := json.Unmarshal(b.state, &doc); err != nil {
		t.Fatal(err)
	}
	doc.Seq++
	doc.Folders = []ControlFolder{{Prefix: ""}}
	state, _ := json.Marshal(doc)
	if _, err := b.cf.follower.svc.ApplyControlState(context.Background(), b.id, "https://home.example", state,
		b.cf.home.svc.signControl(b.id, state)); err == nil || !strings.Contains(err.Error(), "parse") {
		t.Fatalf("taken: %v", err)
	}
	b.readable(t)
}

// The link ends while what home restricted cannot be read: nothing is hidden,
// neither none for good nor the whole copy; the next sweep does it.
func TestFed_SeveredWithDamagedRulesHidesNothingYet(t *testing.T) {
	const good = `{"folders":[{"prefix":"RH/","acl":[]}]}`
	for name, c := range map[string]struct{ state, held string }{
		"document":        {`{"folders":[{"acl":[]}]}`, `[]`},
		"held":            {good, `[{"acl":[]}]`},
		"held not a list": {good, `{}`},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			b := newFollowedBook(t)
			svc := b.cf.follower.svc
			svc.control.Replicated = b.cf.followerRepl
			side := newRelaySide(t)
			svc.links = side.links
			side.seedNote(t, b.id, "sec", "RH/Sec.md", "Sec", "SECRET")
			side.seedNote(t, b.id, "pub", "pub.md", "Pub", "PUBLIC")
			set := func(state, held string) {
				row := b.cf.followerRepl.rows[b.id]
				row.state = []byte(state)
				b.cf.followerRepl.rows[b.id] = row
				svc.held.mu.Lock()
				svc.held.m = map[uuid.UUID][]byte{b.id: []byte(held)}
				svc.held.mu.Unlock()
			}
			set(c.state, c.held)
			if hidden, failed := svc.hideSevered(ctx, b.id); hidden != 0 || failed == 0 {
				t.Fatalf("hidden %d, failed %d", hidden, failed)
			}
			if !hasNote(side, b.id, "sec") || !hasNote(side, b.id, "pub") {
				t.Fatal("a note was hidden")
			}
			set(good, `[]`)
			if hidden, failed := svc.hideSevered(ctx, b.id); hidden != 1 || failed != 0 || hasNote(side, b.id, "sec") || !hasNote(side, b.id, "pub") {
				t.Fatalf("after the repair: hidden %d, failed %d", hidden, failed)
			}
		})
	}
}
