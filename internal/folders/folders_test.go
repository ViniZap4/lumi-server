package folders

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

func TestFold(t *testing.T) {
	// NFD "é" folds to the same key as NFC "É".
	if Fold("RH/Salários/") != Fold("rh/salários/") {
		t.Fatal("fold must apply NFC then lower-case")
	}
	r := &Rule{PrefixFold: Fold("RH/")}
	if r.Matches("RH2/x.md") || !r.Matches("rh/x.md") {
		t.Fatal("prefixes end in / and match folded")
	}
}

func TestOpaqueID(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id := OpaqueID()
		if !IsOpaqueID(id) || seen[id] {
			t.Fatalf("bad or repeated id %q", id)
		}
		seen[id] = true
	}
	if id := OpaqueID(); !IsOpaqueID(id+".canvas") || IsOpaqueID(id+".md") || IsOpaqueID("plano.canvas") {
		t.Error("the id of a canvas")
	}
	if IsOpaqueID("hello") || IsOpaqueID("N0123456789abcdefghjkmnpqrs") {
		t.Fatal("non-opaque accepted")
	}
}

func TestNormalizePrefix(t *testing.T) {
	for in, want := range map[string]string{"RH": "RH/", "/RH/Salários": "RH/Salários/", "a/b/": "a/b/"} {
		if got, ok := NormalizePrefix(in); !ok || got != want {
			t.Errorf("%q → %q %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "/", "../x", "a//b", ".lumi/", "a/./b"} {
		if _, ok := NormalizePrefix(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestViewNilAndForeign(t *testing.T) {
	var v *View
	if v.Level("x") != Write || v.Restricted() || !v.CanWrite("RH/x") {
		t.Fatal("nil view is the server: everything")
	}
	a, b := uuid.New(), uuid.New()
	ctx := WithView(context.Background(), Unrestricted(a, uuid.New(), true, true))
	if ForVault(ctx, b).Visible("x.md") {
		t.Fatal("a view of another book must see nothing")
	}
	if !ForVault(ctx, a).Visible("x.md") {
		t.Fatal("own view")
	}
}

// BenchmarkView_NoRules is the fast path of §8.4: a book without rules
// costs one nil-slice check per path.
func BenchmarkView_NoRules(b *testing.B) {
	v := Unrestricted(uuid.New(), uuid.New(), true, true)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if !v.Visible("Projetos/Alpha/notes.md") {
			b.Fatal("hidden")
		}
	}
}

// BenchmarkView_Rules is a book with 20 rules (the restricted path).
func BenchmarkView_Rules(b *testing.B) {
	u := uuid.New()
	var rules []*Rule
	for i := 0; i < 20; i++ {
		rules = append(rules, &Rule{PrefixFold: Fold("Pasta" + string(rune('A'+i)) + "/")})
	}
	v := Compile(uuid.New(), Subject{User: u}, true, true, rules)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = v.Visible("Projetos/Alpha/notes.md")
	}
}

func TestForeignViewDeniesAll(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	ctx := WithView(context.Background(), Unrestricted(a, uuid.New(), true, true).WithManage(true))
	v := ForVault(ctx, b)
	if v.CanWrite("x.md") || v.Visible("x.md") || v.CanManage("x/") || v.MayMove("a.md", "b.md") == nil || !v.Restricted() {
		t.Fatal("a view of another book must deny everything")
	}
}

// E6 (§14.5): on a server that follows the book, a remote row matches
// only the subject it names, of this server; nothing else widens.
func TestFolders_RemoteRowsMatchOnlyTheirSubject(t *testing.T) {
	r := &Rule{Prefix: "RH/", PrefixFold: "rh/", ACL: []ACL{
		{SubjectKind: SubjectRemoteGroup, SubjectRef: "eng@https://b.example", Level: Read},
		{SubjectKind: SubjectRemoteUser, SubjectRef: "ana@https://b.example", Level: Write},
	}}
	cases := []struct {
		name   string
		remote map[string]bool
		want   Level
	}{
		{"no remote subject", nil, None},
		{"in the group", map[string]bool{"remote_group|eng@https://b.example": true}, Read},
		{"the user", map[string]bool{"remote_user|ana@https://b.example": true}, Write},
		{"same name, other server", map[string]bool{"remote_group|eng@https://c.example": true}, None},
		{"group name as a user", map[string]bool{"remote_user|eng@https://b.example": true}, None},
	}
	for _, c := range cases {
		if got := r.LevelOf(Subject{User: uuid.New(), Remote: c.remote}); got != c.want {
			t.Errorf("%s: level %v, want %v", c.name, got, c.want)
		}
	}
}
