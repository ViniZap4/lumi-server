package pg

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// TestFolderStore_RuleAndRekeyAtomic: a rule and the re-key of the notes
// under it commit together (§8.7). A failure in the middle of the re-keys
// rolls back the rule and every re-key, so no note is ever under a rule
// with a title-derived id; without the failure every note is re-keyed.
func TestFolderStore_RuleAndRekeyAtomic(t *testing.T) {
	dsn := os.Getenv("LUMI_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LUMI_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	if err := Migrate(ctx, dsn, "../../../migrations"); err != nil {
		t.Fatal(err)
	}
	pool, err := New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	suffix := uuid.NewString()[:8]
	ana, err := NewUserStore(pool).CreateUser(ctx, CreateUserInput{Username: "fr-" + suffix, PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVaultStore(pool).Create(ctx, domain.Vault{ID: uuid.New(), Slug: "fr-" + suffix, Name: "Fr", CreatedBy: ana.ID, OwnerUserID: ana.ID, CreatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range [][2]string{{"a", "RH/a.md"}, {"b", "RH/b.md"}, {"c", "RH/c.md"}, {"pub", "pub.md"}} {
		if _, err := pool.Exec(ctx, `INSERT INTO notes (id, vault_id, path) VALUES ($1, $2, $3)`, n[0], v.ID, n[1]); err != nil {
			t.Fatal(err)
		}
	}
	store := NewFolderStore(pool)
	uid := ana.ID
	w := folders.RuleWrite{VaultID: v.ID, Prefix: "RH/", Actor: ana.ID, Rekey: true,
		ACL:   []folders.ACL{{SubjectKind: folders.SubjectUser, SubjectID: &uid, Level: folders.Write}},
		Audit: domain.AuditEntry{UserID: &uid, Action: folders.ActionRuleCreate, Payload: []byte(`{}`)}}

	boom := errors.New("crash between rekeys")
	rekeyFault = func(i int) error {
		if i == 2 {
			return boom
		}
		return nil
	}
	_, _, err = store.SaveRule(ctx, w)
	rekeyFault = nil
	if !errors.Is(err, boom) {
		t.Fatalf("injected failure not returned: %v", err)
	}
	rules, err := store.LoadRules(ctx, v.ID)
	if err != nil || len(rules) != 0 {
		t.Fatalf("rule survived a failed re-key: %v %v", rules, err)
	}
	var titled, tombs int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM notes WHERE vault_id = $1 AND id IN ('a','b','c')`, v.ID).Scan(&titled)
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM note_tombstones WHERE vault_id = $1`, v.ID).Scan(&tombs)
	if titled != 3 || tombs != 0 {
		t.Fatalf("partial re-key committed: %d title ids, %d tombstones", titled, tombs)
	}

	_, done, err := store.SaveRule(ctx, w)
	if err != nil || len(done) != 3 {
		t.Fatalf("save rule: %v %v", done, err)
	}
	rows, err := pool.Query(ctx, `SELECT id, path FROM notes WHERE vault_id = $1`, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, path string
		if err := rows.Scan(&id, &path); err != nil {
			t.Fatal(err)
		}
		if under := (&folders.Rule{PrefixFold: folders.Fold("RH/")}).Matches(path); under != folders.IsOpaqueID(id) {
			t.Fatalf("note %s at %s after the rule", id, path)
		}
	}
	rows.Close()
	// The relay asks one at a time, where a re-keyed note went.
	notes := NewNoteStore(pool)
	for id, want := range map[string]bool{"a": true, "pub": false, "zz": false} {
		if newID, ok := notes.LastTombstoneRekeyed(ctx, v.ID, id); ok != want || ok != folders.IsOpaqueID(newID) {
			t.Fatalf("re-key of %s: %q %v", id, newID, ok)
		}
	}
	// Batched resolution: live ids, re-keyed ids (one hop), unknown ids.
	paths, err := store.NotePaths(ctx, v.ID, []string{"a", "b", "pub", "zz"})
	if err != nil {
		t.Fatal(err)
	}
	if paths["a"] != "RH/a.md" || paths["b"] != "RH/b.md" || paths["pub"] != "pub.md" {
		t.Fatalf("note paths: %v", paths)
	}
	if _, ok := paths["zz"]; ok {
		t.Fatal("unknown id resolved")
	}
}
