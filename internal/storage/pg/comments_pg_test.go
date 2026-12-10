package pg

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// TestCommentStoreAgainstPostgres covers migration 0019: the comment
// ledger round trip, a reused id replacing its row, edits, pseudonyms,
// detaching on erasure (and ON DELETE SET NULL), mentions limited to the
// book's members, the issue index tasks column, and note.comment on the
// seed roles. Needs LUMI_TEST_DATABASE_URL.
func TestCommentStoreAgainstPostgres(t *testing.T) {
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
	users, vaults, store := NewUserStore(pool), NewVaultStore(pool), NewCommentStore(pool)
	suffix := uuid.NewString()[:8]
	ana, err := users.CreateUser(ctx, CreateUserInput{Username: "ana-" + suffix, PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	bob, err := users.CreateUser(ctx, CreateUserInput{Username: "bob-" + suffix, PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := vaults.Create(ctx, domain.Vault{ID: uuid.New(), Slug: "cm-" + suffix, Name: "Cm", CreatedBy: ana.ID, OwnerUserID: ana.ID, CreatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notes (id, vault_id, path) VALUES ('n1', $1, 'n1.md')`, v.ID); err != nil {
		t.Fatal(err)
	}
	h := func(c byte) string {
		b := make([]byte, 64)
		for i := range b {
			b[i] = c
		}
		return string(b)
	}
	now := time.Now().UTC().Truncate(time.Second)
	put := func(id string, u *uuid.UUID, hash string) {
		t.Helper()
		if err := store.PutComment(ctx, domain.CommentLedgerRow{VaultID: v.ID, NoteID: "n1", CommentID: id, UserID: u, Origin: "op:web", CreatedAt: now, HeaderSHA256: hash}); err != nil {
			t.Fatal(err)
		}
	}
	put("c1", &bob.ID, h('a'))
	put("c2", &ana.ID, h('b'))
	put("c1", &bob.ID, h('c')) // a reused id replaces its row
	rows, err := store.CommentLedger(ctx, v.ID, "n1")
	if err != nil || len(rows) != 2 {
		t.Fatalf("ledger: %v %d", err, len(rows))
	}
	if err := store.EditComment(ctx, v.ID, "n1", "c2", h('d'), now); err != nil {
		t.Fatal(err)
	}
	mine, _ := store.UserComments(ctx, bob.ID)
	if len(mine) != 1 || mine[0].HeaderSHA256 != h('c') {
		t.Fatalf("bob's: %+v", mine)
	}
	// mentions: members and the owner only
	ids, err := store.MemberIDsByUsername(ctx, v.ID, []string{ana.Username, bob.Username, "nobody"})
	if err != nil || len(ids) != 1 || ids[0] != ana.ID {
		t.Fatalf("mentions: %v %v", ids, err)
	}
	// erasure
	if err := store.PseudonymiseComment(ctx, v.ID, "n1", "c1", "ex-membro-1a2b", h('e')); err != nil {
		t.Fatal(err)
	}
	if ps, _ := store.VaultPseudonyms(ctx, v.ID); len(ps) != 1 || ps[0] != "ex-membro-1a2b" {
		t.Fatalf("pseudonyms %v", ps)
	}
	if mine, _ := store.UserComments(ctx, bob.ID); len(mine) != 0 {
		t.Fatalf("still bob's: %+v", mine)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, ana.ID); err == nil {
		rows, _ = store.CommentLedger(ctx, v.ID, "n1")
		for _, r := range rows {
			if r.UserID != nil {
				t.Fatalf("user id survived the user: %+v", r)
			}
		}
	}
	// the rows go with the note
	if _, err := pool.Exec(ctx, `DELETE FROM notes WHERE vault_id = $1 AND id = 'n1'`, v.ID); err != nil {
		t.Fatal(err)
	}
	if rows, _ = store.CommentLedger(ctx, v.ID, "n1"); len(rows) != 0 {
		t.Fatalf("rows survived the note: %d", len(rows))
	}
	// the issue index tasks column round trips
	idx := NewIssueIndexStore(pool)
	v2, err := vaults.Create(ctx, domain.Vault{ID: uuid.New(), Slug: "cm2-" + suffix, Name: "Cm2", CreatedBy: bob.ID, OwnerUserID: bob.ID, CreatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	tasks := &domain.IssueTasks{Done: 1, Todo: 2, DueOpen: []string{"2026-12-01"}, Reg: "k"}
	if err := idx.SaveIssueIndex(ctx, v2.ID, []domain.IssueIndexRow{{NoteID: "a", Path: "a.md", Kind: "issue", ChangeSeq: 1, Meta: map[string]any{"lumi": "issue"}, Tasks: tasks}}, nil, 1); err != nil {
		t.Fatal(err)
	}
	got, _, ok, err := idx.LoadIssueIndex(ctx, v2.ID)
	if err != nil || !ok || len(got) != 1 || got[0].Tasks == nil || got[0].Tasks.Todo != 2 || got[0].Tasks.DueOpen[0] != "2026-12-01" {
		t.Fatalf("tasks: %+v %v", got, err)
	}
	// migration 0019's seed-role upgrade on a book seeded before it
	v3, err := vaults.Create(ctx, domain.Vault{ID: uuid.New(), Slug: "cm3-" + suffix, Name: "Cm3", CreatedBy: bob.ID, OwnerUserID: bob.ID, CreatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	for name, caps := range map[string]string{"Commenter": `["note.read"]`, "Editor": `["note.read","note.edit"]`, "Custom": `["note.read"]`} {
		if _, err := pool.Exec(ctx, `INSERT INTO vault_roles (id, vault_id, name, capabilities, is_seed) VALUES ($1, $2, $3, $4::jsonb, $5)`,
			uuid.New(), v3.ID, name, caps, name != "Custom"); err != nil {
			t.Fatal(err)
		}
	}
	up, err := os.ReadFile("../../../migrations/0019_quadro_vivo.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	stmt := string(up)[strings.Index(string(up), "UPDATE vault_roles"):]
	if _, err := pool.Exec(ctx, stmt); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, stmt); err != nil { // idempotent
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM vault_roles WHERE vault_id = $1 AND capabilities ? 'note.comment'`, v3.ID).Scan(&n); err != nil || n != 2 {
		t.Fatalf("upgraded roles: %d %v", n, err)
	}
	if err := pool.QueryRow(ctx, `SELECT jsonb_array_length(capabilities) FROM vault_roles WHERE vault_id = $1 AND name = 'Commenter'`, v3.ID).Scan(&n); err != nil || n != 2 {
		t.Fatalf("Commenter caps: %d %v", n, err)
	}
	// seed roles: Commenter and Editor carry note.comment (new vaults)
	roles := NewRoleStore(pool)
	seeded, err := roles.SeedForVault(ctx, v2.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range seeded {
		if (r.Name == "Commenter" || r.Name == "Editor" || r.Name == "Admin") && !r.Capabilities.Has(domain.CapNoteComment) {
			t.Fatalf("%s lacks note.comment", r.Name)
		}
		if r.Name == "Viewer" && r.Capabilities.Has(domain.CapNoteComment) {
			t.Fatal("Viewer got note.comment")
		}
	}
}
