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

func TestMigration0018_UpDown(t *testing.T) {
	up, err := os.ReadFile("../../../migrations/0018_issue_index.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	down, err := os.ReadFile("../../../migrations/0018_issue_index.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"CREATE TABLE issue_index_state", "CREATE TABLE issue_index_rows",
		"vault_id  UUID   PRIMARY KEY REFERENCES vaults(id) ON DELETE CASCADE",
		"PRIMARY KEY (vault_id, note_id)", "issue_index_rows_seq ON issue_index_rows (vault_id, change_seq)",
		"meta       JSONB",
	} {
		if !strings.Contains(string(up), want) {
			t.Errorf("up migration lacks %q", want)
		}
	}
	for _, want := range []string{"DROP TABLE IF EXISTS issue_index_rows", "DROP TABLE IF EXISTS issue_index_state"} {
		if !strings.Contains(string(down), want) {
			t.Errorf("down migration lacks %q", want)
		}
	}
}

// TestIssueIndexStoreAgainstPostgres covers migration 0018: rows and the
// watermark round trip, upserts replace, removals delete, another schema
// is ignored, and the rows go with the vault. Needs LUMI_TEST_DATABASE_URL.
func TestIssueIndexStoreAgainstPostgres(t *testing.T) {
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
	users, vaults, store := NewUserStore(pool), NewVaultStore(pool), NewIssueIndexStore(pool)
	suffix := uuid.NewString()[:8]
	u, err := users.CreateUser(ctx, CreateUserInput{Username: "idx-" + suffix, PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := vaults.Create(ctx, domain.Vault{ID: uuid.New(), Slug: "idx-" + suffix, Name: "Idx", CreatedBy: u.ID, OwnerUserID: u.ID, CreatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := store.LoadIssueIndex(ctx, v.ID); err != nil || ok {
		t.Fatalf("empty book: ok=%v err=%v", ok, err)
	}
	rows := []domain.IssueIndexRow{
		{NoteID: "a", Path: "Issues/2026/12/A.md", Kind: "issue", ChangeSeq: 5, Meta: map[string]any{"lumi": "issue", "key": "LUMI-1", "labels": []any{"x"}}},
		{NoteID: "b", Path: "Projetos/B.md", Kind: "project", ChangeSeq: 6, Meta: map[string]any{"lumi": "project"}},
		{NoteID: "c", Path: "Notas/C.md", Kind: "", ChangeSeq: 7, Meta: map[string]any{"released_key": "LUMI-9"}},
	}
	if err := store.SaveIssueIndex(ctx, v.ID, rows, nil, 7); err != nil {
		t.Fatal(err)
	}
	got, wm, ok, err := store.LoadIssueIndex(ctx, v.ID)
	if err != nil || !ok || wm != 7 || len(got) != 3 {
		t.Fatalf("load: %v ok=%v wm=%d n=%d", err, ok, wm, len(got))
	}
	for _, r := range got {
		if r.NoteID == "a" && (r.Path != rows[0].Path || r.Kind != "issue" || r.ChangeSeq != 5 || r.Meta["key"] != "LUMI-1") {
			t.Fatalf("row a: %+v", r)
		}
	}
	// a move + an edit upsert one row; a removal deletes; the watermark moves
	moved := rows[0]
	moved.Path, moved.ChangeSeq = "Issues/2026/11/A.md", 9
	if err := store.SaveIssueIndex(ctx, v.ID, []domain.IssueIndexRow{moved}, []string{"b"}, 9); err != nil {
		t.Fatal(err)
	}
	got, wm, _, _ = store.LoadIssueIndex(ctx, v.ID)
	if wm != 9 || len(got) != 2 {
		t.Fatalf("after delta: wm=%d rows=%d", wm, len(got))
	}
	for _, r := range got {
		if r.NoteID == "a" && (r.Path != moved.Path || r.ChangeSeq != 9) {
			t.Fatalf("upsert: %+v", r)
		}
	}
	// another schema is not served
	if _, err := pool.Exec(ctx, `UPDATE issue_index_state SET schema = schema + 1 WHERE vault_id = $1`, v.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, _ := store.LoadIssueIndex(ctx, v.ID); ok {
		t.Fatal("rows of another schema were served")
	}
	// reset, then cascade with the vault
	if err := store.SaveIssueIndex(ctx, v.ID, rows, nil, 7); err != nil {
		t.Fatal(err)
	}
	if err := store.ResetIssueIndex(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, _ := store.LoadIssueIndex(ctx, v.ID); ok {
		t.Fatal("reset left a state")
	}
	if err := store.SaveIssueIndex(ctx, v.ID, rows, nil, 7); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM vaults WHERE id = $1`, v.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM issue_index_rows WHERE vault_id = $1`, v.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows survived the vault: %d %v", n, err)
	}
}
