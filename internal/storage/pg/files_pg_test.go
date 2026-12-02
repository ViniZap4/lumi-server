package pg

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// TestFileChangesAgainstPostgres covers migration 0016: RecordFile bumps
// the vault head, /changes merges file entries in seq order with notes,
// a re-put overwrites the path's row, and a pruned delete raises the
// tombstone floor. It needs LUMI_TEST_DATABASE_URL (a disposable database).
func TestFileChangesAgainstPostgres(t *testing.T) {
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
	users, vaults, notes := NewUserStore(pool), NewVaultStore(pool), NewNoteStore(pool)
	suffix := uuid.NewString()[:8]
	u, err := users.CreateUser(ctx, CreateUserInput{Username: "files-" + suffix, PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	v, err := vaults.Create(ctx, domain.Vault{ID: uuid.New(), Slug: "files-" + suffix, Name: "Files", CreatedBy: u.ID, OwnerUserID: u.ID, CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}

	s1, err := notes.RecordFile(ctx, v.ID, domain.FileChange{Path: "a/x.png", Op: domain.FileOpPut, SHA256: "aa", Size: 3})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := notes.Upsert(ctx, domain.Note{ID: "n1", VaultID: v.ID, Path: "n1.md", Title: "n1", CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	s3, err := notes.RecordFile(ctx, v.ID, domain.FileChange{Path: "b.pdf", Op: domain.FileOpPut, SHA256: "bb", Size: 9})
	if err != nil {
		t.Fatal(err)
	}
	if !(s1 < s2 && s2 < s3) {
		t.Fatalf("seqs not ascending: %d %d %d", s1, s2, s3)
	}
	page, err := notes.Changes(ctx, v.ID, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if page.Head != s3 || len(page.Notes) != 1 || len(page.Files) != 2 || page.Files[0].Path != "a/x.png" || page.Files[1].Seq != s3 {
		t.Fatalf("page = %+v", page)
	}
	cut, err := notes.Changes(ctx, v.ID, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !cut.More || len(cut.Files) != 1 || len(cut.Notes) != 0 {
		t.Fatalf("cut page = %+v", cut)
	}

	// Delete overwrites the row: one entry per path, sha and size cleared.
	s4, err := notes.RecordFile(ctx, v.ID, domain.FileChange{Path: "a/x.png", Op: domain.FileOpDelete, SHA256: "ignored", Size: 3})
	if err != nil {
		t.Fatal(err)
	}
	page, err = notes.Changes(ctx, v.ID, s3, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Files) != 1 || page.Files[0].Op != domain.FileOpDelete || page.Files[0].SHA256 != "" || page.Files[0].Seq != s4 {
		t.Fatalf("after delete = %+v", page)
	}
	if _, err := notes.RecordFile(ctx, v.ID, domain.FileChange{Path: "c.png", Op: "move"}); err == nil {
		t.Fatal("unknown op accepted")
	}

	// Pruning the delete raises the floor: an old cursor must resync.
	if _, err := notes.PruneTombstones(ctx, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var resync *domain.ResyncRequiredError
	if _, err := notes.Changes(ctx, v.ID, s1, 10); err == nil || !errors.As(err, &resync) {
		t.Fatalf("want resync_required below the floor, got %v", err)
	}
}
