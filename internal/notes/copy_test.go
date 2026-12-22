package notes

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/storage/fs"
)

type fakeVaultLookup struct {
	byID map[uuid.UUID]domain.Vault
}

func (f *fakeVaultLookup) GetByID(_ context.Context, id uuid.UUID) (domain.Vault, error) {
	v, ok := f.byID[id]
	if !ok {
		return domain.Vault{}, domain.ErrNotFound
	}
	return v, nil
}

type fakeCopyResolver struct{}

func (fakeCopyResolver) RoleForUser(context.Context, uuid.UUID, uuid.UUID) (domain.Role, error) {
	return domain.Role{Capabilities: domain.CapabilitySet{domain.CapAll}}, nil
}

func TestCopyVaultNotes_CopiesFilesAndRows(t *testing.T) {
	mgr, err := fs.NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("fs manager: %v", err)
	}
	srcID, dstID := uuid.New(), uuid.New()
	lookup := &fakeVaultLookup{byID: map[uuid.UUID]domain.Vault{
		srcID: {ID: srcID, Slug: "src-vault"},
		dstID: {ID: dstID, Slug: "dst-vault"},
	}}
	if _, err := mgr.EnsureVaultDir("src-vault"); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.EnsureVaultDir("dst-vault"); err != nil {
		t.Fatal(err)
	}

	repo := &fakeNoteRepo{byVault: map[uuid.UUID][]domain.Note{}}
	// Seed three source notes, one inside a subfolder, one with frontmatter.
	seed := []struct {
		id, path, body string
		front          map[string]any
	}{
		{"alpha", "alpha.md", "# Alpha\n", map[string]any{"id": "alpha", "title": "Alpha"}},
		{"beta", "beta.md", "plain body, no frontmatter\n", nil},
		{"gamma", "sub/gamma.md", "# Gamma\n", map[string]any{"id": "gamma", "title": "Gamma"}},
	}
	for _, s := range seed {
		if err := mgr.WriteNote("src-vault", s.path, s.front, []byte(s.body)); err != nil {
			t.Fatalf("seed %s: %v", s.path, err)
		}
		repo.byVault[srcID] = append(repo.byVault[srcID], domain.Note{ID: s.id, VaultID: srcID, Path: s.path, Title: s.id})
	}

	svc := NewService(repo, lookup, mgr, nil, fakeCopyResolver{}, nil, nil)

	copied, err := svc.CopyVaultNotes(context.Background(), srcID, dstID, uuid.New())
	if err != nil {
		t.Fatalf("CopyVaultNotes: %v", err)
	}
	if copied != 3 {
		t.Fatalf("copied = %d, want 3", copied)
	}
	if len(repo.byVault[dstID]) != 3 {
		t.Fatalf("dst rows = %d, want 3", len(repo.byVault[dstID]))
	}
	for _, n := range repo.byVault[dstID] {
		if n.VaultID != dstID {
			t.Fatalf("row %s kept source vault id", n.ID)
		}
	}
	// Files landed under the destination slug with content intact.
	_, body, err := mgr.ReadNote("dst-vault", "sub/gamma.md")
	if err != nil {
		t.Fatalf("read copied nested note: %v", err)
	}
	if !strings.Contains(string(body), "Gamma") {
		t.Fatalf("copied body lost content: %q", body)
	}
}

func TestCopyVaultNotes_SourceVaultMissing(t *testing.T) {
	mgr, err := fs.NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	repo := &fakeNoteRepo{byVault: map[uuid.UUID][]domain.Note{}}
	lookup := &fakeVaultLookup{byID: map[uuid.UUID]domain.Vault{}}
	svc := NewService(repo, lookup, mgr, nil, fakeCopyResolver{}, nil, nil)

	if _, err := svc.CopyVaultNotes(context.Background(), uuid.New(), uuid.New(), uuid.New()); err == nil {
		t.Fatalf("want error for missing source vault")
	}
}

// movingRepo is a book in use: after each list, a note that comes last is
// edited, and so moves to the front, another moves and a third is deleted.
type movingRepo struct {
	*fakeNoteRepo
	after func()
}

func (r *movingRepo) ListForVault(ctx context.Context, v uuid.UUID, limit, offset int) ([]domain.Note, error) {
	out, err := r.fakeNoteRepo.ListForVault(ctx, v, limit, offset)
	r.after()
	return out, err
}

func TestCopyVaultNotes_OfABookInUse(t *testing.T) {
	mgr, err := fs.NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srcID, dstID := uuid.New(), uuid.New()
	lookup := &fakeVaultLookup{byID: map[uuid.UUID]domain.Vault{srcID: {ID: srcID, Slug: "src"}, dstID: {ID: dstID, Slug: "dst"}}}
	for _, slug := range []string{"src", "dst"} {
		if _, err := mgr.EnsureVaultDir(slug); err != nil {
			t.Fatal(err)
		}
	}
	const total = 450
	repo := &movingRepo{fakeNoteRepo: &fakeNoteRepo{byVault: map[uuid.UUID][]domain.Note{}}}
	for i := range total {
		id := fmt.Sprintf("n%03d", i)
		if err := mgr.WriteNote("src", id+".md", nil, []byte(id)); err != nil {
			t.Fatal(err)
		}
		repo.byVault[srcID] = append(repo.byVault[srcID], domain.Note{ID: id, VaultID: srcID, Path: id + ".md"})
	}
	done := false
	repo.after = func() {
		if done {
			return
		}
		done = true
		rows := repo.byVault[srcID] // newest first
		edited := rows[total-1]
		rows = append([]domain.Note{edited}, rows[:total-1]...)
		for i := range rows {
			if rows[i].ID == "n100" {
				rows[i].Path = "moved/n100.md"
			}
		}
		if err := mgr.MoveNote("src", "n100.md", "moved/n100.md"); err != nil {
			t.Error(err)
		}
		if err := mgr.DeleteNote("src", "n101.md"); err != nil {
			t.Error(err)
		}
		repo.byVault[srcID] = slices.DeleteFunc(rows, func(n domain.Note) bool { return n.ID == "n101" })
	}
	svc := NewService(repo, lookup, mgr, nil, fakeCopyResolver{}, nil, nil)
	copied, err := svc.CopyVaultNotes(context.Background(), srcID, dstID, uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, n := range repo.byVault[dstID] {
		got[n.ID] = n.Path
	}
	if copied != total-1 || len(got) != total-1 {
		t.Fatalf("%d copied, %d rows, want %d", copied, len(got), total-1)
	}
	if got["n449"] == "" || got["n100"] != "moved/n100.md" || got["n101"] != "" {
		t.Fatalf("edited %q, moved %q, deleted %q", got["n449"], got["n100"], got["n101"])
	}
}
