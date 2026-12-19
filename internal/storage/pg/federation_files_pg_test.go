package pg

import (
	"context"
	"crypto/sha256"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/federation"
)

// E10a (migration 0030): the per-link file rows round-trip (hash as hex,
// cause NULL apart from a cause), a delete at home flips only the out rows
// of the book's links that hold the path, the stats count the erasure
// trail, the switch defaults on, the trust quota NULL stays apart from 0,
// and rows go with their link and references with their note.
func TestFederationFileLinks_RoundTripAndCascade(t *testing.T) {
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
	now := time.Now().UTC().Truncate(time.Microsecond)
	u, err := NewUserStore(pool).CreateUser(ctx, CreateUserInput{Username: "ff-" + suffix, PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVaultStore(pool).Create(ctx, domain.Vault{ID: uuid.New(), Slug: "ff-" + suffix, Name: "Ff", CreatedBy: u.ID, OwnerUserID: u.ID, CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	feds := NewFederationStore(pool)
	a, err := feds.Insert(ctx, domain.Federation{VaultID: v.ID, PeerURL: "https://a-" + suffix + ".example", PeerPubKey: make([]byte, 32), Role: "home", Status: "active", Mode: "replica"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := feds.Insert(ctx, domain.Federation{VaultID: v.ID, PeerURL: "https://b-" + suffix + ".example", PeerPubKey: make([]byte, 32), Role: "home", Status: "active", Mode: "mirror"})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := feds.Get(ctx, a.ID); !got.Files || !a.Files {
		t.Fatal("the files switch must default on (D3)")
	}
	if err := feds.SetFiles(ctx, b.ID, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := feds.Get(ctx, b.ID); got.Files {
		t.Fatal("switch not stored")
	}

	st := NewFederationFileStore(pool)
	h := federation.Hash(sha256.Sum256([]byte("foto")))
	rows := []federation.FileLink{
		{FederationID: a.ID, Direction: "out", Path: "attachments/foto.png", Hash: h, Size: 70000, State: "present", UpdatedAt: now},
		{FederationID: a.ID, Direction: "out", Path: "attachments/grande.mp4", Hash: h, Size: 1 << 30, State: "skipped", Cause: "too_large", UpdatedAt: now},
		{FederationID: b.ID, Direction: "out", Path: "attachments/foto.png", Hash: h, Size: 70000, State: "pending", UpdatedAt: now},
		{FederationID: b.ID, Direction: "in", Path: "attachments/foto.png", Hash: h, Size: 70000, State: "present", UpdatedAt: now},
	}
	if err := st.UpsertFileLinks(ctx, rows); err != nil {
		t.Fatal(err)
	}
	got, err := st.FileLinks(ctx, a.ID, "out")
	if err != nil || len(got) != 2 {
		t.Fatalf("out rows %v %v", got, err)
	}
	for _, r := range got {
		if r.Hash != h || r.FederationID != a.ID || r.Direction != "out" {
			t.Fatalf("row %+v", r)
		}
		if r.Path == "attachments/grande.mp4" && r.Cause != "too_large" || r.Path == "attachments/foto.png" && r.Cause != "" {
			t.Fatalf("cause %+v", r)
		}
	}
	// A bad state or cause is refused by the schema.
	if err := st.UpsertFileLinks(ctx, []federation.FileLink{{FederationID: a.ID, Direction: "out", Path: "x.png", Hash: h, State: "gone"}}); err == nil {
		t.Fatal("unknown state stored")
	}

	// A delete at home: the out rows of every link holding the path.
	marked, err := st.MarkFileRemoving(ctx, v.ID, "attachments/foto.png", now.Add(-30*time.Hour))
	if err != nil || len(marked) != 2 {
		t.Fatalf("marked %v %v", marked, err)
	}
	if again, _ := st.MarkFileRemoving(ctx, v.ID, "attachments/foto.png", now); len(again) != 0 {
		t.Fatal("removing rows marked twice (their age would reset)")
	}
	if in, _ := st.FileLinks(ctx, b.ID, "in"); len(in) != 1 || in[0].State != "present" {
		t.Fatalf("in row touched by a home delete: %+v", in)
	}
	stats, err := st.FileLinkStats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var sa, sb *federation.FileLinkStat
	for i := range stats {
		switch stats[i].FederationID {
		case a.ID:
			sa = &stats[i]
		case b.ID:
			sb = &stats[i]
		}
	}
	if sa == nil || sb == nil || sa.Removing != 1 || sa.OldestRemoving == nil || sa.SkippedOut["too_large"] != 1 ||
		sb.Removing != 1 || sb.QuotaUsed != 70000 || sa.VaultID != v.ID {
		t.Fatalf("stats a=%+v b=%+v", sa, sb)
	}
	if err := st.DeleteFileLink(ctx, a.ID, "out", "attachments/foto.png"); err != nil {
		t.Fatal(err)
	}
	// A received path that folds onto another keeps its local name; an
	// out row never has one.
	alias := federation.FileLink{FederationID: b.ID, Direction: "in", Path: "attachments/Foto.png", Hash: h, Size: 70000,
		State: "present", Local: "attachments/Foto (0a1b2c3d).png", UpdatedAt: now}
	if err := st.UpsertFileLinks(ctx, []federation.FileLink{alias}); err != nil {
		t.Fatal(err)
	}
	in, _ := st.FileLinks(ctx, b.ID, "in")
	for _, r := range in {
		if want := map[string]string{"attachments/foto.png": "", alias.Path: alias.Local}[r.Path]; r.Local != want {
			t.Fatalf("local of %s = %q, want %q", r.Path, r.Local, want)
		}
	}
	if err := st.UpsertFileLinks(ctx, []federation.FileLink{{FederationID: a.ID, Direction: "out", Path: "y.png", Hash: h,
		State: "pending", Local: "z.png"}}); err == nil {
		t.Fatal("an out row with a local name stored")
	}
	if err := st.DeleteFileLinksFor(ctx, b.ID, "in"); err != nil {
		t.Fatal(err)
	}
	if in, _ := st.FileLinks(ctx, b.ID, "in"); len(in) != 0 {
		t.Fatal("in rows left")
	}

	// References: replaced per note and per book, gone with the note.
	if _, err := pool.Exec(ctx, `INSERT INTO notes (id, vault_id, path) VALUES ('n1', $1, 'Projetos/Plano.md'), ('n2', $1, 'b.md')`, v.ID); err != nil {
		t.Fatal(err)
	}
	refs := []federation.NoteRef{
		{NoteID: "n1", Target: "diagrama.png", Kind: "wikilink", BaseFolder: "Projetos"},
		{NoteID: "n1", Target: "../attachments/foto.png", Kind: "markdown", BaseFolder: "Projetos"},
		{NoteID: "n2", Target: "capa.webp", Kind: "frontmatter"},
		{NoteID: "ghost", Target: "x.png", Kind: "wikilink"}, // a note deleted meanwhile
	}
	if err := st.ReplaceVaultRefs(ctx, v.ID, refs); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.NoteRefs(ctx, v.ID); len(got) != 3 {
		t.Fatalf("refs %v", got)
	}
	if err := st.ReplaceNoteRefs(ctx, v.ID, "n1", []federation.NoteRef{{NoteID: "n1", Target: "novo.png", Kind: "wikilink", BaseFolder: "Projetos"}}); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.NoteRefs(ctx, v.ID); len(got) != 2 {
		t.Fatalf("refs after replace %v", got)
	}
	if _, err := NewNoteStore(pool).Delete(ctx, v.ID, "n2"); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.NoteRefs(ctx, v.ID); len(got) != 1 || got[0].NoteID != "n1" || got[0].BaseFolder != "Projetos" {
		t.Fatalf("refs after note delete %v", got)
	}

	// Trust quota: NULL (server default) apart from 0 (no files).
	trusts := NewTrustStore(pool)
	zero := 0
	tr := domain.TrustedServer{ID: uuid.New(), URL: "https://q-" + suffix + ".example", PublicKey: make([]byte, 32),
		TrustLevel: domain.TrustLink, ApprovedAt: now, FileQuotaMB: &zero}
	if err := trusts.InsertTrusted(ctx, tr); err != nil {
		t.Fatal(err)
	}
	if got, _ := trusts.GetTrusted(ctx, tr.ID); got.FileQuotaMB == nil || *got.FileQuotaMB != 0 {
		t.Fatalf("quota 0 read back as %v", got.FileQuotaMB)
	}
	got2, _ := trusts.GetTrusted(ctx, tr.ID)
	got2.FileQuotaMB = nil
	if err := trusts.UpdateTrusted(ctx, got2); err != nil {
		t.Fatal(err)
	}
	if got, _ := trusts.GetTrusted(ctx, tr.ID); got.FileQuotaMB != nil {
		t.Fatal("cleared quota came back")
	}

	// Rows go with their link.
	if _, err := pool.Exec(ctx, `DELETE FROM vault_federations WHERE id = $1`, b.ID); err != nil {
		t.Fatal(err)
	}
	if out, _ := st.FileLinks(ctx, b.ID, "out"); len(out) != 0 {
		t.Fatal("rows outlived their link")
	}
}
