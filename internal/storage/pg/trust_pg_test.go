package pg

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// E6 (migration 0028): one live trust per peer URL, a revoked one frees
// the URL, the ceiling's NULL (no clamp) survives a round trip apart
// from an empty set (nothing), and a hidden delete is tombstoned
// "hidden" so the relay never echoes it back as an erasure.
func TestTrustStore_RoundTripAndHiddenTombstone(t *testing.T) {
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
	store := NewTrustStore(pool)
	suffix := uuid.NewString()[:8]
	url := "https://peer-" + suffix + ".example"
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC().Truncate(time.Microsecond)
	tr := domain.TrustedServer{ID: uuid.New(), URL: url, PublicKey: pub, TrustLevel: domain.TrustLinkGroups,
		Ceiling: domain.CapabilitySet{}, ApprovedAt: now}
	if err := store.InsertTrusted(ctx, tr); err != nil {
		t.Fatal(err)
	}
	got, err := store.TrustByURL(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if got.Ceiling == nil || len(got.Ceiling) != 0 || got.AllowedSubjects != nil {
		t.Fatalf("ceiling %v allowed %v: empty set and NULL must stay apart", got.Ceiling, got.AllowedSubjects)
	}
	dup := tr
	dup.ID = uuid.New()
	if err := store.InsertTrusted(ctx, dup); !errors.Is(err, domain.ErrTrustExists) {
		t.Fatalf("second live trust: %v", err)
	}
	got.RevokedAt = &now
	got.Ceiling = nil
	if err := store.UpdateTrusted(ctx, got); err != nil {
		t.Fatal(err)
	}
	if _, err := store.TrustByURL(ctx, url); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("revoked trust still found by url: %v", err)
	}
	if err := store.InsertTrusted(ctx, dup); err != nil {
		t.Fatalf("approve again after revoke: %v", err)
	}
	if again, _ := store.GetTrusted(ctx, tr.ID); again.Ceiling != nil {
		t.Fatalf("cleared ceiling came back as %v", again.Ceiling)
	}

	// Hidden tombstone.
	u, err := NewUserStore(pool).CreateUser(ctx, CreateUserInput{Username: "tr-" + suffix, PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVaultStore(pool).Create(ctx, domain.Vault{ID: uuid.New(), Slug: "tr-" + suffix, Name: "Tr", CreatedBy: u.ID, OwnerUserID: u.ID, CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	// Retired keys round-trip; links with a peer are found whatever the
	// spelling of its URL.
	again, _ := store.GetTrusted(ctx, dup.ID)
	again.RetiredKeys = [][]byte{pub}
	if err := store.UpdateTrusted(ctx, again); err != nil {
		t.Fatal(err)
	}
	if got, _ := store.GetTrusted(ctx, dup.ID); len(got.RetiredKeys) != 1 || string(got.RetiredKeys[0]) != string(pub) {
		t.Fatalf("retired keys %x", got.RetiredKeys)
	}
	fs := NewFederationStore(pool)
	if _, err := fs.Insert(ctx, domain.Federation{VaultID: v.ID, PeerURL: "https://PEER-" + suffix + ".example",
		PeerPubKey: pub, Role: "home", Status: "active", Mode: "replica"}); err != nil {
		t.Fatal(err)
	}
	rows, err := fs.ListByPeer(ctx, "https://peer-"+suffix+".example/")
	if err != nil || len(rows) != 1 {
		t.Fatalf("links by peer: %d %v", len(rows), err)
	}
	if err := fs.MarkSeverHidden(ctx, rows[0].ID, now); err != nil {
		t.Fatal(err)
	}
	if got, _ := fs.Get(ctx, rows[0].ID); got.SeverHiddenAt == nil {
		t.Fatal("sever_hidden_at not stored")
	}
	notes := NewNoteStore(pool)
	for _, id := range []string{"gone", "lost"} {
		if _, err := pool.Exec(ctx, `INSERT INTO notes (id, vault_id, path) VALUES ($1, $2, $3)`, id, v.ID, id+".md"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := notes.Delete(ctx, v.ID, "gone"); err != nil {
		t.Fatal(err)
	}
	if _, err := notes.DeleteHidden(ctx, v.ID, "lost"); err != nil {
		t.Fatal(err)
	}
	if r, err := notes.LastTombstoneReason(ctx, v.ID, "gone"); err != nil || r != "deleted" {
		t.Fatalf("delete reason %q", r)
	}
	if r, err := notes.LastTombstoneReason(ctx, v.ID, "lost"); err != nil || r != "hidden" {
		t.Fatalf("hide reason %q", r)
	}
	if r, err := notes.LastTombstoneReason(ctx, v.ID, "never"); err != nil || r != "" {
		t.Fatalf("no tombstone reason %q", r)
	}
	if p, ok := notes.LastTombstonePath(ctx, v.ID, "lost"); !ok || p != "lost.md" {
		t.Fatalf("tombstone path %q %v", p, ok)
	}
	if _, ok := notes.LastTombstonePath(ctx, v.ID, "never"); ok {
		t.Fatal("path of a note never deleted")
	}

	// Held folders live with the replicated document and survive it.
	repl := NewReplicatedControlStore(pool)
	if h, err := repl.Held(ctx, v.ID); err != nil || h != nil {
		t.Fatalf("held before any document: %q %v", h, err)
	}
	if err := repl.SetHeld(ctx, v.ID, []byte(`[{"prefix":"RH/","acl":[]}]`)); err != nil {
		t.Fatal(err)
	}
	if err := repl.Upsert(ctx, v.ID, 3, []byte(`{"seq":3}`)); err != nil {
		t.Fatal(err)
	}
	if h, err := repl.Held(ctx, v.ID); err != nil || !strings.Contains(string(h), "RH/") {
		t.Fatalf("held after a document: %q %v", h, err)
	}
	if seq, _, err := repl.Get(ctx, v.ID); err != nil || seq != 3 {
		t.Fatalf("document after a hold: seq %d %v", seq, err)
	}
	// The same seq again replaces the document (home repairs an unreadable
	// one with it); an older one never does.
	if err := repl.Upsert(ctx, v.ID, 3, []byte(`{"seq":3,"name":"again"}`)); err != nil {
		t.Fatal(err)
	}
	if err := repl.Upsert(ctx, v.ID, 2, []byte(`{"seq":2,"name":"old"}`)); err != nil {
		t.Fatal(err)
	}
	if seq, st, err := repl.Get(ctx, v.ID); err != nil || seq != 3 || !strings.Contains(string(st), "again") {
		t.Fatalf("document after the same seq and an older one: seq %d %s %v", seq, st, err)
	}

	// Parked histories: one epoch only, erased by a drop or past retention.
	parked := NewParkedNoteStore(pool)
	if err := parked.Park(ctx, v.ID, "lost", "e1", []byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	if st, err := parked.Unpark(ctx, v.ID, "lost", "e2"); err != nil || st != nil {
		t.Fatalf("unpark under another epoch: %v %v", st, err)
	}
	if st, err := parked.Unpark(ctx, v.ID, "lost", "e1"); err != nil || len(st) != 3 {
		t.Fatalf("unpark: %v %v", st, err)
	}
	if st, _ := parked.Unpark(ctx, v.ID, "lost", "e1"); st != nil {
		t.Fatal("unpark twice")
	}
	_ = parked.Park(ctx, v.ID, "a", "e1", []byte{1})
	_ = parked.Park(ctx, v.ID, "b", "e1", []byte{1})
	if err := parked.DropParked(ctx, v.ID, "a"); err != nil {
		t.Fatal(err)
	}
	if st, _ := parked.Unpark(ctx, v.ID, "a", "e1"); st != nil {
		t.Fatal("dropped history still parked")
	}
	_ = parked.Park(ctx, v.ID, "c", "e1", []byte{1})
	if err := parked.DropParkedVault(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if st, _ := parked.Unpark(ctx, v.ID, "c", "e1"); st != nil {
		t.Fatal("a sever left a parked delta")
	}
	_ = parked.Park(ctx, v.ID, "b", "e1", []byte{1})
	if n, err := parked.PurgeParked(ctx, time.Now().Add(time.Hour)); err != nil || n < 1 {
		t.Fatalf("purge: %d %v", n, err)
	}
	if st, _ := parked.Unpark(ctx, v.ID, "b", "e1"); st != nil {
		t.Fatal("purged history still parked")
	}
}
