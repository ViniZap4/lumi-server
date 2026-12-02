package pg

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// TestOpsStoreAgainstPostgres covers migration 0013 on a real database:
// sessions.client, the changeset_id column of the update log, the
// idempotency table and changesets (with erasure by note, user and the
// purge). It needs LUMI_TEST_DATABASE_URL (a disposable database).
func TestOpsStoreAgainstPostgres(t *testing.T) {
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
	users, vaults, notes, yjs, sessions, store := NewUserStore(pool), NewVaultStore(pool), NewNoteStore(pool), NewNoteYjsStore(pool), NewSessionStore(pool), NewOpsStore(pool)
	suffix := uuid.NewString()[:8]
	u, err := users.CreateUser(ctx, CreateUserInput{Username: "ops-" + suffix, PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	v, err := vaults.Create(ctx, domain.Vault{ID: uuid.New(), Slug: "ops-" + suffix, Name: "Ops", CreatedBy: u.ID, OwnerUserID: u.ID, CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b"} {
		if _, err := notes.Upsert(ctx, domain.Note{ID: id, VaultID: v.ID, Path: id + ".md", Title: id, CreatedAt: now, UpdatedAt: now, CRDTEpoch: domain.NewCRDTEpoch()}); err != nil {
			t.Fatal(err)
		}
	}

	// sessions.client
	for _, c := range []string{"tui", ""} {
		tok := "tok-" + uuid.NewString()
		if err := sessions.Create(ctx, domain.Session{Token: tok, UserID: u.ID, CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastUsedAt: now, Client: c}); err != nil {
			t.Fatal(err)
		}
		got, err := sessions.GetSession(ctx, tok)
		if err != nil || got.ClientOf() != map[string]string{"tui": "tui", "": "cli"}[c] || got.Client == "" {
			t.Fatalf("client %q: %+v %v", c, got, err)
		}
	}

	// changeset_id on the update log (batch path).
	cs := "cs_01JF8Z5V9Q3W8T6Y2N4M7K1H0C"
	if err := yjs.AppendUpdates(ctx, []NoteYjsAppend{{VaultID: v.ID, NoteID: "a", Update: []byte{0, 0}, OriginUserID: u.ID, OriginKind: "op:tui", ChangesetID: cs}, {VaultID: v.ID, NoteID: "a", Update: []byte{0, 0}, OriginKind: "web"}}); err != nil {
		t.Fatal(err)
	}
	var withCS int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM note_yjs_updates WHERE vault_id = $1 AND changeset_id = $2 AND origin_kind = 'op:tui'`, v.ID, cs).Scan(&withCS); err != nil || withCS != 1 {
		t.Fatalf("changeset rows %d %v", withCS, err)
	}

	// Idempotency: reserve, conflict, finish, replay, release.
	req := domain.OpRequest{UserID: u.ID, IdempotencyKey: "k1", VaultID: v.ID, RequestSHA256: "0000000000000000000000000000000000000000000000000000000000000000", CreatedAt: now, ExpiresAt: now.Add(domain.OpRequestTTL)}
	if _, ok, err := store.ReserveOpRequest(ctx, req, 2*time.Minute); err != nil || !ok {
		t.Fatalf("reserve %v %v", ok, err)
	}
	if got, ok, err := store.ReserveOpRequest(ctx, req, 2*time.Minute); err != nil || ok || got.Status != 0 {
		t.Fatalf("second reserve %+v %v %v", got, ok, err)
	}
	body := json.RawMessage(`{"results":[]}`)
	if err := store.FinishOpRequest(ctx, u.ID, "k1", 200, body, []string{"a"}); err != nil {
		t.Fatal(err)
	}
	got, ok, err := store.ReserveOpRequest(ctx, req, 2*time.Minute)
	if err != nil || ok || got.Status != 200 || string(got.Response) != `{"results": []}` && string(got.Response) != `{"results":[]}` {
		t.Fatalf("replay %+v %v %v", got, ok, err)
	}
	// A stale pending reservation is taken over.
	req2 := req
	req2.IdempotencyKey = "k2"
	if _, ok, _ := store.ReserveOpRequest(ctx, req2, 2*time.Minute); !ok {
		t.Fatal("k2")
	}
	later := req2
	later.CreatedAt = now.Add(5 * time.Minute)
	if _, ok, err := store.ReserveOpRequest(ctx, later, 2*time.Minute); err != nil || !ok {
		t.Fatalf("stale take-over %v %v", ok, err)
	}
	if err := store.ReleaseOpRequest(ctx, u.ID, "k2"); err != nil {
		t.Fatal(err)
	}

	// Changesets: insert, get, claim once, clear.
	c := domain.Changeset{ID: cs, UserID: u.ID, VaultID: v.ID, Origin: "op:tui", NoteIDs: []string{"a", "b"},
		Ops: json.RawMessage(`[]`), Inverse: json.RawMessage(`{"entries":[]}`), CreatedAt: now, ExpiresAt: now.Add(domain.ChangesetTTL)}
	if err := store.InsertChangeset(ctx, c); err != nil {
		t.Fatal(err)
	}
	if g, err := store.GetChangeset(ctx, cs); err != nil || g.Origin != "op:tui" || len(g.NoteIDs) != 2 {
		t.Fatalf("get %+v %v", g, err)
	}
	if ok, _ := store.ClaimRevert(ctx, cs, "cs_01JF8Z5V9Q3W8T6Y2N4M7K1H0D"); !ok {
		t.Fatal("claim")
	}
	if ok, _ := store.ClaimRevert(ctx, cs, "cs_01JF8Z5V9Q3W8T6Y2N4M7K1H0E"); ok {
		t.Fatal("claimed twice")
	}
	if err := store.InsertChangeset(ctx, domain.Changeset{ID: "bad", UserID: u.ID, VaultID: v.ID, Origin: "op:tui", Ops: c.Ops, Inverse: c.Inverse, CreatedAt: now, ExpiresAt: now}); err == nil {
		t.Fatal("malformed id accepted")
	}

	// Erased with the note (LGPD), idempotency records too.
	if _, err := notes.Delete(ctx, v.ID, "b"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetChangeset(ctx, cs); err == nil {
		t.Fatal("changeset survived its note")
	}
	if _, ok, _ := store.ReserveOpRequest(ctx, req, 2*time.Minute); ok {
		t.Fatal("k1 touched only a: must survive b's deletion")
	}
	if _, err := notes.Delete(ctx, v.ID, "a"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := store.ReserveOpRequest(ctx, req, 2*time.Minute); !ok {
		t.Fatal("op request survived its note")
	}

	// Purge of expired rows.
	old := c
	old.ID, old.NoteIDs, old.ExpiresAt = "cs_01JF8Z5V9Q3W8T6Y2N4M7K1H0F", nil, now.Add(-time.Second)
	if err := store.InsertChangeset(ctx, old); err != nil {
		t.Fatal(err)
	}
	if n, err := store.PurgeExpiredOps(ctx, now); err != nil || n < 1 {
		t.Fatalf("purge %d %v", n, err)
	}
	// Erased with the user.
	if err := users.Delete(ctx, u.ID, true); err != nil {
		t.Fatal(err)
	}
	var left int
	_ = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM changesets WHERE user_id = $1) + (SELECT count(*) FROM op_requests WHERE user_id = $1)`, u.ID).Scan(&left)
	if left != 0 {
		t.Fatalf("%d rows survived the user", left)
	}
}
