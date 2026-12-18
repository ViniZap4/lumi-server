package pg

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

func eventsPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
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
	t.Cleanup(pool.Close)
	return pool
}

func eventsBook(t *testing.T, pool *pgxpool.Pool) (domain.User, domain.Vault) {
	t.Helper()
	ctx := context.Background()
	suffix := uuid.NewString()[:8]
	u, err := NewUserStore(pool).CreateUser(ctx, CreateUserInput{Username: "ev-" + suffix, PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVaultStore(pool).Create(ctx, domain.Vault{ID: uuid.New(), Slug: "ev-" + suffix, Name: "Ev", CreatedBy: u.ID, OwnerUserID: u.ID, CreatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	return u, v
}

func eventTypes(t *testing.T, pool *pgxpool.Pool, vaultID uuid.UUID) []string {
	t.Helper()
	rows, err := pool.Query(context.Background(), `SELECT type FROM book_events WHERE vault_id = $1 ORDER BY seq`, vaultID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		out = append(out, s)
	}
	return out
}

// W16 (docs/SPEC-EVENTS.md §2.1): a book with no subscription and the log
// off writes nothing to book_events and never moves event_seq; turning
// the log on starts logging from that point, with ids and paths only.
func TestEvents_DisabledBookWritesNothing(t *testing.T) {
	pool := eventsPool(t)
	ctx := context.Background()
	u, v := eventsBook(t, pool)
	notes := NewNoteStore(pool)
	now := time.Now().UTC()
	actx := domain.WithEventActor(ctx, u.ID, "user")
	if _, err := notes.Upsert(actx, domain.Note{ID: "a", VaultID: v.ID, Path: "a.md", Title: "A", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := notes.TouchContent(ctx, v.ID, "a", now); err != nil {
		t.Fatal(err)
	}
	if _, err := notes.Upsert(actx, domain.Note{ID: "a", VaultID: v.ID, Path: "b.md", Title: "A", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := notes.Delete(actx, v.ID, "a"); err != nil {
		t.Fatal(err)
	}
	if got := eventTypes(t, pool, v.ID); len(got) != 0 {
		t.Fatalf("a book without subscription logged %v", got)
	}
	var es int64
	_ = pool.QueryRow(ctx, `SELECT event_seq FROM vault_heads WHERE vault_id = $1`, v.ID).Scan(&es)
	if es != 0 {
		t.Fatalf("event_seq moved to %d", es)
	}

	if err := NewWebhookStore(pool).SetEventLog(ctx, v.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := notes.Upsert(actx, domain.Note{ID: "c", VaultID: v.ID, Path: "Pasta/c.md", Title: "Segredo no título", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := notes.Upsert(actx, domain.Note{ID: "c", VaultID: v.ID, Path: "Pasta/d.md", Title: "Segredo no título", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := notes.RecordFile(actx, v.ID, domain.FileChange{Path: "anexos/x.png", Op: domain.FileOpPut, SHA256: "ab", Size: 3}); err != nil {
		t.Fatal(err)
	}
	if _, err := notes.Delete(actx, v.ID, "c"); err != nil {
		t.Fatal(err)
	}
	got := eventTypes(t, pool, v.ID)
	want := []string{"note.created", "note.moved", "file.put", "note.deleted"}
	if len(got) != len(want) {
		t.Fatalf("logged %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("logged %v, want %v", got, want)
		}
	}
	// no title or value column exists; the actor and origin are recorded
	var actor *uuid.UUID
	var origin, oldPath string
	_ = pool.QueryRow(ctx, `SELECT actor_id, origin, COALESCE(old_path_at, '') FROM book_events WHERE vault_id = $1 AND type = 'note.moved'`, v.ID).
		Scan(&actor, &origin, &oldPath)
	if actor == nil || *actor != u.ID || origin != "user" || oldPath != "Pasta/c.md" {
		t.Fatalf("moved row: actor %v origin %q old %q", actor, origin, oldPath)
	}
}

// W16: content bumps are coalesced per note: a burst inside the window
// logs one note.updated, and the window's last bump is flushed once when
// it ends (never one per keystroke, and the final state is never lost).
func TestEvents_ContentCoalesced(t *testing.T) {
	pool := eventsPool(t)
	ctx := context.Background()
	_, v := eventsBook(t, pool)
	if err := NewWebhookStore(pool).SetEventLog(ctx, v.ID, true); err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 12, 17, 22, 0, 0, 0, time.UTC)
	contentCoalesce.Lock()
	prevNow := contentCoalesce.now
	contentCoalesce.now = func() time.Time { return clock }
	contentCoalesce.Unlock()
	t.Cleanup(func() {
		contentCoalesce.Lock()
		contentCoalesce.now = prevNow
		contentCoalesce.Unlock()
	})
	notes := NewNoteStore(pool)
	now := time.Now().UTC()
	if _, err := notes.Upsert(ctx, domain.Note{ID: "n", VaultID: v.ID, Path: "n.md", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	var last int64
	for i := 0; i < 20; i++ {
		seq, err := notes.TouchContent(ctx, v.ID, "n", now)
		if err != nil {
			t.Fatal(err)
		}
		last = seq
		contentCoalesce.Lock()
		clock = clock.Add(time.Second)
		contentCoalesce.Unlock()
	}
	count := func() int {
		var n int
		_ = pool.QueryRow(ctx, `SELECT count(*) FROM book_events WHERE vault_id = $1 AND type = 'note.updated'`, v.ID).Scan(&n)
		return n
	}
	if n := count(); n != 1 {
		t.Fatalf("20 bumps in 20 s logged %d note.updated, want 1", n)
	}
	log := NewEventLog(pool)
	if err := log.FlushContent(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 1 {
		t.Fatalf("flush inside the window logged: %d", n)
	}
	contentCoalesce.Lock()
	clock = clock.Add(15 * time.Second)
	contentCoalesce.Unlock()
	if err := log.FlushContent(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 2 {
		t.Fatalf("the trailing bump was not flushed: %d", n)
	}
	var cs int64
	_ = pool.QueryRow(ctx, `SELECT change_seq FROM book_events WHERE vault_id = $1 AND type = 'note.updated' ORDER BY seq DESC LIMIT 1`, v.ID).Scan(&cs)
	if cs != last {
		t.Fatalf("trailing event carries change_seq %d, want the note's %d", cs, last)
	}
	// quiet: nothing more
	contentCoalesce.Lock()
	clock = clock.Add(time.Minute)
	contentCoalesce.Unlock()
	_ = log.FlushContent(ctx)
	if n := count(); n != 2 {
		t.Fatalf("a quiet note logged again: %d", n)
	}
}

// LGPD (§10): erasing a user logs actor.erased on every logging book they
// acted in (with the erased id, which outlives the row) and scrubs
// actor_id in place.
func TestEvents_ActorErasedAndScrubbed(t *testing.T) {
	pool := eventsPool(t)
	ctx := context.Background()
	_, v := eventsBook(t, pool)
	other, err := NewUserStore(pool).CreateUser(ctx, CreateUserInput{Username: "ev-er-" + uuid.NewString()[:8], PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if err := NewWebhookStore(pool).SetEventLog(ctx, v.ID, true); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := NewNoteStore(pool).Upsert(domain.WithEventActor(ctx, other.ID, "user"),
		domain.Note{ID: "x", VaultID: v.ID, Path: "x.md", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := NewUserStore(pool).Delete(ctx, other.ID, false); err != nil {
		t.Fatal(err)
	}
	var withActor int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM book_events WHERE vault_id = $1 AND actor_id = $2`, v.ID, other.ID).Scan(&withActor)
	if withActor != 0 {
		t.Fatalf("actor_id not scrubbed: %d rows", withActor)
	}
	var subject *uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT subject_id FROM book_events WHERE vault_id = $1 AND type = 'actor.erased'`, v.ID).Scan(&subject); err != nil {
		t.Fatalf("no actor.erased: %v", err)
	}
	if subject == nil || *subject != other.ID {
		t.Fatalf("actor.erased subject %v", subject)
	}
}
