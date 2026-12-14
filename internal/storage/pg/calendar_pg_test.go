package pg

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// TestCalendarStoreAgainstPostgres covers migration 0017: calendar
// tokens (cap, hash lookup, revoke by owner only, erasure with the user)
// and vaults.book_settings. Needs LUMI_TEST_DATABASE_URL.
func TestCalendarStoreAgainstPostgres(t *testing.T) {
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
	users, vaults, store := NewUserStore(pool), NewVaultStore(pool), NewCalendarStore(pool)
	suffix := uuid.NewString()[:8]
	u, err := users.CreateUser(ctx, CreateUserInput{Username: "cal-" + suffix, PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	u2, err := users.CreateUser(ctx, CreateUserInput{Username: "cal2-" + suffix, PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	v, err := vaults.Create(ctx, domain.Vault{ID: uuid.New(), Slug: "cal-" + suffix, Name: "Cal", CreatedBy: u.ID, OwnerUserID: u.ID, CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}

	if b, err := store.BookSettings(ctx, v.ID); err != nil || b.Timezone != "" || b.Daily != nil {
		t.Fatalf("default settings: %+v %v", b, err)
	}
	want := domain.BookSettings{Timezone: "Europe/Lisbon", Daily: &domain.DailySettings{Folder: "Dias", Format: "YYYY-MM-DD", Template: "Modelos/Dia.md"}}
	if err := store.SetBookSettings(ctx, v.ID, want); err != nil {
		t.Fatal(err)
	}
	if b, err := store.BookSettings(ctx, v.ID); err != nil || b.Timezone != want.Timezone || b.Daily == nil || *b.Daily != *want.Daily {
		t.Fatalf("settings round trip: %+v %v", b, err)
	}

	tok := domain.CalendarToken{ID: uuid.New(), UserID: u.ID, TokenHash: uniqueHash(), Prefix: "lpc_abcdef", Name: "Agenda", Books: []uuid.UUID{v.ID}, CreatedAt: now}
	if err := store.CreateCalendarToken(ctx, tok, 1); err != nil {
		t.Fatal(err)
	}
	second := tok
	second.ID, second.TokenHash = uuid.New(), uniqueHash()
	if err := store.CreateCalendarToken(ctx, second, 1); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("cap: %v", err)
	}
	got, err := store.CalendarTokenByHash(ctx, tok.TokenHash)
	if err != nil || got.ID != tok.ID || len(got.Books) != 1 || got.Books[0] != v.ID {
		t.Fatalf("by hash: %+v %v", got, err)
	}
	if err := store.RevokeCalendarToken(ctx, u2.ID, tok.ID, now); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("revoke by another user: %v", err)
	}
	if err := store.RevokeCalendarToken(ctx, u.ID, tok.ID, now); err != nil {
		t.Fatal(err)
	}
	if got, _ = store.CalendarTokenByHash(ctx, tok.TokenHash); got.RevokedAt == nil {
		t.Fatal("not revoked")
	}
	if err := store.CreateCalendarToken(ctx, second, 1); err != nil {
		t.Fatalf("a revoked token frees its slot: %v", err)
	}
	if ts, err := store.ListCalendarTokens(ctx, u.ID); err != nil || len(ts) != 2 {
		t.Fatalf("list: %d %v", len(ts), err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, u.ID); err != nil {
		t.Skipf("user delete blocked by other rows: %v", err)
	}
	if ts, _ := store.ListCalendarTokens(ctx, u.ID); len(ts) != 0 {
		t.Fatal("tokens outlived their user")
	}
}

// uniqueHash is a fresh 64-hex token hash, so reruns on a reused
// database never collide with an earlier run's rows.
func uniqueHash() string {
	return strings.ReplaceAll(uuid.NewString()+uuid.NewString(), "-", "")
}
