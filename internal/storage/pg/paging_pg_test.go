package pg

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Rows of one date (an imported folder, a batch of audit entries) are read
// in pages: each one comes exactly once. It needs LUMI_TEST_DATABASE_URL (a
// disposable database).
func TestPaging_RowsOfOneDateComeOnce(t *testing.T) {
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
	u, err := NewUserStore(pool).CreateUser(ctx, CreateUserInput{Username: "paging-" + suffix, PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	v, err := NewVaultStore(pool).Create(ctx, domain.Vault{ID: uuid.New(), Slug: "paging-" + suffix, Name: "Paging", CreatedBy: u.ID, OwnerUserID: u.ID, CreatedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	// A newer row in every fifty, so that the pages are really sorted: rows
	// that are all equal may come in the order they were written.
	const total, page = 510, 200
	const date = `$1::timestamptz + (CASE WHEN i % 51 = 0 THEN i ELSE 0 END) * interval '1 second'`
	if _, err := pool.Exec(ctx, `
INSERT INTO notes (id, vault_id, path, title, created_at, updated_at)
SELECT 'n' || md5(i::text), $2, i || '.md', '', $1, `+date+` FROM generate_series(1, $3::int) i`, at, v.ID, total); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
INSERT INTO audit_log (user_id, vault_id, action, created_at)
SELECT $2, $3, 'test.paging', `+date+` FROM generate_series(1, $4::int) i`, at, u.ID, v.ID, total); err != nil {
		t.Fatal(err)
	}
	notes, audit := NewNoteStore(pool), NewAuditStore(pool)
	entryIDs := func(es []domain.AuditEntry, err error) ([]string, error) {
		var ids []string
		for _, e := range es {
			ids = append(ids, fmt.Sprint(e.ID))
		}
		return ids, err
	}
	for name, read := range map[string]func(offset int) ([]string, error){
		"notes": func(offset int) ([]string, error) {
			ns, err := notes.ListForVault(ctx, v.ID, page, offset)
			var ids []string
			for _, n := range ns {
				ids = append(ids, n.ID)
			}
			return ids, err
		},
		"book audit": func(offset int) ([]string, error) {
			return entryIDs(audit.ListForVault(ctx, v.ID, page, offset))
		},
		"account audit": func(offset int) ([]string, error) {
			return entryIDs(audit.ListForUser(ctx, u.ID, page, offset))
		},
	} {
		t.Run(name, func(t *testing.T) {
			seen := map[string]int{}
			for offset := 0; offset < total; offset += page {
				ids, err := read(offset)
				if err != nil {
					t.Fatal(err)
				}
				if want := min(page, total-offset); len(ids) != want {
					t.Fatalf("offset %d: %d rows, want %d", offset, len(ids), want)
				}
				for _, id := range ids {
					seen[id]++
				}
			}
			if len(seen) != total {
				t.Fatalf("%d of %d rows read, the others skipped for repeated ones", len(seen), total)
			}
		})
	}
}
