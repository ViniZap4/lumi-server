package pg

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database/stub"
)

// Going back to an earlier server: the database is ahead of its files. It
// stays as it is, and a migration that failed half way is still an error.
func TestMigrateUp_ADatabaseNewerThanTheFiles(t *testing.T) {
	db, err := (&stub.Stub{}).Open("stub://")
	if err != nil {
		t.Fatal(err)
	}
	dir := func(files ...string) string {
		d := t.TempDir()
		for _, f := range files {
			if err := os.WriteFile(filepath.Join(d, f), []byte(f), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return d
	}
	up := func(dir string) (uint, error) {
		t.Helper()
		m, err := migrate.NewWithDatabaseInstance("file://"+dir, "stub", db)
		if err != nil {
			t.Fatal(err)
		}
		return MigrateUp(m, dir)
	}
	var names []string
	for n := 1; n <= 10; n++ { // 0009 to 0010: numbers, not text
		names = append(names, fmt.Sprintf("%04d_a.up.sql", n))
	}
	earlier, later := dir(names[:9]...), dir(names...)
	for i, step := range []struct {
		dir     string
		ahead   uint
		version int
	}{{earlier, 0, 9}, {earlier, 0, 9}, {later, 0, 10}, {earlier, 10, 10}, {later, 0, 10}} {
		ahead, err := up(step.dir)
		if err != nil || ahead != step.ahead {
			t.Fatalf("step %d: ahead %d, %v; want %d", i, ahead, err, step.ahead)
		}
		if v, dirty, err := db.Version(); err != nil || v != step.version || dirty {
			t.Fatalf("step %d: version %d dirty %v %v, want %d", i, v, dirty, err, step.version)
		}
	}
	if err := db.SetVersion(10, true); err != nil {
		t.Fatal(err)
	}
	if _, err := up(earlier); err == nil {
		t.Fatal("a half-done migration passed")
	}
	if err := db.SetVersion(10, false); err != nil {
		t.Fatal(err)
	}
	for what, files := range map[string][]string{
		"no migrations": nil,
		"no number":     {"0001_a.up.sql", "readme.up.sql"},
		"a gap":         {"0001_a.up.sql", "0003_c.up.sql"},
		"not from one":  {"0002_b.up.sql"},
		"a double":      {"0001_a.up.sql", "0002_b.up.sql", "0002_c.up.sql"},
	} {
		d := dir(files...)
		if _, err := newestMigration(d); err == nil {
			t.Errorf("%s has a newest number", what)
		}
		if what == "a double" {
			continue // the library does not even open it
		}
		if _, err := up(d); err == nil {
			t.Errorf("%s passed", what)
		}
	}
	if v, dirty, err := db.Version(); err != nil || v != 10 || dirty {
		t.Fatalf("a refused directory changed the database: %d %v %v", v, dirty, err)
	}
}

// The floor of a real table, and what is not one. In a schema of its own, in a
// transaction that is rolled back: the test database's own floor plays no part.
func TestCheckSchemaFloor(t *testing.T) {
	dsn := os.Getenv("LUMI_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LUMI_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	dir := t.TempDir()
	for _, f := range []string{"0001_a.up.sql", "0002_b.up.sql"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	exec := func(sql string) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE SCHEMA schema_floor_test`)
	exec(`SET LOCAL search_path TO schema_floor_test`)
	// A missing table fails the transaction it is asked in: a nested one.
	sub, err := tx.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckSchemaFloor(ctx, sub, dir); err != nil {
		t.Errorf("no table: %v", err)
	}
	if err := sub.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	exec(`CREATE TABLE schema_floor (one BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (one), min_version BIGINT NOT NULL)`)
	if err := CheckSchemaFloor(ctx, tx, dir); err != nil {
		t.Errorf("no row: %v", err)
	}
	for floor, ok := range map[int]bool{1: true, 2: true, 3: false, 34: false} {
		exec(fmt.Sprintf(`INSERT INTO schema_floor (min_version) VALUES (%d) ON CONFLICT (one) DO UPDATE SET min_version = EXCLUDED.min_version`, floor))
		if err := CheckSchemaFloor(ctx, tx, dir); (err == nil) != ok {
			t.Errorf("floor %d: %v", floor, err)
		}
	}
	if err := CheckSchemaFloor(ctx, tx, t.TempDir()); err == nil {
		t.Error("a floor and no files passed")
	}
	// Not readable is not "no floor". Last: it ends the transaction.
	exec(`ALTER TABLE schema_floor RENAME COLUMN min_version TO other`)
	if err := CheckSchemaFloor(ctx, tx, dir); err == nil {
		t.Error("a table that cannot be read passed")
	}
}

// This server's own files.
func TestMigrations_NumbersHaveNoGap(t *testing.T) {
	const dir = "../../../migrations"
	newest, err := newestMigration(dir)
	if err != nil {
		t.Fatal(err)
	}
	down, err := filepath.Glob(filepath.Join(dir, "*.down.sql"))
	if err != nil || len(down) != int(newest) {
		t.Errorf("%d down files for %d migrations, %v", len(down), newest, err)
	}
}
