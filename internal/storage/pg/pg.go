// Package pg implements the Postgres storage layer for lumi v2.
//
// Each domain area gets its own store struct (UserStore, SessionStore, ...).
// Stores share a *pgxpool.Pool injected at construction; they are stateless
// and safe for concurrent use. All queries are parameterised; pgx auto-prepares
// frequently-executed statements at the connection level.
//
// Errors returned from these stores are domain sentinels (domain.ErrNotFound,
// domain.ErrConflict, ...) wrapped with %w so callers can errors.Is them.
// Raw pgx errors never escape this package.
package pg

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog/log"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

const (
	defaultMaxConns        = 25
	defaultMinConns        = 2
	defaultMaxConnIdleTime = 5 * time.Minute
	defaultMaxConnLifetime = time.Hour
	defaultHealthCheckTick = 30 * time.Second
)

// New constructs a *pgxpool.Pool with sensible defaults. The pool is verified
// with a Ping before being returned. The caller owns Close().
func New(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("pg: parse dsn: %w", err)
	}
	cfg.MaxConns = defaultMaxConns
	cfg.MinConns = defaultMinConns
	cfg.MaxConnIdleTime = defaultMaxConnIdleTime
	cfg.MaxConnLifetime = defaultMaxConnLifetime
	cfg.HealthCheckPeriod = defaultHealthCheckTick

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("pg: new pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("pg: ping: %w", err)
	}
	return pool, nil
}

// Migrate runs all up-migrations from migrationsDir against the given DSN.
// Idempotent. migrationsDir is a filesystem path.
func Migrate(ctx context.Context, dsn, migrationsDir string) error {
	src := "file://" + migrationsDir
	m, err := migrate.New(src, dsn)
	if err != nil {
		return fmt.Errorf("pg: migrate new: %w", err)
	}
	defer func() {
		_, _ = m.Close()
	}()

	done := make(chan error, 1)
	go func() {
		ahead, err := MigrateUp(m, migrationsDir)
		if ahead > 0 {
			log.Warn().Uint("version", ahead).Msg("the database is newer than this server's migrations; left as it is")
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("pg: migrate up: %w", err)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// MigrateUp applies what the database lacks. A database that is ahead of the
// newest file here was left by a later version, and this one is a way back:
// it stays as it is (ahead is its version). How far back a server may go is
// CheckSchemaFloor's, which runs before. A migration that failed half way is
// an error as ever.
func MigrateUp(m *migrate.Migrate, migrationsDir string) (ahead uint, err error) {
	newest, err := newestMigration(migrationsDir)
	if err != nil {
		return 0, err
	}
	switch v, dirty, err := m.Version(); {
	case errors.Is(err, migrate.ErrNilVersion):
	case err != nil:
		return 0, err
	case v > newest && !dirty:
		return v, nil
	}
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return 0, err
	}
	return 0, nil
}

// CheckSchemaFloor refuses to run this server on a database that says it is too
// old for it: the table schema_floor has one row, the lowest migration a server
// must know to run here. Without the table (or the row) there is no floor. The
// first migration that older servers must not run on makes it, each later one
// raises it, and its down file puts back what was there:
//
//	CREATE TABLE IF NOT EXISTS schema_floor (
//	  one         BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (one),
//	  min_version BIGINT NOT NULL
//	);
//	INSERT INTO schema_floor (min_version) VALUES (34)
//	ON CONFLICT (one) DO UPDATE SET min_version = EXCLUDED.min_version;
//
// Its limits: only a server that starts is stopped, one that runs already goes
// on until it is replaced; and a server from before this check knows nothing of
// the floor. That one stops only at "migrate up" (or LUMI_AUTO_MIGRATE), which
// fails there on any database newer than its files.
func CheckSchemaFloor(ctx context.Context, db interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, migrationsDir string) error {
	var floor int64
	err := db.QueryRow(ctx, `SELECT min_version FROM schema_floor`).Scan(&floor)
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, pgx.ErrNoRows),
		errors.As(err, &pgErr) && pgErr.Code == pgerrcode.UndefinedTable:
		return nil
	case err != nil:
		return fmt.Errorf("pg: schema floor: %w", err)
	}
	newest, err := newestMigration(migrationsDir)
	if err != nil {
		return fmt.Errorf("pg: schema floor: %w", err)
	}
	if floor > int64(newest) {
		return fmt.Errorf("pg: this server is too old for the database: it knows migrations up to %d, the database needs a server that knows %d. "+
			"Start the newer server, or undo its migrations with it first (migrate down)", newest, floor)
	}
	return nil
}

// newestMigration is the highest number in dir. The numbers must run from 1
// with no gap and no double: the database knows one number only, its version,
// so a file that comes later with a lower one would never be applied, and
// nothing would say so. (A database that passed a number whose file changed
// since cannot be told here: scripts/check-migrations.sh compares the files
// with those on main.)
func newestMigration(dir string) (newest uint, err error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	seen := map[uint]string{}
	for _, f := range files {
		name := f.Name()
		if !strings.HasSuffix(name, ".up.sql") {
			continue
		}
		number, _, _ := strings.Cut(name, "_")
		n, err := strconv.ParseUint(number, 10, 32)
		if err != nil || n == 0 {
			return 0, fmt.Errorf("migration %s has no number", name)
		}
		if other := seen[uint(n)]; other != "" {
			return 0, fmt.Errorf("migrations %s and %s have the same number", other, name)
		}
		seen[uint(n)] = name
		newest = max(newest, uint(n))
	}
	if newest == 0 {
		return 0, fmt.Errorf("no migrations in %s", dir)
	}
	for n := uint(1); n < newest; n++ {
		if seen[n] == "" {
			return 0, fmt.Errorf("migration %04d is missing before %s", n, seen[newest])
		}
	}
	return newest, nil
}

// errMap translates pgx / pg infrastructure errors into domain sentinels.
// Anything unrecognised is returned unchanged so the caller can wrap it.
func errMap(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case pgerrcode.UniqueViolation:
			return domain.ErrConflict
		case pgerrcode.ForeignKeyViolation:
			return domain.ErrNotFound
		case pgerrcode.CheckViolation, pgerrcode.NotNullViolation:
			return domain.ErrValidation
		case pgerrcode.RaiseException:
			if pgErr.Message == "last_org_owner" {
				return domain.ErrLastOrgOwner
			}
		}
	}
	return err
}

// runTx executes fn inside a transaction. Commits on success; rolls back
// (best-effort) on any error or panic.
func runTx(ctx context.Context, pool db, fn func(pgx.Tx) error) (err error) {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("pg: begin tx: %w", err)
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback(ctx)
			panic(p)
		}
		if err != nil {
			_ = tx.Rollback(ctx)
			return
		}
		if cerr := tx.Commit(ctx); cerr != nil {
			err = fmt.Errorf("pg: commit: %w", cerr)
		}
	}()
	return fn(tx)
}
