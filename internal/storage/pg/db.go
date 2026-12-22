package pg

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// db is the pool the stores read and write through. Inside a callback that
// a transaction asks something (withTx), every store uses that
// transaction's own connection: a transaction that waited for a second
// connection would hold the first, and as many of them as the pool has
// connections would wait for each other for ever.
type db struct{ *pgxpool.Pool }

type txKey struct{}

// withTx makes the stores called with the returned context use tx. It is
// for a callback that runs inside tx and returns before tx goes on: a
// connection serves one caller at a time.
func withTx(ctx context.Context, tx pgx.Tx) context.Context {
	return context.WithValue(ctx, txKey{}, tx)
}

func txOf(ctx context.Context) pgx.Tx {
	tx, _ := ctx.Value(txKey{}).(pgx.Tx)
	return tx
}

func (d db) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if tx := txOf(ctx); tx != nil {
		return tx.Query(ctx, sql, args...)
	}
	return d.Pool.Query(ctx, sql, args...)
}

func (d db) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if tx := txOf(ctx); tx != nil {
		return tx.QueryRow(ctx, sql, args...)
	}
	return d.Pool.QueryRow(ctx, sql, args...)
}

func (d db) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if tx := txOf(ctx); tx != nil {
		return tx.Exec(ctx, sql, args...)
	}
	return d.Pool.Exec(ctx, sql, args...)
}

func (d db) SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults {
	if tx := txOf(ctx); tx != nil {
		return tx.SendBatch(ctx, b)
	}
	return d.Pool.SendBatch(ctx, b)
}

func (d db) Begin(ctx context.Context) (pgx.Tx, error) { return d.BeginTx(ctx, pgx.TxOptions{}) }

// BeginTx inside a transaction is a savepoint of it, with its isolation.
func (d db) BeginTx(ctx context.Context, o pgx.TxOptions) (pgx.Tx, error) {
	if tx := txOf(ctx); tx != nil {
		return tx.Begin(ctx)
	}
	return d.Pool.BeginTx(ctx, o)
}
