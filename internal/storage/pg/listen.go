package pg

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"
)

// AccessChannel is the NOTIFY channel of migration 0020's access triggers.
const AccessChannel = "lumi_access"

// AccessListener is what ListenAccess drives (*access.Resolver and
// *access.Propagator through an adapter).
type AccessListener interface {
	// Connected: LISTEN is active; anything may have changed while it
	// was not (flush and re-check everything).
	Connected()
	// Notified: one payload ('m:<vault>:<user>', 'v:<vault>', 'o').
	Notified(payload string)
	// Disconnected: notifications may be lost until Connected again.
	Disconnected()
}

// ListenAccess holds one pooled connection in LISTEN lumi_access until ctx
// ends, reconnecting with backoff. Every (re)connect calls Connected,
// every loss Disconnected.
func ListenAccess(ctx context.Context, pool *pgxpool.Pool, l AccessListener, log zerolog.Logger) {
	backoff := 250 * time.Millisecond
	for ctx.Err() == nil {
		err := listenOnce(ctx, pool, l)
		l.Disconnected()
		if ctx.Err() != nil {
			return
		}
		log.Warn().Err(err).Dur("retry_in", backoff).Msg("access listener: connection lost; resolver cache off until it is back")
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 10*time.Second {
			backoff *= 2
		}
	}
}

func listenOnce(ctx context.Context, pool *pgxpool.Pool, l AccessListener) error {
	pc, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	// The connection leaves the pool for good at once: a LISTEN session
	// must not be handed to another caller, and pool.Close must not wait
	// for it.
	conn := pc.Hijack()
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = conn.Close(cctx)
	}()
	if _, err := conn.Exec(ctx, "LISTEN "+AccessChannel); err != nil {
		return err
	}
	l.Connected()
	for {
		// A half-open connection never reports an error by itself: wake
		// up every listenHeartbeat and prove the session is alive, or
		// drop it (the cache turns off until LISTEN is back).
		wctx, cancel := context.WithTimeout(ctx, listenHeartbeat)
		n, err := conn.WaitForNotification(wctx)
		cancel()
		if err == nil {
			l.Notified(n.Payload)
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !errors.Is(err, context.DeadlineExceeded) && !pgconn.Timeout(err) {
			return err
		}
		pctx, pcancel := context.WithTimeout(ctx, listenPingTimeout)
		err = conn.Ping(pctx)
		pcancel()
		if err != nil {
			return err
		}
	}
}

// listenHeartbeat bounds how long a silently dead LISTEN session can keep
// the access cache on; listenPingTimeout is the liveness probe's budget.
const (
	listenHeartbeat   = 2 * time.Second
	listenPingTimeout = 2 * time.Second
)
