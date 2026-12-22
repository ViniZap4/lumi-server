package main

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// A write never waits for a second connection while it holds one: as many
// of those as the pool has connections would stop the whole server.

// fewConns leaves only free connections of the pool to the server.
func (e *entEnv) fewConns(free int) {
	e.t.Helper()
	var held []*pgxpool.Conn
	for {
		ctx, cancel := context.WithTimeout(e.ctx, 500*time.Millisecond)
		c, err := e.pool.Acquire(ctx)
		cancel()
		if err != nil {
			break
		}
		held = append(held, c)
	}
	if len(held) <= free {
		e.t.Fatalf("only %d connections to hold", len(held))
	}
	for _, c := range held[:free] {
		c.Release()
	}
	e.t.Cleanup(func() {
		for _, c := range held[free:] {
			c.Release()
		}
	})
}

func TestFederationAccept_OneConnectionIsEnough(t *testing.T) {
	e := newEnt(t)
	tok := e.fedInvite("owner", e.book("owner", map[string]any{}))
	e.fewConns(1)
	want(t, "accept", e.fedAccept(tok, "https://one.example.com"), 201, "")
}

func TestFederationAccept_ManyAtOnce(t *testing.T) {
	const n = 36
	storm := func(t *testing.T, e *entEnv, token func(i int) string) map[int]int {
		t.Helper()
		e.fewConns(4)
		out := make([]entResp, n)
		var wg sync.WaitGroup
		for i := range out {
			wg.Add(1)
			go func() {
				defer wg.Done()
				out[i] = e.fedAccept(token(i), fmt.Sprintf("https://f%d.example.com", i))
			}()
		}
		start := time.Now()
		if r := e.do("owner", "GET", "/api/vaults", nil); r.status != 200 || time.Since(start) > 8*time.Second {
			t.Errorf("a normal request meanwhile: %d after %s", r.status, time.Since(start))
		}
		wg.Wait()
		got := map[int]int{}
		for _, r := range out {
			got[r.status]++
		}
		return got
	}
	t.Run("one invite", func(t *testing.T) {
		e := newEnt(t)
		tok := e.fedInvite("owner", e.book("owner", map[string]any{}))
		if got := storm(t, e, func(int) string { return tok }); got[201] != 1 || got[403] != n-1 {
			t.Fatalf("answers by status: %v", got)
		}
	})
	t.Run("different books", func(t *testing.T) {
		e := newEnt(t)
		var toks []string
		for range n {
			toks = append(toks, e.fedInvite("owner", e.book("owner", map[string]any{})))
		}
		if got := storm(t, e, func(i int) string { return toks[i] }); got[201] != n {
			t.Fatalf("answers by status: %v", got)
		}
	})
}

// With no connection to be had the accept gives up by itself and leaves the
// invite as it was.
func TestFederationAccept_GivesUpOnABusyServer(t *testing.T) {
	e := newEnt(t)
	book := e.book("owner", map[string]any{})
	tok := e.fedInvite("owner", book)
	tx, err := e.pool.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(e.ctx, `SELECT 1 FROM vaults WHERE id = $1 FOR UPDATE`, book); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	want(t, "the book is held", e.fedAccept(tok, "https://busy.example.com"), 503, "unavailable")
	if d := time.Since(start); d > 15*time.Second {
		t.Fatalf("gave up after %s", d)
	}
	_ = tx.Rollback(e.ctx)
	want(t, "again", e.fedAccept(tok, "https://busy.example.com"), 201, "")
}
