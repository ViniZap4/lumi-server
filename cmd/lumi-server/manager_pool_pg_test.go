package main

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A write never waits for a second connection while it holds one: as many
// of those as the pool has connections would stop the whole server.

// leaveConns leaves only free connections of the pool to the server.
func (e *entEnv) leaveConns(free int) {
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

func TestAdminFolders_ManagerNeedsOneConnection(t *testing.T) {
	a := newAdminFolderEnv(t)
	rule := want(t, "create", a.admin(a.lps, "PUT", a.path, map[string]any{"prefix": "RH", "acl": []any{
		row("user", a.id("carol"), "write"), row("user", a.id("bob"), "read")}}), 201, "").str("id")
	managers := a.path + "/" + rule + "/managers"
	add := func(who uuid.UUID) entResp {
		return a.admin(a.lps, "POST", managers, map[string]any{"subject_kind": "user", "subject_id": who.String()})
	}
	a.leaveConns(1)
	done := make(chan [2]entResp, 1)
	go func() {
		managed := add(a.id("alice"))
		_, _ = a.pool.Exec(a.ctx, `UPDATE users SET disabled_at = NOW() WHERE id = $1`, a.id("carol"))
		done <- [2]entResp{managed, add(a.id("alice"))}
	}()
	select {
	case r := <-done:
		want(t, "a rule with a manager", r[0], 409, "rule_has_managers")
		want(t, "one whose manager left", r[1], 204, "")
	case <-time.After(20 * time.Second):
		a.pool.Reset() // ends the write that waits, so the test can finish
		t.Fatal("the write waits for a second connection")
	}
}
