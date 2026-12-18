package webhooks_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
	"github.com/ViniZap4/lumi-server/internal/webhooks"
)

func (e *env) deliveryStates(subID uuid.UUID) map[string]int {
	e.t.Helper()
	rows, err := e.pool.Query(e.ctx, `SELECT state, count(*) FROM webhook_deliveries WHERE subscription_id = $1 GROUP BY state`, subID)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var s string
		var n int
		_ = rows.Scan(&s, &n)
		out[s] = n
	}
	return out
}

// M1: one book's hanging receiver never holds the dispatcher: the host
// slot is tried before a worker is taken, so the hanging host keeps at
// most its two slots and another book's delivery goes out at once, in the
// same round.
func TestWebhooks_SlowHostDoesNotStallOtherBooks(t *testing.T) {
	e := newEnv(t)
	slow := &receiver{hold: make(chan struct{})}
	e.route("slow.example.com", slow)
	t.Cleanup(func() { close(slow.hold) })
	e.create(webhooks.CreateInput{URL: "https://slow.example.com/hook"})
	// another person's book (one person's share is capped too)
	other := e.bookOf(t, e.newOwner(t), "https://example.com/hook")
	for i := 0; i < 8; i++ {
		e.note(e.owner.ID, "s"+string(rune('a'+i)), "s"+string(rune('a'+i))+".md")
	}
	now := time.Now().UTC()
	if _, err := e.notes.Upsert(e.ctx, domain.Note{ID: "fast", VaultID: other.ID, Path: "fast.md", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.FanOut(e.ctx); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = e.svc.SendDue(e.ctx)
	}()
	deadline := time.Now().Add(3 * time.Second)
	for len(e.recv.deliveries()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the other book's delivery waited behind the hanging receiver")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := len(slow.deliveries()); n > 2 {
		t.Fatalf("the hanging host got %d requests at once, cap is 2", n)
	}
	<-done
	for range slow.deliveries() {
		slow.hold <- struct{}{}
	}
	e.svc.Drain()
	var postponed int
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM webhook_deliveries d JOIN webhook_subscriptions s ON s.id = d.subscription_id
 WHERE s.vault_id = $1 AND d.state = 'pending' AND d.attempts = 0`, e.vault.ID).Scan(&postponed)
	if inFlight := len(slow.deliveries()); postponed != 8-inFlight {
		t.Fatalf("%d rows still waiting for the busy host, want %d", postponed, 8-inFlight)
	}
}

// M2: due is on the database clock only: an app clock hours ahead never
// sends a retry before its backoff ends (no early sends, no double send
// across replicas with skewed clocks).
func TestWebhooks_DueOnDatabaseClock(t *testing.T) {
	e := newEnv(t)
	c := e.create(webhooks.CreateInput{})
	e.recv.setStatus(500)
	e.note(e.owner.ID, "a", "a.md")
	e.round()
	if n := len(e.recv.deliveries()); n != 1 {
		t.Fatalf("%d attempts", n)
	}
	e.skew = 3 * time.Hour
	e.round()
	if n := len(e.recv.deliveries()); n != 1 {
		t.Fatalf("an app clock ahead sent the retry early (%d attempts)", n)
	}
	e.dueNow(c.Subscription.ID)
	e.round()
	if n := len(e.recv.deliveries()); n != 2 {
		t.Fatalf("a due retry was not sent (%d attempts)", n)
	}
}

// M3 (§9): a disabled account receives nothing: the owner check refuses
// it, the subscription is disabled (owner_lost_access) and its pending
// deliveries are dropped, though the role is unchanged.
func TestWebhooks_OwnerDisabledDisables(t *testing.T) {
	e := newEnv(t)
	c := e.create(webhooks.CreateInput{})
	e.recv.setStatus(500)
	e.note(e.owner.ID, "a", "a.md")
	e.round()
	if _, err := e.pool.Exec(e.ctx, `UPDATE users SET disabled_at = NOW() WHERE id = $1`, e.owner.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.CheckOwners(e.ctx, nil); err != nil {
		t.Fatal(err)
	}
	sub, _ := e.store.GetSubscription(e.ctx, c.Subscription.ID)
	if sub.Status != webhooks.StatusDisabled || sub.DisabledReason != webhooks.ReasonOwnerLostAccess {
		t.Fatalf("status %s/%s", sub.Status, sub.DisabledReason)
	}
	if st := e.deliveryStates(sub.ID); st["pending"] != 0 || st["dropped"] != 1 {
		t.Fatalf("deliveries %v", st)
	}
	// the dispatcher's own check refuses too (a disable by the CLI, which
	// no running process hears)
	ok, err := e.svc.OwnerCheck(e.ctx, sub)
	if err != nil || ok {
		t.Fatalf("owner check of a disabled account: %v %v", ok, err)
	}
}

// M4a: every disable drops the pending rows (not only owner_lost_access),
// a paused subscription is not fanned out and catches up from the log on
// resume, and a pending row older than the log retention is dropped.
func TestWebhooks_DisableDropsPendingAnyReason(t *testing.T) {
	e := newEnv(t)
	c := e.create(webhooks.CreateInput{})
	e.recv.setStatus(500)
	e.note(e.owner.ID, "a", "a.md")
	e.round()
	if err := e.svc.AdminAction(e.ctx, nil, nil, "", c.Subscription.ID, "disable"); err != nil {
		t.Fatal(err)
	}
	if st := e.deliveryStates(c.Subscription.ID); st["pending"] != 0 || st["dropped"] != 1 {
		t.Fatalf("admin disable kept pending rows: %v", st)
	}
}

func TestWebhooks_PausedNotFannedOut(t *testing.T) {
	e := newEnv(t)
	c := e.create(webhooks.CreateInput{})
	paused := webhooks.StatusPaused
	if _, err := e.svc.Update(e.ctx, e.actor(), e.vault.ID, c.Subscription.ID, webhooks.UpdateInput{Status: &paused}); err != nil {
		t.Fatal(err)
	}
	e.note(e.owner.ID, "a", "a.md")
	e.note(e.owner.ID, "b", "b.md")
	if _, err := e.svc.FanOut(e.ctx); err != nil {
		t.Fatal(err)
	}
	if st := e.deliveryStates(c.Subscription.ID); len(st) != 0 {
		t.Fatalf("a paused subscription was fanned out: %v", st)
	}
	active := webhooks.StatusActive
	if _, err := e.svc.Update(e.ctx, e.actor(), e.vault.ID, c.Subscription.ID, webhooks.UpdateInput{Status: &active}); err != nil {
		t.Fatal(err)
	}
	e.round()
	if n := len(e.recv.deliveries()); n != 2 {
		t.Fatalf("resume sent %d of the 2 events that waited", n)
	}
}

func TestWebhooks_PruneDropsStalePending(t *testing.T) {
	e := newEnv(t)
	c := e.create(webhooks.CreateInput{})
	e.recv.setStatus(500)
	e.note(e.owner.ID, "a", "a.md")
	e.round()
	if _, err := e.pool.Exec(e.ctx, `UPDATE webhook_deliveries SET created_at = NOW() - interval '40 days' WHERE subscription_id = $1`, c.Subscription.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Prune(e.ctx); err != nil {
		t.Fatal(err)
	}
	if st := e.deliveryStates(c.Subscription.ID); st["pending"] != 0 || st["dropped"] != 1 {
		t.Fatalf("a pending row past the log retention survived: %v", st)
	}
}

// L3: the manual test ping is spaced per subscription (429 rate_limited).
func TestWebhooks_TestIsRateLimited(t *testing.T) {
	e := newEnv(t)
	c := e.create(webhooks.CreateInput{})
	if r, err := e.svc.Test(e.ctx, e.actor(), e.vault.ID, c.Subscription.ID); err != nil || !r.OK {
		t.Fatalf("first test: %+v %v", r, err)
	}
	_, err := e.svc.Test(e.ctx, e.actor(), e.vault.ID, c.Subscription.ID)
	var coded *domain.CodedError
	if !errors.As(err, &coded) || coded.Status != 429 || coded.Code != "rate_limited" {
		t.Fatalf("second test inside the window: %v", err)
	}
	e.skew = webhooks.TestEvery + time.Second
	if _, err := e.svc.Test(e.ctx, e.actor(), e.vault.ID, c.Subscription.ID); err != nil {
		t.Fatalf("after the window: %v", err)
	}
}

// M1 (round 2): a held host with a backlog larger than a claim never
// starves another book. The dispatcher loop runs for real: the held
// host's 100 pending rows are claimed at most two at a time (its slots),
// never fill a claim, and no round waits for a hanging send, so the other
// book's single row arrives within seconds.
func TestWebhooks_HeldHostBacklogDoesNotStarveOthers(t *testing.T) {
	e := newEnv(t)
	slow := &receiver{hold: make(chan struct{})}
	e.route("held.example.com", slow)
	e.create(webhooks.CreateInput{URL: "https://held.example.com/hook"})
	// another person's book (one person's share is capped too)
	other := e.bookOf(t, e.newOwner(t), "https://example.com/hook")
	for i := 0; i < 100; i++ {
		id := "h" + uuid.NewString()[:8]
		e.note(e.owner.ID, id, id+".md")
	}
	if _, err := e.svc.FanOut(e.ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := e.notes.Upsert(e.ctx, domain.Note{ID: "late", VaultID: other.ID, Path: "late.md", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(e.ctx)
	stopped := make(chan struct{})
	go func() { defer close(stopped); e.svc.Run(ctx, nil) }()
	t.Cleanup(func() {
		cancel()
		<-stopped
		close(slow.hold)
		e.svc.Drain()
	})
	e.svc.Wake()
	start := time.Now()
	for len(e.recv.deliveries()) == 0 {
		if time.Since(start) > 4*time.Second {
			t.Fatalf("the other book waited %v behind the held host's backlog", time.Since(start))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := len(slow.deliveries()); n > 2 {
		t.Fatalf("the held host has %d sends in flight, cap is 2", n)
	}
}

func (e *env) otherBook(t *testing.T, url string) domain.Vault {
	t.Helper()
	return e.bookOf(t, e.owner.ID, url)
}

// newOwner is another person, Admin of every book in the fake resolver.
func (e *env) newOwner(t *testing.T) uuid.UUID {
	t.Helper()
	u, err := pg.NewUserStore(e.pool).CreateUser(e.ctx, pg.CreateUserInput{Username: "wh-u-" + uuid.NewString()[:8], PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	e.access.set(u.ID, domain.SeedRoles()["Admin"])
	return u.ID
}

// bookOf creates a book owned by owner with one subscription of owner's.
func (e *env) bookOf(t *testing.T, owner uuid.UUID, url string) domain.Vault {
	t.Helper()
	b, err := pg.NewVaultStore(e.pool).Create(e.ctx, domain.Vault{ID: uuid.New(), Slug: "wh-o-" + uuid.NewString()[:8], Name: "O",
		CreatedBy: owner, OwnerUserID: owner, CreatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.pool.Exec(context.Background(), `DELETE FROM vaults WHERE id = $1`, b.ID) })
	if _, err := e.svc.Create(e.ctx, webhooks.Actor{UserID: owner, StepUp: true}, b.ID, webhooks.CreateInput{URL: url}); err != nil {
		t.Fatal(err)
	}
	return b
}

// runLoop starts the real dispatcher loop; the cleanup stops it.
func (e *env) runLoop(t *testing.T) context.CancelFunc {
	ctx, cancel := context.WithCancel(e.ctx)
	stopped := make(chan struct{})
	go func() { defer close(stopped); e.svc.Run(ctx, nil) }()
	t.Cleanup(func() { cancel(); <-stopped })
	e.svc.Wake()
	return func() { cancel(); <-stopped }
}

// Round 3 (1): a prefix filter is matched on the decided event, never on
// the raw log row: a visible note moved into a restricted folder logs its
// restricted destination, and a subscription filtered on a guessed
// subfolder of the rule must learn nothing from it. A subscription on the
// folder the note left still gets the end.
func TestWebhooks_PrefixFilterNeverProbesRestricted(t *testing.T) {
	e := newEnv(t)
	probe := &receiver{}
	e.route("probe.example.com", probe)
	e.rules.rules = []*folders.Rule{{ID: uuid.New(), Prefix: "RH/", PrefixFold: folders.Fold("RH/")}}
	uid := e.owner.ID
	fs := pg.NewFolderStore(e.pool)
	if _, _, err := fs.SaveRule(e.ctx, folders.RuleWrite{VaultID: e.vault.ID, Prefix: "RH/", Actor: uid, Rekey: true,
		ACL:   []folders.ACL{{SubjectKind: folders.SubjectUser, SubjectID: &uid, Level: folders.Write}},
		Audit: domain.AuditEntry{UserID: &uid, Action: folders.ActionRuleCreate, Payload: []byte(`{}`)}}); err != nil {
		t.Fatal(err)
	}
	e.create(webhooks.CreateInput{URL: "https://probe.example.com/hook", Filter: &webhooks.Filter{Prefix: "RH/Demissoes/"}})
	e.create(webhooks.CreateInput{Filter: &webhooks.Filter{Prefix: "Pub/"}})
	e.note(e.owner.ID, "plano", "Pub/plano.md")
	e.round()
	if _, err := fs.MoveFolder(e.ctx, e.vault.ID, uid, nil, []folders.NoteMove{{ID: "plano", From: "Pub/plano.md",
		To: "RH/Demissoes/plano.md", NewID: folders.OpaqueID()}}, nil); err != nil {
		t.Fatal(err)
	}
	e.round()
	if got := probe.deliveries(); len(got) != 0 {
		t.Fatalf("a prefix inside the rule matched the restricted destination: %s", got[0].body)
	}
	got := e.recv.deliveries()
	if len(got) != 2 || got[1].env["type"] != "note.deleted" {
		t.Fatalf("the Pub/ subscription did not get the end: %d deliveries", len(got))
	}
}

// Round 3 (2): one book cannot take the pool: subscriptions of two
// people on one book, each to its own hanging host, hold at most the
// book's share (2 of 8 workers; each person alone could hold 2), and a
// third person's book still delivers within seconds.
func TestWebhooks_OneBookCannotTakeThePool(t *testing.T) {
	e := newEnv(t)
	second := e.newOwner(t)
	var held []*receiver
	for i := 0; i < 4; i++ {
		r := &receiver{hold: make(chan struct{})}
		held = append(held, r)
		host := fmt.Sprintf("held%d.example.com", i)
		e.route(host, r)
		who := e.owner.ID
		if i%2 == 1 {
			who = second
		}
		if _, err := e.svc.Create(e.ctx, webhooks.Actor{UserID: who, StepUp: true}, e.vault.ID,
			webhooks.CreateInput{URL: "https://" + host + "/hook"}); err != nil {
			t.Fatal(err)
		}
	}
	other := e.bookOf(t, e.newOwner(t), "https://example.com/hook")
	for i := 0; i < 6; i++ {
		id := "p" + uuid.NewString()[:8]
		e.note(e.owner.ID, id, id+".md")
	}
	if _, err := e.svc.FanOut(e.ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := e.notes.Upsert(e.ctx, domain.Note{ID: "late", VaultID: other.ID, Path: "late.md", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, r := range held {
			close(r.hold)
		}
	})
	e.runLoop(t)
	start := time.Now()
	for len(e.recv.deliveries()) == 0 {
		if time.Since(start) > 4*time.Second {
			t.Fatalf("the other book waited %v behind one book's hanging hosts", time.Since(start))
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond) // let every claimable send start
	n := 0
	for _, r := range held {
		n += len(r.deliveries())
	}
	if n > 2 {
		t.Fatalf("one book has %d sends in flight, its cap is 2 of 8 workers", n)
	}
}

// Round 3 (3): a shutdown waits for the sends in flight up to its grace,
// then cuts them and gives their rows back at once (not after the 2 min
// lease).
func TestWebhooks_ShutdownReleasesLeases(t *testing.T) {
	e := newEnv(t)
	held := &receiver{hold: make(chan struct{})}
	e.route("held.example.com", held)
	c := e.create(webhooks.CreateInput{URL: "https://held.example.com/hook"})
	e.svc.SetShutdownGrace(300 * time.Millisecond)
	e.note(e.owner.ID, "a", "a.md")
	stop := e.runLoop(t)
	t.Cleanup(func() { close(held.hold) })
	start := time.Now()
	for len(held.deliveries()) == 0 {
		if time.Since(start) > 4*time.Second {
			t.Fatal("the send never started")
		}
		time.Sleep(20 * time.Millisecond)
	}
	start = time.Now()
	stop()
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("shutdown took %v", d)
	}
	var state string
	var leased bool
	if err := e.pool.QueryRow(e.ctx, `SELECT state, next_attempt_at > NOW() + interval '10 seconds' FROM webhook_deliveries
 WHERE subscription_id = $1`, c.Subscription.ID).Scan(&state, &leased); err != nil {
		t.Fatal(err)
	}
	if state != "pending" || leased {
		t.Fatalf("after shutdown the row is %s, still leased %v", state, leased)
	}
}

// Round 4: one person cannot take the pool either: an owner with four
// books, each sending to its own hanging host, holds at most a quarter of
// the workers (2 of 8), and another owner's book still delivers within
// seconds.
func TestWebhooks_OneOwnerCannotTakeThePool(t *testing.T) {
	e := newEnv(t)
	var held []*receiver
	for i := 0; i < 4; i++ {
		r := &receiver{hold: make(chan struct{})}
		held = append(held, r)
		host := fmt.Sprintf("own%d.example.com", i)
		e.route(host, r)
		book := e.otherBook(t, "https://"+host+"/hook")
		now := time.Now().UTC()
		for j := 0; j < 3; j++ {
			id := fmt.Sprintf("o%d-%d", i, j)
			if _, err := e.notes.Upsert(e.ctx, domain.Note{ID: id, VaultID: book.ID, Path: id + ".md", CreatedAt: now, UpdatedAt: now}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := e.svc.FanOut(e.ctx); err != nil {
		t.Fatal(err)
	}
	// another person's book
	theirs := e.bookOf(t, e.newOwner(t), "https://example.com/hook")
	now := time.Now().UTC()
	if _, err := e.notes.Upsert(e.ctx, domain.Note{ID: "late", VaultID: theirs.ID, Path: "late.md", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, r := range held {
			close(r.hold)
		}
	})
	e.runLoop(t)
	start := time.Now()
	for len(e.recv.deliveries()) == 0 {
		if time.Since(start) > 4*time.Second {
			t.Fatalf("the other owner waited %v behind one owner's hanging hosts", time.Since(start))
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond) // let every claimable send start
	n := 0
	for _, r := range held {
		n += len(r.deliveries())
	}
	if n > 2 {
		t.Fatalf("one owner has %d sends in flight, the cap is 2 of 8 workers", n)
	}
}
