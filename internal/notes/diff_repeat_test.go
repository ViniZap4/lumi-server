package notes

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

type repeatCase struct {
	f    *crdtFixture
	n    domain.Note
	base []byte
}

func newRepeatCase(t *testing.T) *repeatCase {
	t.Helper()
	f := newCRDTFixture(t)
	n, err := f.svc.Create(context.Background(), f.vault.ID, CreateInput{Title: "Repeat", Body: "hello world"})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := f.svc.GetSnapshot(context.Background(), f.vault.ID, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	return &repeatCase{f: f, n: n, base: snap.State}
}

func (c *repeatCase) send(text string, actor uuid.UUID) (SnapshotResult, error) {
	return c.f.svc.ApplyDiff(context.Background(), c.f.vault.ID, c.n.ID, DiffInput{Text: text, BaseState: c.base}, "tui", actor, "", "")
}

// stored is the text a server that starts now reads from the database.
func (c *repeatCase) stored(t *testing.T) string {
	t.Helper()
	doc, err := c.f.reg.LoadDoc(context.Background(), c.f.vault.ID, c.n.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer doc.Close()
	if pending, err := doc.HasPending(); err != nil || pending {
		t.Fatalf("pending %v, %v", pending, err)
	}
	text, err := doc.Text()
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func (c *repeatCase) want(t *testing.T, res SnapshotResult, err error, text string) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if res.Text != text {
		t.Errorf("answer %q, want %q", res.Text, text)
	}
	if got := c.stored(t); got != text {
		t.Errorf("stored %q, want %q", got, text)
	}
	if got := c.f.diskBody(t, c.n); got != text {
		t.Errorf("file %q, want %q", got, text)
	}
}

// The reply was lost and the client sends the request again.
func TestApplyDiff_RepeatAddsNothing(t *testing.T) {
	c := newRepeatCase(t)
	me := uuid.New()
	for range 3 {
		res, err := c.send("hello X world", me)
		c.want(t, res, err, "hello X world")
	}
}

func TestApplyDiff_RepeatAfterForeignEdit(t *testing.T) {
	c := newRepeatCase(t)
	me := uuid.New()
	if _, err := c.send("hello X world", me); err != nil {
		t.Fatal(err)
	}
	if _, err := c.f.hub.ApplyText(context.Background(), c.f.vault.ID, c.n.ID, "well, hello X world!", nil,
		wsync.ApplyOptions{Origin: "web", Mirror: wsync.MirrorNow}); err != nil {
		t.Fatal(err)
	}
	res, err := c.send("hello X world", me)
	c.want(t, res, err, "well, hello X world!")
}

// The change was committed and the file was not written: the repeat writes it.
// Also in a room that stayed open, and for a change that only deletes.
func TestApplyDiff_RepeatAfterFailedMirror(t *testing.T) {
	for _, open := range []bool{false, true} {
		for _, text := range []string{"hello X world", "hello"} {
			c := newRepeatCase(t)
			if open {
				sub := c.f.hub.NewSubscriber(uuid.New())
				room, err := c.f.hub.Join(context.Background(), c.f.vault.ID, c.n.ID, sub)
				if err != nil {
					t.Fatal(err)
				}
				defer c.f.hub.Leave(room, sub)
			}
			me := uuid.New()
			c.f.mirrorFails.Store(true)
			if _, err := c.send(text, me); err == nil {
				t.Fatal("the file cannot be written and the client was told nothing")
			}
			if got := c.f.diskBody(t, c.n); got != "hello world" {
				t.Fatalf("file %q", got)
			}
			c.f.mirrorFails.Store(false)
			res, err := c.send(text, me)
			c.want(t, res, err, text)
		}
	}
}

// The commit failed with the change already in the open document: the repeat
// may not answer "saved" before it is.
func TestApplyDiff_RepeatAfterFailedCommit(t *testing.T) {
	c := newRepeatCase(t)
	sub := c.f.hub.NewSubscriber(uuid.New())
	room, err := c.f.hub.Join(context.Background(), c.f.vault.ID, c.n.ID, sub)
	if err != nil {
		t.Fatal(err)
	}
	defer c.f.hub.Leave(room, sub)
	me := uuid.New()
	fail := func(err error) {
		c.f.yjs.mu.Lock()
		defer c.f.yjs.mu.Unlock()
		c.f.yjs.appendErr = err
	}
	fail(errors.New("database is away"))
	for range 2 {
		if _, err := c.send("hello X world", me); err == nil {
			t.Fatal("answered as saved")
		}
	}
	fail(nil)
	res, err := c.send("hello X world", me)
	c.want(t, res, err, "hello X world")
	expectBroadcast(t, sub)
}

// Other people, and other texts from the same base, are other edits.
func TestApplyDiff_OthersAreNoRepeat(t *testing.T) {
	c := newRepeatCase(t)
	me := uuid.New()
	if _, err := c.send("hello X world", me); err != nil {
		t.Fatal(err)
	}
	if res, err := c.send("hello X world", uuid.New()); err != nil || res.Text != "hello X X world" {
		t.Fatalf("another person: %q %v", res.Text, err)
	}
	res, err := c.send("hello world, bye", me)
	c.want(t, res, err, "hello X X world, bye")
}

// The same bytes for a note that started again are for a history it does not have.
func TestApplyDiff_RepeatAfterNewHistory(t *testing.T) {
	c := newRepeatCase(t)
	me := uuid.New()
	if _, err := c.send("hello X world", me); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.f.svc.Delete(ctx, c.f.vault.ID, c.n.ID, uuid.Nil, "", ""); err != nil {
		t.Fatal(err)
	}
	n, err := c.f.svc.Create(ctx, c.f.vault.ID, CreateInput{Title: "Repeat", Body: "hello world"})
	if err != nil {
		t.Fatal(err)
	}
	c.n = n
	if _, err := c.send("hello X world", me); !errors.Is(err, crdt.ErrBaseMismatch) {
		t.Fatalf("got %v", err)
	}
}

// A text that is the base's own changes nothing and writes nothing.
func TestApplyDiff_UnchangedTextIsNotCommitted(t *testing.T) {
	c := newRepeatCase(t)
	res, err := c.send("hello world", uuid.New())
	c.want(t, res, err, "hello world")
	if n, _, _ := c.f.yjs.CountUpdates(context.Background(), c.f.vault.ID, c.n.ID); n != 0 {
		t.Errorf("%d updates stored", n)
	}
}

// Two copies of one request at once (a client that gave up waiting too early).
func TestApplyDiff_RepeatAtTheSameTime(t *testing.T) {
	for range 20 {
		c := newRepeatCase(t)
		me := uuid.New()
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if res, err := c.send("hello X world", me); err != nil || res.Text != "hello X world" {
					t.Errorf("%q %v", res.Text, err)
				}
			}()
		}
		wg.Wait()
		if got := c.stored(t); got != "hello X world" {
			t.Fatalf("stored %q", got)
		}
		if got := c.f.diskBody(t, c.n); got != "hello X world" {
			t.Fatalf("file %q", got)
		}
	}
}
