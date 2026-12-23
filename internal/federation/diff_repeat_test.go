package federation

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

// A repeated /diff goes to the other servers of the book as well (its first
// run may have failed before it did). They have the edit: their text stays,
// they store nothing, and so they pass nothing on.
func TestRelay_RepeatedDiffChangesNothingAtThePeer(t *testing.T) {
	ctx := context.Background()
	v := uuid.New()
	home, peer, third := newRelaySide(t), newRelaySide(t), newRelaySide(t)
	home.seedNote(t, v, "a", "a.md", "A", "hello world")
	hubs := map[*relaySide]*wsync.Hub{} // as every server has: it drops what changes nothing
	for _, rs := range []*relaySide{home, peer, third} {
		hubs[rs] = wsync.NewHub(rs.registry)
		t.Cleanup(hubs[rs].Close)
		rs.links.deps.Rooms = hubs[rs]
	}
	linkSides := func(from, to *relaySide, fromURL, toURL string) {
		fc, tc := newPipePair()
		lctx, cancel := context.WithCancel(ctx)
		t.Cleanup(cancel)
		fs := from.links.NewSession(lctx, fc, v, toURL, "home")
		ts := to.links.NewSession(lctx, tc, v, fromURL, "follower")
		go func() { _ = fs.Run() }()
		go func() { _ = ts.Run() }()
	}
	linkSides(home, peer, "https://home.example", "https://peer.example")
	waitFor(t, "the note at the peer", func() bool { return hasNote(peer, v, "a") && peer.text(t, v, "a") == "hello world" })
	linkSides(peer, third, "https://peer.example", "https://third.example")
	waitFor(t, "the note at the third", func() bool { return hasNote(third, v, "a") && third.text(t, v, "a") == "hello world" })

	hub := hubs[home]
	var base []byte
	if err := hub.View(ctx, v, "a", func(d *crdt.Doc) (err error) { base, err = d.EncodeStateAsUpdate(); return err }); err != nil {
		t.Fatal(err)
	}
	send := func() {
		t.Helper()
		var res crdt.ThreeWayResult
		if err := hub.View(ctx, v, "a", func(d *crdt.Doc) (err error) {
			res, err = crdt.ThreeWayUpdateRepeatable("u", base, "hello X world", d)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := hub.ApplyUpdate(ctx, v, "a", res.Update, wsync.ApplyOptions{Origin: "tui", Recommit: true}); err != nil {
			t.Fatal(err)
		}
	}
	rows := func(rs *relaySide) int {
		rs.repo.mu.Lock()
		defer rs.repo.mu.Unlock()
		return len(rs.repo.updates[snKey(v, "a")])
	}
	send()
	for name, rs := range map[string]*relaySide{"peer": peer, "third": third} {
		waitFor(t, "the edit at the "+name, func() bool { return rs.text(t, v, "a") == "hello X world" })
	}
	atPeer, atThird, atHome := rows(peer), rows(third), rows(home)
	send()
	if rows(home) != atHome+1 {
		t.Fatalf("home did not commit the repeat again: %d, then %d rows", atHome, rows(home))
	}
	// Behind the repeat on the same links.
	if _, err := hub.ApplyText(ctx, v, "a", "hello X world!", nil, wsync.ApplyOptions{Origin: "web"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a later edit at the third", func() bool { return third.text(t, v, "a") == "hello X world!" })
	time.Sleep(50 * time.Millisecond)
	if p, q := rows(peer), rows(third); p != atPeer+1 || q != atThird+1 {
		t.Errorf("the repeat was stored: peer %d to %d, third %d to %d", atPeer, p, atThird, q)
	}
	if got := peer.text(t, v, "a"); got != "hello X world!" {
		t.Errorf("peer has %q", got)
	}
}
