package federation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/folders"
)

// Findings of the third E6 review (availability), pinned.

// declassifiable lets a test delete home's rule (and its folders) live.
func declassifiable(home *relaySide) *atomic.Bool {
	gone := &atomic.Bool{}
	fr, cl, cc := home.links.deps.FolderRules, home.links.deps.ControlLink, home.links.deps.ControlCurrent
	home.links.deps.FolderRules = func(ctx context.Context, v uuid.UUID) ([]*folders.Rule, error) {
		if gone.Load() {
			return nil, nil
		}
		return fr(ctx, v)
	}
	home.links.deps.ControlLink = func(ctx context.Context, v uuid.UUID, p string, proto int) ([]byte, []byte, bool) {
		if gone.Load() {
			return []byte(`{"seq":2}`), make([]byte, 64), true
		}
		return cl(ctx, v, p, proto)
	}
	home.links.deps.ControlCurrent = func(ctx context.Context, v uuid.UUID) ([]byte, []byte, bool) {
		if gone.Load() {
			return []byte(`{"seq":2}`), make([]byte, 64), true
		}
		return cc(ctx, v)
	}
	return gone
}

// Home declassifies RH/ live: the mirror keeps the now-public notes
// (home names them before the document that drops the folder).
func TestFed_MirrorDeclassifyKeepsNotes(t *testing.T) {
	vaultID := uuid.New()
	home, m := newRelaySide(t), newRelaySide(t)
	(&mirrorHooks{}).install(home, m)
	e6 := &e6Home{}
	e6.set(folders.ACL{SubjectKind: folders.SubjectRemoteGroup, SubjectRef: "eng@https://mirror.example", Level: folders.Read})
	e6.install(home, "RH/")
	gone := declassifiable(home)
	box := &rulesBox{}
	box.install(m, vaultID)
	home.seedNote(t, vaultID, "nsec", "RH/Sec.md", "Sec", "SECRET-BODY")
	mirrorLink(t, home, m, vaultID)
	waitFor(t, "on mirror", func() bool { _, ok := m.mirror.get(vaultID, "nsec"); return ok })
	waitFor(t, "mirror has folder", func() bool { box.mu.Lock(); defer box.mu.Unlock(); return len(box.rules) == 1 })
	gone.Store(true)
	home.links.PushControl(vaultID, nil, nil)
	waitFor(t, "mirror applied the new document", func() bool { box.mu.Lock(); defer box.mu.Unlock(); return len(box.rules) == 0 })
	time.Sleep(200 * time.Millisecond)
	if !hasNote(m, vaultID, "nsec") {
		t.Fatal("declassified (now public) note hidden on the mirror")
	}
}

// The follower's own note under RH/ (written this session, accepted by
// home) survives a live declassify.
func TestFed_ReplicaOwnNoteKeptOnDeclassify(t *testing.T) {
	vaultID := uuid.New()
	home, a := newRelaySide(t), newRelaySide(t)
	e6 := &e6Home{}
	e6.set(folders.ACL{SubjectKind: folders.SubjectRemoteGroup, SubjectRef: "eng@" + peerA, Level: folders.Write})
	e6.install(home, "RH/")
	gone := declassifiable(home)
	box := &rulesBox{}
	box.install(a, vaultID)
	home.seedNote(t, vaultID, "pub", "pub.md", "Pub", "P")
	_, stop := liveLinkTo(t, home, a, vaultID, peerA)
	defer stop()
	waitFor(t, "pub on A", func() bool { return hasNote(a, vaultID, "pub") })
	waitFor(t, "A has folder", func() bool { box.mu.Lock(); defer box.mu.Unlock(); return len(box.rules) == 1 })
	a.seedNote(t, vaultID, "mine", "RH/Mine.md", "Mine", "MINE-BODY")
	a.links.NoteCreated(vaultID, "mine", "RH/Mine.md", "Mine")
	waitFor(t, "mine on home", func() bool { return hasNote(home, vaultID, "mine") })
	gone.Store(true)
	home.links.PushControl(vaultID, nil, nil)
	waitFor(t, "A applied the new document", func() bool { box.mu.Lock(); defer box.mu.Unlock(); return len(box.rules) == 0 })
	time.Sleep(200 * time.Millisecond)
	if !hasNote(a, vaultID, "mine") {
		t.Fatal("follower's own (now public) note hidden")
	}
}

// When a vanished folder did make the follower hide something, it
// reopens the link with a full listing (a mirror forgets its resume
// point), so anything home can still name comes back.
func TestFed_HideUnderVanishedFolderReopensFull(t *testing.T) {
	vaultID := uuid.New()
	m := newRelaySide(t)
	m.seedNote(t, vaultID, "old", "RH/Old.md", "Old", "X")
	var reset atomic.Int64
	reset.Store(-1)
	m.links.deps.HomeSeqApplied = func(_ uuid.UUID, _ string, seq int64) { reset.Store(seq) }
	_, conn := newPipePair()
	s := m.links.NewSessionWith(context.Background(), conn, vaultID, "https://home.example", "follower",
		SessionOptions{Mode: ModeMirror, PeerProto: RelayProtoVersion})
	s.hideVanished([]*folders.Rule{{Prefix: "RH/", PrefixFold: "rh/"}}, nil)
	if hasNote(m, vaultID, "old") {
		t.Fatal("not hidden")
	}
	if reset.Load() != 0 {
		t.Fatal("mirror resume point not reset")
	}
	select {
	case <-s.done:
	case <-time.After(time.Second):
		t.Fatal("link not reopened")
	}
}

// Behind a proxy every caller is one address: unsigned junk must not
// spend the budget a peer's signed rotation needs.
func TestFed_ProxyFloodCannotStarveSignedRotation(t *testing.T) {
	tf := newTrustFixture(t)
	tf.approve(t, nil)
	app := fiber.New(fiber.Config{Immutable: true})
	h := NewHandlers(tf.svc, nil)
	h.RegisterPublic(app)
	post := func(n RotationNotice) int {
		b, _ := json.Marshal(n)
		req := httptest.NewRequest("POST", "/api/federation/rotate", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		res, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode
	}
	for i := 0; i < 40; i++ {
		junk, junkPriv, _ := ed25519.GenerateKey(rand.Reader)
		_ = post(rotationNotice(junk, junkPriv, junkPriv, tf.clock.Unix()))
	}
	if h.rotateByIP.Allow("0.0.0.0") {
		t.Fatal("junk never limited")
	}
	np, npp, _ := ed25519.GenerateKey(rand.Reader)
	if code := post(rotationNotice(np, npp, tf.priv, tf.clock.Unix())); code != fiber.StatusNoContent {
		t.Fatalf("signed rotation answered %d after the flood", code)
	}
}

type barrierClient struct {
	*fakeHome
	mu      sync.Mutex
	in      int
	all     chan struct{}
	want    int
	failFor string
}

func (b *barrierClient) AnnounceRotation(_ context.Context, peer string, _ RotationNotice) error {
	b.mu.Lock()
	b.in++
	if b.in == b.want {
		close(b.all)
	}
	b.mu.Unlock()
	select {
	case <-b.all:
	case <-time.After(2 * time.Second):
		return errors.New("announces ran one at a time")
	}
	if peer == b.failFor {
		return errors.New("peer refused")
	}
	return nil
}

// RotateKey announces to peers concurrently and reports each outcome.
func TestFed_RotateKeyAnnouncesConcurrently(t *testing.T) {
	tf := newTrustFixture(t)
	peers := []string{"https://p1.example", "https://p2.example", "https://p3.example"}
	tf.svc.client = &barrierClient{fakeHome: &fakeHome{}, all: make(chan struct{}), want: 3, failFor: peers[1]}
	res := tf.svc.announceAll(context.Background(), peers, RotationNotice{})
	if len(res) != 3 || res[0].Peer != peers[0] || res[0].Error != "" || res[2].Error != "" || res[1].Error != "peer refused" {
		t.Fatalf("results %+v", res)
	}
}

// A mirror that resumed (no manifest: it was never told which notes
// home lists) keeps the notes of a folder home declassifies live: home
// names them before the document that drops the folder.
func TestFed_ResumedMirrorDeclassifyKeepsNotes(t *testing.T) {
	vaultID := uuid.New()
	home, m := newRelaySide(t), newRelaySide(t)
	hooks := &mirrorHooks{}
	hooks.install(home, m)
	e6 := &e6Home{}
	e6.set(folders.ACL{SubjectKind: folders.SubjectRemoteGroup, SubjectRef: "eng@https://mirror.example", Level: folders.Read})
	e6.install(home, "RH/")
	gone := declassifiable(home)
	box := &rulesBox{}
	box.install(m, vaultID)
	log := newChangeLog(home.notes)
	home.links.deps.Changes = log.changes
	home.links.deps.Head = func(context.Context, uuid.UUID) (int64, error) { return log.headSeq(), nil }
	home.seedNote(t, vaultID, "nsec", "RH/Sec.md", "Sec", "SECRET-BODY")
	log.touch("nsec")
	stop, _, _ := mirrorLink(t, home, m, vaultID)
	waitFor(t, "on mirror", func() bool { _, ok := m.mirror.get(vaultID, "nsec"); return ok })
	waitFor(t, "head acked", func() bool { acked, _, _, _ := hooks.snapshot(); return acked == log.headSeq() })
	stop()
	stop2, _, _, _ := resumeLink(t, home, m, vaultID, log.headSeq(), nil)
	defer stop2()
	waitFor(t, "mirror has folder", func() bool { box.mu.Lock(); defer box.mu.Unlock(); return len(box.rules) == 1 })
	time.Sleep(100 * time.Millisecond)
	gone.Store(true)
	home.links.PushControl(vaultID, nil, nil)
	waitFor(t, "mirror applied the new document", func() bool { box.mu.Lock(); defer box.mu.Unlock(); return len(box.rules) == 0 })
	time.Sleep(200 * time.Millisecond)
	if !hasNote(m, vaultID, "nsec") {
		t.Fatal("declassified note hidden on a resumed mirror")
	}
}
