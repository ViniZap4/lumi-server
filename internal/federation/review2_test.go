package federation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// Findings of the second E6 review, pinned.

// N1: A holds RH/Sec.md through eng@A and is away while home removes
// A's row. On reconnect A's document no longer names RH/, so A would
// stop enforcing it: home hides the stale copy when A names it.
func TestFed_OfflineACLRemovalHidesStaleCopy(t *testing.T) {
	vaultID := uuid.New()
	home, a := newRelaySide(t), newRelaySide(t)
	e6 := &e6Home{}
	e6.set(folders.ACL{SubjectKind: folders.SubjectRemoteGroup, SubjectRef: "eng@" + peerA, Level: folders.Read})
	e6.install(home, "RH/")
	var hidden sync.Map
	a.links.deps.Hide = func(ctx context.Context, v uuid.UUID, id string) error {
		hidden.Store(id, true)
		return a.links.deps.Delete(ctx, v, id)
	}
	home.seedNote(t, vaultID, "pub", "pub.md", "Pub", "PUBLIC-BODY")
	home.seedNote(t, vaultID, "nsec", "RH/Sec.md", "Sec", "SECRET-BODY")
	_, stop := liveLinkTo(t, home, a, vaultID, peerA)
	waitFor(t, "on A", func() bool { _, ok := a.mirror.get(vaultID, "nsec"); return ok })
	stop()
	time.Sleep(100 * time.Millisecond)
	e6.set() // removed while A is away: no session to push to
	_, stop2 := liveLinkTo(t, home, a, vaultID, peerA)
	defer stop2()
	waitFor(t, "stale copy hidden on reconnect", func() bool { return !hasNote(a, vaultID, "nsec") })
	if _, ok := hidden.Load("nsec"); !ok {
		t.Fatal("stale copy dropped without a hide")
	}
	if !hasNote(a, vaultID, "pub") {
		t.Fatal("public note lost")
	}
}

// rulesBox is a follower's folder rules as its service would compile
// them from home's document, with the service's held folders (held.go):
// a folder the document drops stays enforced until the link releases it.
type rulesBox struct {
	mu    sync.Mutex
	rules []*folders.Rule
	held  []*folders.Rule
}

func (b *rulesBox) install(side *relaySide, vaultID uuid.UUID) {
	side.links.deps.FolderRules = func(context.Context, uuid.UUID) ([]*folders.Rule, error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		return append(append([]*folders.Rule{}, b.rules...), b.held...), nil
	}
	side.links.deps.ControlApply = func(_ context.Context, v uuid.UUID, _ string, state, _ []byte) (int64, error) {
		var doc ControlState
		if err := json.Unmarshal(state, &doc); err != nil {
			return 0, err
		}
		b.mu.Lock()
		next := compileFolders(v, &doc)
		in := map[string]bool{}
		for _, r := range next {
			in[r.PrefixFold] = true
		}
		var held []*folders.Rule
		seen := map[string]bool{}
		for _, r := range append(append([]*folders.Rule{}, b.held...), b.rules...) {
			if !in[r.PrefixFold] && !seen[r.PrefixFold] {
				seen[r.PrefixFold] = true
				held = append(held, r)
			}
		}
		b.rules, b.held = next, held
		b.mu.Unlock()
		return doc.Seq, nil
	}
	side.links.deps.HeldFolders = func(context.Context, uuid.UUID) []*folders.Rule {
		b.mu.Lock()
		defer b.mu.Unlock()
		return append([]*folders.Rule{}, b.held...)
	}
	side.links.deps.ReleaseHeld = func(_ context.Context, _ uuid.UUID, folds []string) {
		drop := map[string]bool{}
		for _, k := range folds {
			drop[k] = true
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		var keep []*folders.Rule
		for _, r := range b.held {
			if !drop[r.PrefixFold] {
				keep = append(keep, r)
			}
		}
		b.held = keep
	}
}

// heldCount is how many folders the box still holds.
func (b *rulesBox) heldCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.held)
}

// N1 (follower side): a folder that leaves home's document is no longer
// enforced here, so held notes under it are hidden, except those home
// itself lists on this link (a declassified folder: now public).
func TestFed_FollowerHidesUnderVanishedFolder(t *testing.T) {
	vaultID := uuid.New()
	f := newRelaySide(t)
	f.seedNote(t, vaultID, "stale", "RH/Sec.md", "Sec", "SECRET")
	f.seedNote(t, vaultID, "listed", "RH/Now-public.md", "Now", "NOW-PUBLIC")
	f.seedNote(t, vaultID, "pub", "pub.md", "Pub", "PUBLIC")
	var hidden sync.Map
	f.links.deps.Hide = func(ctx context.Context, v uuid.UUID, id string) error {
		hidden.Store(id, true)
		return f.links.deps.Delete(ctx, v, id)
	}
	homeConn, followerConn := newPipePair()
	_ = homeConn
	s := f.links.NewSessionWith(context.Background(), followerConn, vaultID, "https://home.example", "follower", SessionOptions{PeerProto: RelayProtoVersion})
	s.markHomeHeld("listed")
	before := []*folders.Rule{{Prefix: "RH/", PrefixFold: "rh/"}, {Prefix: "Keep/", PrefixFold: "keep/"}}
	after := []*folders.Rule{{Prefix: "Keep/", PrefixFold: "keep/"}}
	s.hideVanished(before, after)
	if _, ok := hidden.Load("stale"); !ok || hasNote(f, vaultID, "stale") {
		t.Fatal("held note under a vanished folder kept")
	}
	if hasNote(f, vaultID, "listed") == false || hasNote(f, vaultID, "pub") == false {
		t.Fatal("a note home listed, or a public one, was hidden")
	}
}

// End to end: home declassifies RH/ (deletes the rule); the follower
// keeps the now-public note home lists, never hides it.
func TestFed_DeclassifiedFolderKeptOnFollower(t *testing.T) {
	vaultID := uuid.New()
	home, a := newRelaySide(t), newRelaySide(t)
	e6 := &e6Home{}
	e6.set(folders.ACL{SubjectKind: folders.SubjectRemoteGroup, SubjectRef: "eng@" + peerA, Level: folders.Read})
	e6.install(home, "RH/")
	// The rule is switched off later through a flag, not by replacing
	// the dependency while the first link's goroutines may still read it.
	var declassified atomic.Bool
	rules := home.links.deps.FolderRules
	home.links.deps.FolderRules = func(ctx context.Context, v uuid.UUID) ([]*folders.Rule, error) {
		if declassified.Load() {
			return nil, nil
		}
		return rules(ctx, v)
	}
	box := &rulesBox{}
	box.install(a, vaultID)
	home.seedNote(t, vaultID, "nsec", "RH/Sec.md", "Sec", "SECRET-BODY")
	_, stop := liveLinkTo(t, home, a, vaultID, peerA)
	waitFor(t, "on A", func() bool { _, ok := a.mirror.get(vaultID, "nsec"); return ok })
	box.mu.Lock()
	if len(box.rules) != 1 {
		box.mu.Unlock()
		t.Fatal("A did not apply home's folder")
	}
	box.mu.Unlock()
	stop()
	time.Sleep(100 * time.Millisecond)
	// Declassify: the rule goes at home.
	declassified.Store(true)
	_, stop2 := liveLinkTo(t, home, a, vaultID, peerA)
	defer stop2()
	time.Sleep(500 * time.Millisecond)
	if !hasNote(a, vaultID, "nsec") {
		t.Fatal("a declassified (now public) note was hidden on the follower")
	}
}

type flakyNotes struct {
	NoteMetaRepo
	fail atomic.Bool
}

func (f *flakyNotes) ListForVault(ctx context.Context, v uuid.UUID, limit, offset int) ([]domain.Note, error) {
	if f.fail.Load() {
		return nil, errors.New("db down")
	}
	return f.NoteMetaRepo.ListForVault(ctx, v, limit, offset)
}

// N1: a control push that cannot list the restricted notes closes the
// link instead of sending the new document without the hides.
func TestFed_ControlPushFailsClosed(t *testing.T) {
	vaultID := uuid.New()
	home, a := newRelaySide(t), newRelaySide(t)
	flaky := &flakyNotes{NoteMetaRepo: home.links.deps.Notes}
	home.links.deps.Notes = flaky
	e6 := &e6Home{}
	e6.set(folders.ACL{SubjectKind: folders.SubjectRemoteGroup, SubjectRef: "eng@" + peerA, Level: folders.Read})
	e6.install(home, "RH/")
	home.seedNote(t, vaultID, "nsec", "RH/Sec.md", "Sec", "SECRET-BODY")
	spy, stop := liveLinkTo(t, home, a, vaultID, peerA)
	defer stop()
	waitFor(t, "on A", func() bool { _, ok := a.mirror.get(vaultID, "nsec"); return ok })
	docs := spy.count(frameControlState)
	flaky.fail.Store(true)
	e6.set()
	home.links.PushControl(vaultID, nil, nil)
	waitFor(t, "link closed", func() bool { return len(home.links.sessionsFor(vaultID)) == 0 })
	if spy.count(frameControlState) != docs {
		t.Fatal("new document sent without hiding what the peer lost")
	}
}

// N2: forged notices naming a peer spend only the unverified budget; the
// peer's real rotation, signed by its pinned key, still lands.
func TestFed_ForgedRotationsCannotStarveSignedOne(t *testing.T) {
	ctx := context.Background()
	tf := newTrustFixture(t)
	tr := tf.approve(t, nil)
	h := NewHandlers(tf.svc, nil)
	h.rotateByIP = auth.NewRateLimiter(1000, time.Minute, time.Minute)
	app := fiber.New(fiber.Config{Immutable: true})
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
	for i := 0; i < 30; i++ {
		junk, junkPriv, _ := ed25519.GenerateKey(rand.Reader)
		_ = post(rotationNotice(junk, junkPriv, junkPriv, tf.clock.Unix()))
	}
	if h.rotateByURL.Allow(trustPeer) {
		t.Fatal("unverified notices were never limited")
	}
	np, npp, _ := ed25519.GenerateKey(rand.Reader)
	if code := post(rotationNotice(np, npp, tf.priv, tf.clock.Unix())); code != fiber.StatusNoContent {
		t.Fatalf("signed rotation answered %d after the junk", code)
	}
	if got, _ := tf.store.GetTrusted(ctx, tr.ID); string(got.PublicKey) != string(np) {
		t.Fatal("signed rotation not applied")
	}
}

type flakyRotateClient struct {
	*fakeHome
	calls atomic.Int32
	fails int32
}

func (f *flakyRotateClient) AnnounceRotation(context.Context, string, RotationNotice) error {
	if f.calls.Add(1) <= f.fails {
		return fmt.Errorf("%w: peer answered 429", errRotateRetry)
	}
	return nil
}

// N2: rotations are push-only; a peer that answers 429 (or is down) gets
// the notice again later.
func TestFed_RotationAnnounceRetried(t *testing.T) {
	tf := newTrustFixture(t)
	defer func(a int, s func(context.Context, time.Duration) error) { rotateAttempts, rotateSleep = a, s }(rotateAttempts, rotateSleep)
	rotateAttempts = 4
	rotateSleep = func(context.Context, time.Duration) error { return nil }
	c := &flakyRotateClient{fakeHome: &fakeHome{}, fails: 2}
	tf.svc.client = c
	if err := tf.svc.announceRotation(context.Background(), trustPeer, RotationNotice{}); err != nil || c.calls.Load() != 3 {
		t.Fatalf("err %v after %d calls", err, c.calls.Load())
	}
	c2 := &flakyRotateClient{fakeHome: &fakeHome{}, fails: 99}
	tf.svc.client = c2
	if err := tf.svc.announceRotation(context.Background(), trustPeer, RotationNotice{}); !errors.Is(err, errRotateRetry) || c2.calls.Load() != 4 {
		t.Fatalf("gave up with %v after %d calls", err, c2.calls.Load())
	}
}
