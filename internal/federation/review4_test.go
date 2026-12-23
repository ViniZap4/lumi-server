package federation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

// countingTrust counts every trust-store read.
type countingTrust struct {
	TrustStore
	calls *atomic.Int64
}

func (c countingTrust) ListTrusted(ctx context.Context) ([]domain.TrustedServer, error) {
	c.calls.Add(1)
	return c.TrustStore.ListTrusted(ctx)
}

func (c countingTrust) TrustByURL(ctx context.Context, url string) (domain.TrustedServer, error) {
	c.calls.Add(1)
	return c.TrustStore.TrustByURL(ctx, url)
}

func (c countingTrust) GetTrusted(ctx context.Context, id uuid.UUID) (domain.TrustedServer, error) {
	c.calls.Add(1)
	return c.TrustStore.GetTrusted(ctx, id)
}

// countingLinks counts every link listing.
type countingLinks struct {
	listingFedRepo
	calls *atomic.Int64
}

func (c countingLinks) ListAll(ctx context.Context) ([]domain.Federation, error) {
	c.calls.Add(1)
	return c.listingFedRepo.ListAll(ctx)
}

func (c countingLinks) ListByPeer(ctx context.Context, _ string) ([]domain.Federation, error) {
	c.calls.Add(1)
	return c.listingFedRepo.ListAll(ctx)
}

// countDB wires counting stores into a trust fixture.
func countDB(tf *trustFixture) *atomic.Int64 {
	n := &atomic.Int64{}
	tf.svc.federations = countingLinks{tf.links, n}
	tf.svc.SetTrust(countingTrust{tf.store, n}, tf.links)
	return n
}

func junkNotice(i int) RotationNotice {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	u := fmt.Sprintf("https://junk%d.example", i)
	m := RotateMessage(u, hex.EncodeToString(pub), 1)
	return RotationNotice{URL: u, NewKey: hex.EncodeToString(pub), NotBefore: 1,
		Sig: hex.EncodeToString(ed25519.Sign(priv, m))}
}

// §14.4 (round 4): notices naming URLs this server neither trusts nor
// links with cost no database lookup, grow no cache and charge no budget
// keyed by the junk URL; the peer's signed rotation still goes through.
func TestFed_RotateJunkURLsLeaveNoCacheGrowth(t *testing.T) {
	ctx := context.Background()
	tf := newTrustFixture(t)
	tf.approve(t, nil)
	db := countDB(tf)
	// Prime the index and the trusted peer's cache entry.
	if _, err := tf.svc.trustFor(ctx, trustPeer); err != nil {
		t.Fatal(err)
	}
	_ = tf.svc.ApplyRotationLimited(ctx, junkNotice(-1), nil)
	tf.svc.trust.mu.Lock()
	before := len(tf.svc.trust.cache)
	tf.svc.trust.mu.Unlock()
	db.Store(0)
	charged := 0
	for i := 0; i < 5000; i++ {
		err := tf.svc.ApplyRotationLimited(ctx, junkNotice(i), func(string) bool { charged++; return true })
		if err == nil {
			t.Fatalf("junk notice %d accepted", i)
		}
	}
	tf.svc.trust.mu.Lock()
	after := len(tf.svc.trust.cache)
	tf.svc.trust.mu.Unlock()
	if after > before {
		t.Fatalf("trust cache grew from %d to %d entries on junk URLs", before, after)
	}
	if n := db.Load(); n != 0 {
		t.Fatalf("%d database lookups for unknown URLs, want 0", n)
	}
	if charged != 0 {
		t.Fatalf("%d per-URL budget charges keyed by junk, want 0", charged)
	}
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	if err := tf.svc.ApplyRotationLimited(ctx, rotationNotice(newPub, newPriv, tf.priv, tf.clock.Unix()), nil); err != nil {
		t.Fatalf("signed rotation after the flood: %v", err)
	}
}

// Oversize bodies and hosts are refused before any database call.
func TestFed_RotateOversizeRefusedBeforeDB(t *testing.T) {
	tf := newTrustFixture(t)
	tf.approve(t, nil)
	db := countDB(tf)
	app := fiber.New(fiber.Config{Immutable: true})
	NewHandlers(tf.svc, nil).RegisterPublic(app)
	post := func(body string) int {
		req := httptest.NewRequest("POST", "/api/federation/rotate", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		res, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode
	}
	big := `{"url":"` + trustPeer + `","new_key":"` + strings.Repeat("ab", 4096) + `","sig":"00"}`
	if code := post(big); code != fiber.StatusRequestEntityTooLarge {
		t.Fatalf("oversize body: %d, want 413", code)
	}
	host := "https://" + strings.Repeat("a", 300) + ".example"
	if code := post(`{"url":"` + host + `","new_key":"00","sig":"00"}`); code != fiber.StatusForbidden {
		t.Fatalf("oversize host: %d, want 403", code)
	}
	if n := db.Load(); n != 0 {
		t.Fatalf("%d database calls for oversize requests, want 0", n)
	}
	if validateServerURL("https://"+strings.Repeat("a", 254)) == nil {
		t.Fatal("a 254-byte host passed")
	}
	if validateServerURL("https://"+strings.Repeat("a.", 1100)+"x") == nil {
		t.Fatal("a URL over 2048 bytes passed")
	}
	if validateServerURL("https://"+strings.Repeat("a", 253)) != nil {
		t.Fatal("a 253-byte host was refused")
	}
}

// The pre-auth bucket is charged before any work, signed or not.
func TestFed_RotatePreAuthBucket(t *testing.T) {
	tf := newTrustFixture(t)
	tf.approve(t, nil)
	db := countDB(tf)
	h := NewHandlers(tf.svc, nil)
	app := fiber.New(fiber.Config{Immutable: true})
	h.RegisterPublic(app)
	limited := 0
	for i := 0; i < 70; i++ {
		n := junkNotice(i)
		body := fmt.Sprintf(`{"url":%q,"new_key":%q,"sig":%q}`, n.URL, n.NewKey, n.Sig)
		req := httptest.NewRequest("POST", "/api/federation/rotate", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		res, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode == fiber.StatusTooManyRequests {
			limited++
		}
	}
	if limited != 10 {
		t.Fatalf("%d of 70 requests limited before any work, want 10", limited)
	}
	if n := db.Load(); n > 2 {
		t.Fatalf("%d database calls for 70 unknown-URL requests, want at most the index load", n)
	}
}

// A server with no trust and no link has no rotation endpoint to speak of.
func TestFed_RotateClosedWithoutPeers(t *testing.T) {
	tf := newTrustFixture(t)
	app := fiber.New(fiber.Config{Immutable: true})
	NewHandlers(tf.svc, nil).RegisterPublic(app)
	n := junkNotice(0)
	body := fmt.Sprintf(`{"url":%q,"new_key":%q,"sig":%q}`, n.URL, n.NewKey, n.Sig)
	req := httptest.NewRequest("POST", "/api/federation/rotate", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	res, err := app.Test(req, -1)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != fiber.StatusNotFound {
		t.Fatalf("rotate with no peers: %d, want 404", res.StatusCode)
	}
}

// ---- reconnect after a declassify (held folders, parked histories) ----

// twoFolderHome: home carries KEEP/ and RH/ to peerA; gone drops RH/
// (declassified) while KEEP/ stays, so the opening still sends the
// document before the manifest.
func twoFolderHome(home *relaySide) *atomic.Bool {
	gone := &atomic.Bool{}
	acl := []folders.ACL{{SubjectKind: folders.SubjectRemoteGroup, SubjectRef: "eng@" + peerA, Level: folders.Write}}
	rules := func() []*folders.Rule {
		out := []*folders.Rule{{Prefix: "KEEP/", PrefixFold: "keep/", ACL: acl}}
		if !gone.Load() {
			out = append(out, &folders.Rule{Prefix: "RH/", PrefixFold: "rh/", ACL: acl})
		}
		return out
	}
	home.links.deps.FolderRules = func(context.Context, uuid.UUID) ([]*folders.Rule, error) { return rules(), nil }
	doc := func() []byte {
		d := ControlState{Seq: 1}
		if gone.Load() {
			d.Seq = 2
		}
		for _, r := range rules() {
			d.Folders = append(d.Folders, ControlFolder{Prefix: r.Prefix, ACL: []ControlACL{{Kind: "group", Ref: "eng@" + peerA, Level: "write"}}})
		}
		b, _ := json.Marshal(d)
		return b
	}
	home.links.deps.ControlCurrent = func(context.Context, uuid.UUID) ([]byte, []byte, bool) { return doc(), make([]byte, 64), true }
	home.links.deps.ControlLink = func(context.Context, uuid.UUID, string, int) ([]byte, []byte, bool) {
		return doc(), make([]byte, 64), true
	}
	return gone
}

// memPark is an in-memory ParkStore.
type memPark struct {
	mu    sync.Mutex
	m     map[string]parkedEntry
	parks int // Park calls
}

type parkedEntry struct {
	epoch string
	state []byte
}

func (p *memPark) Park(_ context.Context, v uuid.UUID, id, epoch string, state []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[string]parkedEntry{}
	}
	p.parks++
	p.m[v.String()+id] = parkedEntry{epoch, append([]byte(nil), state...)}
	return nil
}

func (p *memPark) Unpark(_ context.Context, v uuid.UUID, id, epoch string) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.m[v.String()+id]
	if !ok || e.epoch != epoch {
		return nil, nil
	}
	delete(p.m, v.String()+id)
	return e.state, nil
}

func (p *memPark) DropParked(_ context.Context, v uuid.UUID, id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.m, v.String()+id)
	return nil
}

func (p *memPark) DropParkedVault(_ context.Context, v uuid.UUID) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k := range p.m {
		if strings.HasPrefix(k, v.String()) {
			delete(p.m, k)
		}
	}
	return nil
}

func (p *memPark) PurgeParked(context.Context, time.Time) (int64, error) { return 0, nil }

func (p *memPark) install(side *relaySide) {
	side.links.deps.Park = p.Park
	side.links.deps.Unpark = p.Unpark
	side.links.deps.DropParked = p.DropParked
}

func (p *memPark) has(v uuid.UUID, id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.m[v.String()+id]
	return ok
}

func (p *memPark) state(v uuid.UUID, id string) []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.m[v.String()+id].state
}

func (p *memPark) size() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.m)
}

// §14.5 (round 4): a replica edits a note under RH/ while offline; home
// declassifies RH/ meanwhile. On reconnect the document (still carrying
// KEEP/) arrives before the manifest: the follower holds RH/ until the
// manifest names the note, so the note and the offline edit survive and
// reach home.
func TestFed_ReconnectAfterDeclassifyKeepsOfflineEdits(t *testing.T) {
	vaultID := uuid.New()
	home, a := newRelaySide(t), newRelaySide(t)
	gone := twoFolderHome(home)
	box := &rulesBox{}
	box.install(a, vaultID)
	var hid atomic.Int64
	a.links.deps.Hide = func(ctx context.Context, v uuid.UUID, id string) error {
		hid.Add(1)
		return a.links.deps.Delete(ctx, v, id)
	}
	home.seedNote(t, vaultID, "sec", "RH/Sec.md", "Sec", "BASE")
	_, stop := liveLinkTo(t, home, a, vaultID, peerA)
	waitFor(t, "sec on A", func() bool { return hasNote(a, vaultID, "sec") && a.text(t, vaultID, "sec") == "BASE" })
	waitFor(t, "A has folders", func() bool { box.mu.Lock(); defer box.mu.Unlock(); return len(box.rules) == 2 })
	stop()
	time.Sleep(200 * time.Millisecond)
	a.localEdit(t, vaultID, "sec", "BASE OFFLINE-EDIT")
	gone.Store(true)
	_, stop2 := liveLinkTo(t, home, a, vaultID, peerA)
	defer stop2()
	waitFor(t, "offline edit on home", func() bool { return strings.Contains(home.text(t, vaultID, "sec"), "OFFLINE-EDIT") })
	if !hasNote(a, vaultID, "sec") || !strings.Contains(a.text(t, vaultID, "sec"), "OFFLINE-EDIT") {
		t.Fatal("the replica lost the note or its offline edit")
	}
	if hid.Load() != 0 {
		t.Fatalf("%d notes hidden on a reconnect after a declassify", hid.Load())
	}
	waitFor(t, "RH/ released", func() bool { return box.heldCount() == 0 })
}

// The hold keeps "hidden means hidden": until home's listing arrives the
// dropped folder stays enforced, and a note home does not list is hidden
// before the folder is released.
func TestFed_HeldFolderEnforcedUntilListing(t *testing.T) {
	vaultID := uuid.New()
	f := newRelaySide(t)
	box := &rulesBox{}
	box.install(f, vaultID)
	f.seedNote(t, vaultID, "stale", "RH/Stale.md", "Stale", "SECRET")
	f.seedNote(t, vaultID, "listed", "RH/Listed.md", "Listed", "NOW-PUBLIC")
	box.rules = compileFolders(vaultID, &ControlState{Folders: []ControlFolder{{Prefix: "RH/"}, {Prefix: "KEEP/"}}})
	_, conn := newPipePair()
	s := f.links.NewSessionWith(context.Background(), conn, vaultID, "https://home.example", "follower", SessionOptions{PeerProto: RelayProtoVersion})
	doc, _ := json.Marshal(ControlState{Seq: 2, Folders: []ControlFolder{{Prefix: "KEEP/"}}})
	if err := s.handleFrame(Frame{Type: frameControlState, Payload: doc, Sig: make([]byte, 64)}); err != nil {
		t.Fatal(err)
	}
	if !hasNote(f, vaultID, "stale") || !hasNote(f, vaultID, "listed") {
		t.Fatal("a note was hidden before home's listing")
	}
	if !folders.UnderAny(f.links.rules(vaultID), "RH/Stale.md") {
		t.Fatal("the dropped folder stopped being enforced before home's listing")
	}
	if err := s.handleFrame(Frame{Type: frameManifest, Proto: RelayProtoVersion, Manifest: []NoteMeta{{ID: "listed", Path: "RH/Listed.md", Title: "Listed"}}}); err != nil {
		t.Fatal(err)
	}
	if hasNote(f, vaultID, "stale") {
		t.Fatal("a note home no longer lists was kept")
	}
	if !hasNote(f, vaultID, "listed") {
		t.Fatal("a note home lists was hidden")
	}
	if box.heldCount() != 0 {
		t.Fatal("the folder stayed held after the listing settled it")
	}
}

// A hide never discards edits written here, and never keeps home's
// content: only the delta beyond what home is known to hold (its Step1
// vector and every update it sent) is parked. It comes back over home's
// re-sent state under the same epoch and goes home; a delete from home
// erases it (LGPD).
func TestFed_HiddenNoteEditsPendingNotLost(t *testing.T) {
	ctx := context.Background()
	vaultID := uuid.New()
	f := newRelaySide(t)
	park := &memPark{}
	park.install(f)
	if err := f.notes.Upsert(ctx, domain.Note{ID: "sec", VaultID: vaultID, Path: "RH/Sec.md", Title: "Sec",
		CreatedAt: time.Now(), UpdatedAt: time.Now(), CRDTEpoch: "e1"}); err != nil {
		t.Fatal(err)
	}
	// Home's content: the seed and a later update home relays.
	if err := f.registry.InitFromText(ctx, vaultID, "sec", "HOME-SECRET-BASE", uuid.Nil, "seed"); err != nil {
		t.Fatal(err)
	}
	doc, _ := f.registry.LoadDoc(ctx, vaultID, "sec")
	base, _ := doc.EncodeStateAsUpdate()
	baseSV, _ := doc.StateVectorV1()
	homeDoc, _ := crdt.LoadDoc(base)
	later, _ := homeDoc.ApplyTextDiff("HOME-SECRET-BASE HOME-LATER", "home")
	homeState, _ := homeDoc.EncodeStateAsUpdate()
	homeDoc.Close()
	doc.Close()
	_, conn := newPipePair()
	s := f.links.NewSessionWith(ctx, conn, vaultID, "https://home.example", "follower", SessionOptions{PeerProto: RelayProtoVersion})

	// With home's state unknown on this server nothing is parked.
	if delta, err := f.links.localDelta(ctx, vaultID, "sec", s.knownHomeSV("sec")); err != nil || delta != nil {
		t.Fatalf("delta with home's state unknown: %d bytes %v", len(delta), err)
	}
	if err := s.handleFrame(Frame{Type: frameNoteSync, NoteID: "sec", Payload: wsync.EncodeSyncStep1(baseSV)}); err != nil {
		t.Fatal(err)
	}
	if err := s.handleFrame(Frame{Type: frameNoteSync, NoteID: "sec", Payload: wsync.EncodeSyncUpdate(later)}); err != nil {
		t.Fatal(err)
	}
	f.localEdit(t, vaultID, "sec", "HOME-SECRET-BASE HOME-LATER LOCAL-EDIT")
	if err := s.handleFrame(Frame{Type: frameNoteHide, NoteID: "sec"}); err != nil {
		t.Fatal(err)
	}
	if hasNote(f, vaultID, "sec") {
		t.Fatal("not hidden")
	}
	parked := park.state(vaultID, "sec")
	if !bytes.Contains(parked, []byte("LOCAL-EDIT")) {
		t.Fatal("the edit written here was not parked")
	}
	if bytes.Contains(parked, []byte("HOME-SECRET")) || bytes.Contains(parked, []byte("HOME-LATER")) {
		t.Fatal("home's content was parked")
	}
	// Another epoch never merges.
	if err := s.handleFrame(Frame{Type: frameNoteAnnounce, Note: NoteMeta{ID: "sec", Path: "RH/Sec.md", Title: "Sec", Epoch: "e2"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.handleFrame(Frame{Type: frameNoteSync, NoteID: "sec", Payload: wsync.EncodeSyncStep2(homeState)}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.text(t, vaultID, "sec"), "LOCAL-EDIT") || !park.has(vaultID, "sec") {
		t.Fatal("a parked delta merged into another epoch")
	}
	_ = f.links.deps.Delete(ctx, vaultID, "sec")
	// Same epoch: the delta waits for home's state, then applies over it.
	if err := s.handleFrame(Frame{Type: frameNoteAnnounce, Note: NoteMeta{ID: "sec", Path: "RH/Sec.md", Title: "Sec", Epoch: "e1"}}); err != nil {
		t.Fatal(err)
	}
	if !park.has(vaultID, "sec") {
		t.Fatal("restored before home's state arrived")
	}
	if err := s.handleFrame(Frame{Type: frameNoteSync, NoteID: "sec", Payload: wsync.EncodeSyncStep2(homeState)}); err != nil {
		t.Fatal(err)
	}
	if got := f.text(t, vaultID, "sec"); got != "HOME-SECRET-BASE HOME-LATER LOCAL-EDIT" {
		t.Fatalf("restored note %q", got)
	}
	if park.has(vaultID, "sec") {
		t.Fatal("a restored delta stayed parked")
	}
	// Hidden again (home's Step1 known again), then erased by home:
	// nothing stays parked.
	hd, _ := crdt.LoadDoc(homeState)
	homeSV, _ := hd.StateVectorV1()
	hd.Close()
	if err := s.handleFrame(Frame{Type: frameNoteSync, NoteID: "sec", Payload: wsync.EncodeSyncStep1(homeSV)}); err != nil {
		t.Fatal(err)
	}
	if err := s.handleFrame(Frame{Type: frameNoteHide, NoteID: "sec"}); err != nil {
		t.Fatal(err)
	}
	if p := park.state(vaultID, "sec"); bytes.Contains(p, []byte("HOME-SECRET")) {
		t.Fatal("home's content was parked")
	}
	if !park.has(vaultID, "sec") {
		t.Fatal("the unsent edit was not parked again")
	}
	if err := s.handleFrame(Frame{Type: frameNoteDelete, NoteID: "sec"}); err != nil {
		t.Fatal(err)
	}
	if park.has(vaultID, "sec") {
		t.Fatal("home's delete left the parked delta")
	}
}

// A resumed mirror cannot settle a held folder (a resume names only what
// changed): it forgets its resume point and reopens for a full listing.
func TestFed_ResumedMirrorWithHeldFolderReopensFull(t *testing.T) {
	vaultID := uuid.New()
	m := newRelaySide(t)
	box := &rulesBox{}
	box.install(m, vaultID)
	m.seedNote(t, vaultID, "old", "RH/Old.md", "Old", "X")
	box.held = compileFolders(vaultID, &ControlState{Folders: []ControlFolder{{Prefix: "RH/"}}})
	var reset atomic.Int64
	reset.Store(-1)
	m.links.deps.HomeSeqApplied = func(_ uuid.UUID, _ string, seq int64) { reset.Store(seq) }
	_, conn := newPipePair()
	s := m.links.NewSessionWith(context.Background(), conn, vaultID, "https://home.example", "follower",
		SessionOptions{Mode: ModeMirror, PeerProto: RelayProtoVersion})
	if err := s.handleFrame(Frame{Type: frameChangesEnd, Seq: 9}); err != nil {
		t.Fatal(err)
	}
	if reset.Load() != 0 {
		t.Fatal("mirror resume point not reset")
	}
	if !hasNote(m, vaultID, "old") || box.heldCount() != 1 {
		t.Fatal("a resume settled a held folder")
	}
	select {
	case <-s.done:
	case <-time.After(time.Second):
		t.Fatal("link not reopened")
	}
}

// The service side: a folder the new document drops stays in the
// follower's rules (persisted with the document) until released.
func TestFed_ServiceHoldsVanishedFolders(t *testing.T) {
	ctx := context.Background()
	sf := newSeverFixture(t)
	vaultID := sf.fx.vault.ID
	b, _ := json.Marshal(ControlState{V: 1, VaultID: vaultID, Seq: 2})
	sig := ed25519.Sign(sf.homePriv, controlSigMessage(vaultID, b))
	if _, err := sf.fx.svc.ApplyControlState(ctx, vaultID, severHome, b, sig); err != nil {
		t.Fatal(err)
	}
	rules, ok, err := sf.fx.svc.FollowedRules(ctx, vaultID)
	if err != nil || !ok || !folders.UnderAny(rules, "RH/Sec.md") {
		t.Fatalf("dropped folder not held: ok=%v err=%v rules=%d", ok, err, len(rules))
	}
	held := sf.fx.svc.HeldFolders(ctx, vaultID)
	if len(held) != 1 || held[0].PrefixFold != "rh/" {
		t.Fatalf("held folders = %v", held)
	}
	sf.fx.svc.ReleaseHeld(ctx, vaultID, []string{"rh/"})
	rules, _, _ = sf.fx.svc.FollowedRules(ctx, vaultID)
	if folders.UnderAny(rules, "RH/Sec.md") {
		t.Fatal("released folder still enforced")
	}
}
