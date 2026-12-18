package federation

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/folders"
)

// Wave E5 until E6 (docs/SPEC-ENTERPRISE.md §14.5): no note under a
// restricted folder crosses any link, and home drops follower frames
// that touch one.

func withRules(rs *relaySide, prefixes ...string) {
	var rules []*folders.Rule
	for _, p := range prefixes {
		rules = append(rules, &folders.Rule{Prefix: p, PrefixFold: folders.Fold(p)})
	}
	rs.links.deps.FolderRules = func(context.Context, uuid.UUID) ([]*folders.Rule, error) { return rules, nil }
}

func liveLink(t *testing.T, home, follower *relaySide, vaultID uuid.UUID) (*spyConn, func()) {
	t.Helper()
	homeConn, followerConn := newPipePair()
	spy := &spyConn{pipeConn: homeConn}
	ctx, cancel := context.WithCancel(context.Background())
	hs := home.links.NewSession(ctx, spy, vaultID, "https://follower.example", "home")
	fs := follower.links.NewSession(ctx, followerConn, vaultID, "https://home.example", "follower")
	go func() { _ = hs.Run() }()
	go func() { _ = fs.Run() }()
	return spy, cancel
}

func TestFed_E5NoRestrictedOnAnyLink(t *testing.T) {
	vaultID := uuid.New()
	home, follower := newRelaySide(t), newRelaySide(t)
	withRules(home, "RH/")
	home.seedNote(t, vaultID, "pub", "pub.md", "Pub", "PUBLIC-BODY")
	home.seedNote(t, vaultID, "nsec", "RH/Sec.md", "Sec", "SECRET-BODY")
	spy, stop := liveLink(t, home, follower, vaultID)
	defer stop()
	waitFor(t, "public note on the follower", func() bool {
		text, ok := follower.mirror.get(vaultID, "pub")
		return ok && text == "PUBLIC-BODY"
	})
	// Everything that can happen to the restricted note at home.
	home.localEdit(t, vaultID, "nsec", "SECRET-BODY edited")
	home.links.NoteMetaChanged(vaultID, "nsec")
	home.seedNote(t, vaultID, "nsec2", "RH/Novo.md", "Novo", "NEW-SECRET")
	home.links.NoteCreated(vaultID, "nsec2", "RH/Novo.md", "Novo")
	// A public note moved into the folder leaves the follower.
	n, _ := home.notes.Get(context.Background(), vaultID, "pub")
	n.Path = "RH/pub.md"
	_ = home.notes.Upsert(context.Background(), n)
	home.links.NoteMoved(vaultID, "pub", "RH/pub.md", "Pub")
	waitFor(t, "moved-in note deleted on the follower", func() bool { return !hasNote(follower, vaultID, "pub") })
	time.Sleep(150 * time.Millisecond)
	for _, needle := range []string{"nsec", "SECRET", "RH/", "Novo"} {
		if spy.contains(needle) {
			t.Fatalf("%q crossed the link", needle)
		}
	}
	if hasNote(follower, vaultID, "nsec") || hasNote(follower, vaultID, "nsec2") {
		t.Fatal("restricted note reached the follower")
	}
}

func TestFed_FollowerWriteIntoRestrictedDropped(t *testing.T) {
	vaultID := uuid.New()
	home, follower := newRelaySide(t), newRelaySide(t)
	withRules(home, "RH/")
	home.seedNote(t, vaultID, "pub", "pub.md", "Pub", "PUBLIC-BODY")
	home.seedNote(t, vaultID, "nsec", "RH/Sec.md", "Sec", "SECRET-BODY")
	// The follower holds a note inside the folder and guesses the id.
	follower.seedNote(t, vaultID, "evil", "RH/evil.md", "Evil", "EVIL-BODY")
	follower.seedNote(t, vaultID, "nsec", "RH/Sec.md", "Sec", "OVERWRITE")
	_, stop := liveLink(t, home, follower, vaultID)
	defer stop()
	waitFor(t, "public note on the follower", func() bool { return hasNote(follower, vaultID, "pub") })
	follower.localEdit(t, vaultID, "nsec", "OVERWRITE again")
	// A follower move of a public note into the folder is dropped too.
	follower.links.NoteMoved(vaultID, "pub", "RH/pub.md", "Pub")
	// ...and a move of the restricted note out of it (declassify).
	follower.links.NoteMoved(vaultID, "nsec", "out.md", "Sec")
	follower.links.NoteDeleted(vaultID, "nsec")
	time.Sleep(300 * time.Millisecond)
	if hasNote(home, vaultID, "evil") {
		t.Fatal("follower created a note under RH/")
	}
	if got := home.text(t, vaultID, "nsec"); got != "SECRET-BODY" {
		t.Fatalf("follower wrote the restricted note: %q", got)
	}
	if n, err := home.notes.Get(context.Background(), vaultID, "nsec"); err != nil || n.Path != "RH/Sec.md" {
		t.Fatalf("follower moved the restricted note out: %+v %v", n, err)
	}
	if n, err := home.notes.Get(context.Background(), vaultID, "pub"); err != nil || n.Path != "pub.md" {
		t.Fatalf("follower moved a note into RH/: %+v %v", n, err)
	}
	denied := 0
	for _, a := range home.auditActions() {
		if a.payload["reason"] == "folder" {
			denied++
		}
	}
	if denied == 0 {
		t.Fatal("no peer_denied audit with reason folder")
	}
}

// §14.5: a publish link never carries a restricted note, even flagged
// publish: true and in scope.
func TestPublish_RestrictedNeverPublished(t *testing.T) {
	vaultID := uuid.New()
	home, mirror := newRelaySide(t), newRelaySide(t)
	(&mirrorHooks{}).install(home, mirror)
	withRules(home, "blog/rh/")
	home.seedNote(t, vaultID, "in", "blog/in.md", "in", "IN-BODY")
	home.seedNote(t, vaultID, "nsec", "blog/rh/sec.md", "sec", "SECRET-BODY")
	policy := &PublishPolicy{Allowed: true, Scope: "folder:blog"}
	_, spy, _, _ := resumeLink(t, home, mirror, vaultID, 0, policy)
	waitFor(t, "public note published", func() bool { return mirror.text(t, vaultID, "in") == "IN-BODY" })
	home.localEdit(t, vaultID, "nsec", "SECRET-BODY 2")
	home.links.NoteMetaChanged(vaultID, "nsec")
	n, _ := home.notes.Get(context.Background(), vaultID, "in")
	n.Path = "blog/rh/in.md"
	_ = home.notes.Upsert(context.Background(), n)
	home.links.NoteMoved(vaultID, "in", "blog/rh/in.md", "in")
	waitFor(t, "moved-in note unpublished", func() bool { return !hasNote(mirror, vaultID, "in") })
	time.Sleep(150 * time.Millisecond)
	if spy.contains("SECRET") || spy.contains("nsec") || spy.contains("blog/rh") || hasNote(mirror, vaultID, "nsec") {
		t.Fatal("restricted note crossed a publish link")
	}
}

// ---- E6: restricted folders on trusted links (§14.5) -----------------------------

const (
	peerA = "https://a.example"
	peerB = "https://b.example"
)

func liveLinkTo(t *testing.T, home, follower *relaySide, vaultID uuid.UUID, peer string) (*spyConn, func()) {
	t.Helper()
	homeConn, followerConn := newPipePair()
	spy := &spyConn{pipeConn: homeConn}
	ctx, cancel := context.WithCancel(context.Background())
	// As the relay manager dials: the follower advertises its protocol.
	hs := home.links.NewSessionWith(ctx, spy, vaultID, peer, "home", SessionOptions{PeerProto: RelayProtoVersion})
	fs := follower.links.NewSessionWith(ctx, followerConn, vaultID, "https://home.example", "follower", SessionOptions{PeerProto: RelayProtoVersion})
	go func() { _ = hs.Run() }()
	go func() { _ = fs.Run() }()
	return spy, cancel
}

// e6Home gives home a rule on prefix whose ACL is acl (mutable) and the
// per-link control documents the service would build from it.
type e6Home struct {
	mu  sync.Mutex
	acl []folders.ACL
}

func (e *e6Home) install(home *relaySide, prefix string) {
	rule := func() []*folders.Rule {
		e.mu.Lock()
		defer e.mu.Unlock()
		return []*folders.Rule{{Prefix: prefix, PrefixFold: folders.Fold(prefix), ACL: append([]folders.ACL(nil), e.acl...)}}
	}
	home.links.deps.FolderRules = func(context.Context, uuid.UUID) ([]*folders.Rule, error) { return rule(), nil }
	doc := func() ControlState {
		d := ControlState{Seq: 1}
		var acl []ControlACL
		for _, a := range rule()[0].ACL {
			if a.SubjectKind == folders.SubjectRemoteGroup {
				acl = append(acl, ControlACL{Kind: "group", Ref: a.SubjectRef, Level: a.Level.String()})
			}
		}
		if len(acl) > 0 {
			d.Folders = []ControlFolder{{Prefix: prefix, ACL: acl}}
		}
		return d
	}
	home.links.deps.ControlCurrent = func(context.Context, uuid.UUID) ([]byte, []byte, bool) {
		b, _ := json.Marshal(doc())
		return b, make([]byte, 64), true
	}
	home.links.deps.ControlLink = func(_ context.Context, _ uuid.UUID, peer string, proto int) ([]byte, []byte, bool) {
		d := doc()
		d.ForPeer(peer)
		if proto < 3 {
			d.Groups, d.Folders = nil, nil
		}
		b, _ := json.Marshal(d)
		return b, make([]byte, 64), true
	}
}

func (e *e6Home) set(acl ...folders.ACL) {
	e.mu.Lock()
	e.acl = acl
	e.mu.Unlock()
}

// T23/§14.5: a restricted note reaches only the peer whose subject is on
// the folder's ACL, read-only when the row says read; another trusted
// peer never sees a byte of it; losing the row hides it (hide frame, not
// an erasure that could travel back).
func TestFed_RestrictedNeverSentToUnentitledPeer(t *testing.T) {
	vaultID := uuid.New()
	home, a, b := newRelaySide(t), newRelaySide(t), newRelaySide(t)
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
	spyA, stopA := liveLinkTo(t, home, a, vaultID, peerA)
	defer stopA()
	spyB, stopB := liveLinkTo(t, home, b, vaultID, peerB)
	defer stopB()

	waitFor(t, "restricted note on the entitled peer", func() bool {
		text, ok := a.mirror.get(vaultID, "nsec")
		return ok && text == "SECRET-BODY"
	})
	waitFor(t, "public note on the other peer", func() bool { return hasNote(b, vaultID, "pub") })
	home.localEdit(t, vaultID, "nsec", "SECRET-BODY edited")
	home.links.NoteMetaChanged(vaultID, "nsec")
	waitFor(t, "edit reaches the entitled peer", func() bool {
		text, _ := a.mirror.get(vaultID, "nsec")
		return text == "SECRET-BODY edited"
	})
	// The opening sent A its folder before the note.
	if i, j := spyA.firstIndex(frameControlState), spyA.firstIndexContaining("nsec"); i < 0 || j < 0 || i > j {
		t.Fatalf("control document (%d) not before the first restricted frame (%d)", i, j)
	}
	// Read-only: A's write is dropped.
	a.localEdit(t, vaultID, "nsec", "A WROTE THIS")
	time.Sleep(200 * time.Millisecond)
	if got := home.text(t, vaultID, "nsec"); got != "SECRET-BODY edited" {
		t.Fatalf("read-only peer wrote the restricted note: %q", got)
	}
	// §14.6: the refusal is counted on A's link, under "folder".
	waitFor(t, "folder denial counted", func() bool {
		for _, h := range home.links.Health() {
			if h.PeerURL == peerA && h.Denied[DenyFolder] > 0 && h.FramesIn > 0 && h.FramesOut > 0 && h.Connected {
				return true
			}
		}
		return false
	})
	for _, needle := range []string{"nsec", "SECRET", "RH/", "eng@"} {
		if spyB.contains(needle) {
			t.Fatalf("%q crossed the link of the unentitled peer", needle)
		}
	}
	if hasNote(b, vaultID, "nsec") {
		t.Fatal("restricted note reached the unentitled peer")
	}

	// The row goes: A loses the note through a hide frame.
	e6.set()
	home.links.PushControl(vaultID, nil, nil)
	waitFor(t, "restricted note hidden on A", func() bool { return !hasNote(a, vaultID, "nsec") })
	if _, ok := hidden.Load("nsec"); !ok {
		t.Fatal("A dropped the note by a delete, not a hide")
	}
	// The hide precedes the document that no longer names A's group.
	hideAt, lastDoc := -1, -1
	for i, f := range spyA.decoded(t) {
		switch f.Type {
		case frameNoteHide:
			hideAt = i
		case frameControlState:
			lastDoc = i
		}
	}
	if hideAt < 0 || lastDoc < hideAt {
		t.Fatalf("hide at %d, new document at %d: the hide must come first", hideAt, lastDoc)
	}
	if spyB.contains("nsec") {
		t.Fatal("B saw the hide of a note it never had")
	}
}

func (s *spyConn) firstIndex(typ uint64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, b := range s.frames {
		if f, err := DecodeFrame(b); err == nil && f.Type == typ {
			return i
		}
	}
	return -1
}

func (s *spyConn) firstIndexContaining(needle string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, b := range s.frames {
		if bytes.Contains(b, []byte(needle)) {
			return i
		}
	}
	return -1
}

// §14.5 / T23: a mirror resuming from its home seq (§A7.2) gets the
// change log, not the manifest. A restricted note changed while the
// mirror was away must not reach it there either: no announce, no
// frontmatter, no path or title; at most a delete of a copy it may hold.
func TestFed_MirrorResumeNeverAnnouncesRestricted(t *testing.T) {
	vaultID := uuid.New()
	home, mirror := newRelaySide(t), newRelaySide(t)
	hooks := &mirrorHooks{}
	hooks.install(home, mirror)
	withRules(home, "RH/")
	log := newChangeLog(home.notes)
	home.links.deps.Changes = log.changes
	home.links.deps.Head = func(context.Context, uuid.UUID) (int64, error) { return log.headSeq(), nil }
	home.seedEpoch(t, vaultID, "pub", "PUBLIC-BODY", "e-pub")
	log.touch("pub")
	stop, _, _ := mirrorLink(t, home, mirror, vaultID)
	waitFor(t, "initial backfill", func() bool { acked, _, _, _ := hooks.snapshot(); return acked == 1 })
	stop()

	// While the mirror is away: a restricted note is created, and a
	// public one is moved into the folder.
	home.seedNote(t, vaultID, "nsec", "RH/Salarios.md", "Salarios", "SECRET-BODY")
	log.touch("nsec")
	n, _ := home.notes.Get(context.Background(), vaultID, "pub")
	n.Path, n.Title = "RH/Demitidos.md", "Demitidos"
	_ = home.notes.Upsert(context.Background(), n)
	log.touch("pub")

	_, spy, _, _ := resumeLink(t, home, mirror, vaultID, 1, nil)
	waitFor(t, "resume delivered", func() bool { return spy.count(frameChangesEnd) >= 1 })
	time.Sleep(150 * time.Millisecond)
	for _, needle := range []string{"SECRET", "RH/", "Salarios", "Demitidos"} {
		if spy.contains(needle) {
			t.Fatalf("%q crossed the mirror link on resume", needle)
		}
	}
	// Only a delete may name a restricted note's (opaque) id.
	for _, f := range spy.decoded(t) {
		if f.Type != frameNoteDelete && (f.NoteID == "nsec" || f.Note.ID == "nsec") {
			t.Fatalf("restricted note in a %s frame", frameKind(f.Type))
		}
	}
	if hasNote(mirror, vaultID, "nsec") {
		t.Fatal("restricted note reached the mirror")
	}
	waitFor(t, "moved-in copy deleted on the mirror", func() bool { return !hasNote(mirror, vaultID, "pub") })
}

// §8.6/§8.7: deleting a restricted note at home tells no peer its id
// (none ever held it); a public note's delete still travels.
func TestFed_E5RestrictedDeleteNeverOnAnyLink(t *testing.T) {
	ctx := context.Background()
	vaultID := uuid.New()
	home, follower := newRelaySide(t), newRelaySide(t)
	withRules(home, "RH/")
	home.seedNote(t, vaultID, "pub", "pub.md", "Pub", "PUBLIC-BODY")
	home.seedNote(t, vaultID, "nsec", "RH/Sec.md", "Sec", "SECRET-BODY")
	spy, stop := liveLink(t, home, follower, vaultID)
	defer stop()
	waitFor(t, "public note on the follower", func() bool { return hasNote(follower, vaultID, "pub") })
	if err := home.links.deps.Delete(ctx, vaultID, "nsec"); err != nil {
		t.Fatal(err)
	}
	home.links.NoteDeleted(vaultID, "nsec")
	if err := home.links.deps.Delete(ctx, vaultID, "pub"); err != nil {
		t.Fatal(err)
	}
	home.links.NoteDeleted(vaultID, "pub")
	waitFor(t, "public delete on the follower", func() bool { return !hasNote(follower, vaultID, "pub") })
	if spy.contains("nsec") {
		t.Fatal("a restricted note's id crossed the link in a delete")
	}
}
