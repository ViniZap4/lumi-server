package federation

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

// drain reads what is queued.
func drain(t *testing.T, s *Session) (out []Frame) {
	t.Helper()
	for {
		select {
		case b := <-s.sendCh:
			f, err := DecodeFrame(b)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, f)
		default:
			return out
		}
	}
}

// ends plays the frames about id at a peer that holds it: whether it has the
// note at the end, and whether its mark would be sent home as an erasure.
func ends(fs []Frame, id string) (holds, erasure bool) {
	holds = true
	for _, f := range fs {
		switch {
		case f.Type == frameNoteHide && f.NoteID == id:
			holds, erasure = false, false
		case f.Type == frameNoteDelete && f.NoteID == id && holds:
			holds, erasure = false, true
		case f.Type == frameNoteAnnounce && f.Note.ID == id:
			holds = true
		}
	}
	return holds, erasure
}

type failingNotes struct {
	NoteMetaRepo
	get func(id string) error
}

func (n failingNotes) Get(ctx context.Context, v uuid.UUID, id string) (domain.Note, error) {
	if err := n.get(id); err != nil {
		return domain.Note{}, err
	}
	return n.NoteMetaRepo.Get(ctx, v, id)
}

// The delete of a re-keyed id never ends the new note that took the id, at
// the peer or, through the peer's mark, at home.
func TestFed_DeleteNeverCrossesToANewNote(t *testing.T) {
	for _, when := range []string{"before the delete", "between the look and the delete", "never"} {
		t.Run(when, func(t *testing.T) {
			r := newRetake(t)
			r.home.seedEpoch(t, r.vault, "pay", "old", "e-1")
			s := r.link(peerA, SessionOptions{}, true)
			pub := r.link(peerB, SessionOptions{Mode: ModeMirror, Publish: &PublishPolicy{Allowed: true, Scope: PublishScopeAll}}, true)
			pub.setPublished("pay", true)
			r.rekey("pay")
			r.rule("RH/")
			create := func() {
				r.home.seedEpoch(t, r.vault, "pay", "new", "e-2")
				r.home.links.NoteCreated(r.vault, "pay", "pay.md", "Pay")
			}
			looks := 0
			repo := r.home.links.deps.Notes
			r.home.links.deps.Notes = failingNotes{repo, func(id string) error {
				if looks++; looks == 1 && when == "between the look and the delete" {
					defer create()
					return domain.ErrNotFound
				}
				return nil
			}}
			if when == "before the delete" {
				create()
			}
			r.home.links.NoteDeleted(r.vault, "pay")
			for name, l := range map[string]*Session{"replica": s, "public mirror": pub} {
				holds, erasure := ends(drain(t, l), "pay")
				if holds != (when != "never") {
					t.Errorf("%s holds the id: %v", name, holds)
				}
				if name == "replica" && erasure {
					t.Error("the replica would delete the new note at home")
				}
			}
		})
	}
}

// A read that fails closes the link; nothing is deleted by guess.
func TestFed_UnreadableNoteIsNotDeleted(t *testing.T) {
	r := newRetake(t)
	r.home.seedNote(t, r.vault, "pay", "pay.md", "Pay", "text")
	s := r.link(peerA, SessionOptions{}, true)
	r.home.links.deps.Notes = failingNotes{r.home.links.deps.Notes, func(string) error { return errors.New("db down") }}
	r.home.links.NoteDeleted(r.vault, "pay")
	if fs := drain(t, s); len(fs) != 0 {
		t.Errorf("sent %d frames", len(fs))
	}
	select {
	case <-s.done:
	default:
		t.Error("the link goes on")
	}
}

// A new note is never announced without its epoch: a read that fails closes the
// link, and the next opening names it.
func TestFed_NewNoteIsNotToldWithoutItsEpoch(t *testing.T) {
	for name, fail := range map[string]error{"failed read": errors.New("db down"), "deleted since": domain.ErrNotFound} {
		t.Run(name, func(t *testing.T) {
			r := newRetake(t)
			s := r.link(peerA, SessionOptions{}, true)
			r.home.seedEpoch(t, r.vault, "pay", "text", "e-1")
			r.home.links.deps.Notes = failingNotes{r.home.links.deps.Notes, func(string) error { return fail }}
			r.home.links.NoteCreated(r.vault, "pay", "pay.md", "pay")
			if fs := drain(t, s); len(fs) != 0 {
				t.Errorf("sent %d frames", len(fs))
			}
			if ended := s.ended(); ended == errors.Is(fail, domain.ErrNotFound) {
				t.Errorf("the link ended: %v", ended)
			}
		})
	}
}

// A public mirror that names the old id of a re-keyed note learns nothing of
// a note outside its scope.
func TestPublish_GoneNoteNamesNoOther(t *testing.T) {
	r := newRetake(t)
	r.home.links.deps.Frontmatter = func(context.Context, uuid.UUID, string) ([]byte, error) { return []byte(`{}`), nil }
	r.home.seedNote(t, r.vault, "salaries", "RH/salaries.md", "Salaries", "text")
	newID := r.rekey("salaries")
	pub := r.link(peerB, SessionOptions{Mode: ModeMirror, Publish: &PublishPolicy{Allowed: true, Scope: "flagged"}}, true)
	pub.hideStale(NoteMeta{ID: "salaries"}) // the rule is gone since
	for _, f := range drain(t, pub) {
		if f.NoteID == newID || f.Note.ID == newID || f.Type == frameNoteAnnounce {
			t.Errorf("sent %s of %s%s", frameKind(f.Type), f.NoteID, f.Note.ID)
		}
	}
}

// A listed peer whose push came before the delete of the old id still gets
// the note under its new one.
func TestFed_ListedPeerHasTheNewID(t *testing.T) {
	r := newRetake(t)
	r.home.seedNote(t, r.vault, "pay", "a.md", "Pay", "text")
	s := r.link(peerA, SessionOptions{}, true)
	newID := r.rekey("pay")
	r.home.links.NoteDeleted(r.vault, "pay")
	fs := drain(t, s)
	last := ""
	for _, f := range fs {
		if f.Type == frameNoteDelete || f.Type == frameNoteAnnounce {
			last = f.NoteID + f.Note.ID
		}
	}
	if last != newID {
		t.Errorf("the last word is about %q, not the new id", last)
	}
}

// countLists counts the statements that list the book.
type countLists struct {
	NoteMetaRepo
	calls int
}

func (e *countLists) ListForVault(ctx context.Context, v uuid.UUID, limit, offset int) ([]domain.Note, error) {
	e.calls++
	return e.NoteMetaRepo.ListForVault(ctx, v, limit, offset)
}

// The opening lists the book in one statement, and not at all when the rules
// cannot be read: a mirror deletes what is not listed.
func TestFed_OpeningListsAllOrCloses(t *testing.T) {
	for name, o := range map[string]SessionOptions{
		"replica": {},
		"mirror":  {Mode: ModeMirror},
		"publish": {Mode: ModeMirror, Publish: &PublishPolicy{Allowed: true, Scope: PublishScopeAll}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRetake(t)
			for i := range 1200 {
				r.home.seedNote(t, r.vault, fmt.Sprintf("n%d", i), fmt.Sprintf("n%d.md", i), "N", "x")
			}
			lists := &countLists{NoteMetaRepo: r.home.links.deps.Notes}
			r.home.links.deps.Notes = lists
			open := func() (*Session, *Frame, error) {
				s := r.link(peerA, o, false)
				done := make(chan error, 1)
				go func() { done <- s.sendOpeningFrom(7) }()
				var manifest *Frame
				for {
					select {
					case b := <-s.sendCh:
						if f, err := DecodeFrame(b); err == nil && f.Type == frameManifest {
							manifest = &f
						}
					case err := <-done:
						return s, manifest, err
					}
				}
			}
			if _, m, err := open(); err != nil || m == nil || len(m.Manifest) != 1200 || lists.calls != 1 {
				t.Fatalf("%v, %d lists", err, lists.calls)
			}
			for at := 1; at <= 3; at++ {
				n := 0
				r.home.links.deps.FolderRules = func(context.Context, uuid.UUID) ([]*folders.Rule, error) {
					if n++; n >= at {
						return nil, errors.New("db down")
					}
					return nil, nil
				}
				if _, m, err := open(); err == nil && (m == nil || len(m.Manifest) != 1200) {
					t.Errorf("lookup %d failed: a short list was sent", at)
				}
			}
		})
	}
}

// A slow mirror of a large book gets one whole opening, with its questions
// answered and people writing meanwhile.
func TestFed_SlowMirrorOpensOnce(t *testing.T) {
	const n = 3000
	r := newRetake(t)
	for i := range n {
		r.home.seedNote(t, r.vault, fmt.Sprintf("n%d", i), fmt.Sprintf("n%d.md", i), "N", "x")
	}
	r.rule("RH/")
	r.home.links.deps.Frontmatter = func(context.Context, uuid.UUID, string) ([]byte, error) { return []byte(`{"a":1}`), nil }
	r.home.links.deps.Head = func(context.Context, uuid.UUID) (int64, error) { return 9, nil }
	home, peer := newPipePair()
	home.out = make(chan []byte) // nothing is buffered on the way
	peer.in = home.out
	s := r.home.links.NewSessionWith(context.Background(), home, r.vault, peerA, "home", SessionOptions{Mode: ModeMirror, PeerProto: RelayProtoVersion})
	go func() { _ = s.Run() }()
	defer s.close()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			case <-time.After(10 * time.Millisecond):
				r.home.links.OnPersist(r.vault, "n1", []byte{0, 0}, "web")
			}
		}
	}()
	window := make(chan struct{}, backfillWindow)
	read, answers, head := 0, 0, false
	limit := time.After(60 * time.Second)
	for answers < n || !head {
		select {
		case b := <-peer.in:
			if read++; read%20 == 0 {
				time.Sleep(time.Millisecond)
			}
			f, err := DecodeFrame(b)
			if err != nil {
				t.Fatal(err)
			}
			switch f.Type {
			case frameManifest:
				go func() {
					for _, m := range f.Manifest {
						window <- struct{}{} // as a mirror asks
						if peer.WriteMessage(binaryMessage, EncodeNoteSync(m.ID, wsync.EncodeSyncStep1([]byte{0}))) != nil {
							return
						}
					}
				}()
			case frameNoteSync:
				if len(f.SV) > 0 {
					answers++
					<-window
				}
			case frameChangesEnd:
				head = true
			}
		case <-s.done:
			t.Fatalf("the link was dropped after %d answers", answers)
		case <-limit:
			t.Fatalf("stuck: %d answers, head %v", answers, head)
		}
	}
}

// What a peer sent before a revoke or a pause is not applied after it, though
// it was read already.
func TestFed_FramesAfterCloseAreNotApplied(t *testing.T) {
	r := newRetake(t)
	r.home.seedEpoch(t, r.vault, "pay", "text", "e-1")
	r.home.seedEpoch(t, r.vault, "rent", "text", "e-1")
	conn := &closingConn{frames: [][]byte{EncodeNoteDelete("rent"), EncodeNoteDelete("pay")}}
	s := r.home.links.NewSessionWith(context.Background(), conn, r.vault, peerA, "home", SessionOptions{PeerProto: RelayProtoVersion})
	conn.before = func() { r.home.links.ClosePeer(r.vault, peerA) }
	if err := s.Run(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.home.notes.Get(context.Background(), r.vault, "rent"); err == nil {
		t.Error("the frame of before the close was not applied")
	}
	if _, err := r.home.notes.Get(context.Background(), r.vault, "pay"); err != nil {
		t.Errorf("a frame was applied after the close: %v", err)
	}
}

// closingConn hands out its frames, the last one while the link is closed.
type closingConn struct {
	frames [][]byte
	before func()
}

func (c *closingConn) ReadMessage() (int, []byte, error) {
	if len(c.frames) == 0 {
		return 0, nil, io.EOF
	}
	f := c.frames[0]
	if c.frames = c.frames[1:]; len(c.frames) == 0 {
		c.before()
	}
	return binaryMessage, f, nil
}
func (c *closingConn) WriteMessage(int, []byte) error { return nil }
func (c *closingConn) Close() error                   { return nil }

// A replica of a book with more notes than the queue holds is asked for each,
// over a connection slower than home.
func TestFed_BigReplicaIsAskedForEveryNote(t *testing.T) {
	const n = 1500
	r := newRetake(t)
	for i := range n {
		r.home.seedNote(t, r.vault, fmt.Sprintf("n-%d", i), fmt.Sprintf("n-%d.md", i), "N", "x")
	}
	s := r.link(peerA, SessionOptions{}, false)
	asked := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		for b := range s.sendCh {
			if f, err := DecodeFrame(b); err == nil && f.Type == frameNoteSync {
				if asked++; asked == n {
					return
				}
			}
			if asked%64 == 0 {
				time.Sleep(time.Millisecond)
			}
		}
	}()
	if err := s.sendOpening(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-s.done:
		t.Fatal("the link was dropped")
	case <-time.After(20 * time.Second):
		t.Fatal("not every note was asked for")
	}
}

// Home hides a note from this server: the servers that have the book from
// here lose it too, and never send that back as an erasure.
func TestFed_HideReachesTheNextServer(t *testing.T) {
	opaque := folders.OpaqueID()
	for name, c := range map[string]struct {
		id   string
		rule bool
	}{"no rules here": {"pay", false}, "the rule came first": {"pay", true}, "opaque id": {opaque, false}} {
		t.Run(name, func(t *testing.T) {
			r := newRetake(t) // the server in the middle
			r.home.seedEpoch(t, r.vault, c.id, "text", "e-1")
			up, _ := newPipePair()
			from := r.home.links.NewSessionWith(context.Background(), up, r.vault, peerA, "follower", SessionOptions{PeerProto: RelayProtoVersion})
			r.home.links.add(from)
			if c.rule {
				r.rule("")
			}
			next := r.link("https://next.example", SessionOptions{}, true)
			pub := r.link(peerB, SessionOptions{Mode: ModeMirror, Publish: &PublishPolicy{Allowed: true, Scope: PublishScopeAll}}, true)
			pub.setPublished(c.id, true)
			if err := from.handleFrame(Frame{Type: frameNoteHide, NoteID: c.id}); err != nil {
				t.Fatal(err)
			}
			if holds, erasure := ends(drain(t, next), c.id); holds || erasure {
				t.Errorf("next server: holds %v, erasure %v", holds, erasure)
			}
			if holds, _ := ends(drain(t, pub), c.id); holds {
				t.Error("its public mirror keeps the note")
			}
			if fs := drain(t, from); len(fs) != 0 {
				t.Errorf("sent back to home: %v", fs)
			}
		})
	}
}

// A mirror that resumes while the first rule of the book arrives opens again.
func TestFed_RuleDuringAResume(t *testing.T) {
	r := newRetake(t)
	r.home.links.deps.Changes = func(context.Context, uuid.UUID, int64, int) (domain.NoteChanges, error) {
		r.rule("RH/")
		return domain.NoteChanges{}, nil
	}
	s := r.link(peerA, SessionOptions{Mode: ModeMirror}, false)
	if _, err := s.sendResumeChanges(1); !errors.Is(err, errRulesChanged) {
		t.Fatalf("got %v", err)
	}
}

// A mark that could not be read is not "not published": the opening ends. A
// frontmatter that is no YAML is.
func TestPublish_UnreadableMarkIsNotNo(t *testing.T) {
	for _, c := range []struct {
		err  error
		ends bool
	}{{errors.New("disk"), true}, {domain.ErrValidation, false}, {domain.ErrPathEscape, false}, {domain.ErrNotFound, false}} {
		r := newRetake(t)
		r.home.seedNote(t, r.vault, "pay", "pay.md", "Pay", "text")
		r.home.links.deps.Frontmatter = func(context.Context, uuid.UUID, string) ([]byte, error) { return nil, c.err }
		s := r.link(peerA, SessionOptions{Mode: ModeMirror, Publish: &PublishPolicy{Allowed: true, Scope: PublishScopeFlagged}}, false)
		if err := s.sendOpening(); (err != nil) != c.ends {
			t.Errorf("%v: opening ends with %v", c.err, err)
		}
	}
}

// A rule that re-keys a note while a link opens, at any read of the opening:
// the peer does not end up with the old id, nor is told of the new one.
func TestFed_RekeyedDuringTheOpening(t *testing.T) {
	for kind, o := range map[string]SessionOptions{
		"replica": {},
		"mirror":  {Mode: ModeMirror},
		"publish": {Mode: ModeMirror, Publish: &PublishPolicy{Allowed: true, Scope: PublishScopeAll}},
	} {
		t.Run(kind, func(t *testing.T) {
			for at := 1; at < 60; at++ {
				r := newRetake(t)
				r.home.seedNote(t, r.vault, "pay", "RH/pay.md", "Pay", "text")
				s := r.link(peerA, o, false)
				reads, newID := 0, ""
				read := func() {
					if reads++; reads == at {
						newID = r.rekey("pay")
						r.rule("RH/")
						r.home.links.NoteDeleted(r.vault, "pay")
						r.home.links.PushControl(r.vault, nil, nil)
					}
				}
				r.home.links.deps.FolderRules = func(context.Context, uuid.UUID) ([]*folders.Rule, error) {
					out := append([]*folders.Rule(nil), r.rules...)
					read()
					return out, nil
				}
				err := s.sendOpening()
				if err != nil && !errors.Is(err, errRulesChanged) {
					t.Fatalf("read %d: %v", at, err)
				}
				if reads < at {
					return
				}
				reopens := err != nil // and lists again, by the new rules
				holds := false
				for _, f := range drain(t, s) {
					if f.NoteID == newID || f.Note.ID == newID {
						t.Errorf("read %d: the new id crossed in %s", at, frameKind(f.Type))
					}
					switch f.Type {
					case frameManifest:
						for _, m := range f.Manifest {
							holds = holds || m.ID == "pay"
							if m.ID == newID {
								t.Errorf("read %d: the new id is listed", at)
							}
						}
					case frameNoteAnnounce:
						holds = holds || f.Note.ID == "pay"
					case frameNoteDelete, frameNoteHide:
						holds = holds && f.NoteID != "pay"
					}
				}
				if holds && !reopens {
					t.Errorf("read %d: the peer keeps the old id", at)
				}
			}
			t.Fatal("no end to the reads")
		})
	}
}
