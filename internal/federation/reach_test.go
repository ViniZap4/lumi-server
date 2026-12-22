package federation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// §14.5: a peer that loses a note while somebody is sending it must not end
// up with it. A sender reads the database several times before it queues; the
// loss is put, whole, inside each of those reads in turn (the read still
// answers what was true before), so no gap between a check and the queue is
// left out.

const (
	lateText = "WRITTEN-AFTER-THE-LOSS"
	reachID  = "nsec"
)

// reachFix is home's end of one link, without a writer: the queue is read in
// the order the peer would get it.
type reachFix struct {
	t     *testing.T
	home  *relaySide
	vault uuid.UUID
	acl   *e6Home
	log   *changeLog
	s     *Session

	mu    sync.Mutex
	fm    []byte
	at    int // the read the loss happens in, 0 = none
	reads int
	lose  func(*reachFix)

	onList       func() // after the notes were listed
	gets, failAt int    // the note read that fails, 0 = none
}

var errBroken = errors.New("connection lost")

// read answers like fn, with the loss happening right after it was read.
func hooked[T any](f *reachFix, fn func() T) T {
	out := fn()
	f.mu.Lock()
	var lose func(*reachFix)
	if f.at > 0 && f.lose != nil {
		if !f.s.reach.mu.TryLock() {
			f.t.Error("a database read under reach.mu")
		} else {
			f.s.reach.mu.Unlock()
		}
		// The opening reads its document under pushMu: a push waits there.
		if f.s.pushMu.TryLock() {
			f.s.pushMu.Unlock()
			if f.reads++; f.reads == f.at {
				lose, f.lose = f.lose, nil
			}
		}
	}
	f.mu.Unlock()
	if lose != nil {
		lose(f)
	}
	return out
}

type hookedNotes struct {
	*memNoteRepo
	f *reachFix
}

func (h hookedNotes) Get(ctx context.Context, v uuid.UUID, id string) (domain.Note, error) {
	type res struct {
		n   domain.Note
		err error
	}
	h.f.mu.Lock()
	h.f.gets++
	broken := h.f.gets == h.f.failAt
	h.f.mu.Unlock()
	if broken {
		return domain.Note{}, errBroken
	}
	r := hooked(h.f, func() res { n, err := h.memNoteRepo.Get(ctx, v, id); return res{n, err} })
	return r.n, r.err
}

func (h hookedNotes) ListForVault(ctx context.Context, v uuid.UUID, limit, offset int) ([]domain.Note, error) {
	out, err := h.memNoteRepo.ListForVault(ctx, v, limit, offset)
	if h.f.onList != nil {
		h.f.onList()
	}
	return out, err
}

func newReachFix(t *testing.T, path string, o SessionOptions) *reachFix {
	t.Helper()
	home := newRelaySide(t)
	f := &reachFix{t: t, home: home, vault: uuid.New(), acl: &e6Home{}, fm: []byte(`{"publish":true}`)}
	f.entitle(true)
	f.acl.install(home, "RH/")
	rules := home.links.deps.FolderRules
	home.links.deps.FolderRules = func(ctx context.Context, v uuid.UUID) ([]*folders.Rule, error) {
		return hooked(f, func() []*folders.Rule { r, _ := rules(ctx, v); return r }), nil
	}
	home.links.deps.Notes = hookedNotes{home.notes, f}
	home.links.deps.Frontmatter = func(context.Context, uuid.UUID, string) ([]byte, error) {
		return hooked(f, func() []byte { f.mu.Lock(); defer f.mu.Unlock(); return f.fm }), nil
	}
	f.log = newChangeLog(home.notes)
	home.links.deps.Changes = f.log.changes
	home.seedNote(t, f.vault, reachID, path, "Sec", "SECRET-BODY")
	f.log.touch(reachID)
	conn, _ := newPipePair()
	o.PeerProto = RelayProtoVersion
	f.s = home.links.NewSessionWith(context.Background(), conn, f.vault, peerA, "home", o)
	f.s.loadCaps()
	f.s.reach.gap = func() { hooked(f, func() bool { return true }) }
	home.links.add(f.s)
	return f
}

func (f *reachFix) entitle(on bool) {
	if on {
		f.acl.set(folders.ACL{SubjectKind: folders.SubjectRemoteGroup, SubjectRef: "eng@" + peerA, Level: folders.Read})
		return
	}
	f.acl.set()
}

func (f *reachFix) late() {
	f.mu.Lock()
	f.fm = []byte(`{"tag":"` + lateText + `"}`)
	f.mu.Unlock()
	f.home.localEdit(f.t, f.vault, reachID, lateText)
}

func (f *reachFix) movedTo(path string) {
	n, err := f.home.notes.Get(context.Background(), f.vault, reachID)
	if err != nil {
		f.t.Fatal(err)
	}
	n.Path = path
	_ = f.home.notes.Upsert(context.Background(), n)
}

// peer plays the queue: whether the peer holds the note at the end, whether
// it was sent anything of it, and what was sent after it was last taken back.
func (f *reachFix) peer() (holds, sent bool, after []string, late bool) {
	f.t.Helper()
	select {
	case <-f.s.done:
		f.t.Fatal("the link was dropped")
	default:
	}
	for {
		var b []byte
		select {
		case b = <-f.s.sendCh:
		default:
			return holds, sent, after, late
		}
		late = late || bytes.Contains(b, []byte(lateText))
		fr, err := DecodeFrame(b)
		if err != nil {
			f.t.Fatal(err)
		}
		named := fr.NoteID == reachID || fr.Note.ID == reachID
		switch fr.Type {
		case frameNoteHide, frameNoteDelete:
			if named {
				holds, after = false, nil
			}
			continue
		case frameManifest:
			for _, m := range fr.Manifest {
				named = named || m.ID == reachID
			}
			holds = holds || named
		case frameNoteAnnounce:
			holds = holds || named
		}
		if named {
			sent = true
			after = append(after, frameKind(fr.Type))
		}
	}
}

func reachLosses() map[string]func(*reachFix) {
	return map[string]func(*reachFix){
		"control push": func(f *reachFix) {
			f.entitle(false)
			f.home.links.PushControl(f.vault, nil, nil)
			f.late()
		},
		// The document says less than the book's rules: it counts at once.
		"narrower document": func(f *reachFix) {
			doc := f.s.deps.ControlLink
			f.s.deps.ControlLink = func(ctx context.Context, v uuid.UUID, _ string, proto int) ([]byte, []byte, bool) {
				return doc(ctx, v, peerB, proto)
			}
			f.home.links.PushControl(f.vault, nil, nil)
		},
		"deleted": func(f *reachFix) {
			if err := f.home.links.deps.Delete(context.Background(), f.vault, reachID); err != nil {
				f.t.Fatal(err)
			}
			f.home.links.NoteDeleted(f.vault, reachID)
		},
	}
}

// everyRead runs send once with no loss, and then once per read it makes.
func everyRead(t *testing.T, build func(*testing.T) *reachFix, send func(*reachFix), lose func(*reachFix)) {
	t.Helper()
	f := build(t)
	send(f)
	if _, sent, _, _ := f.peer(); !sent {
		t.Fatal("the control sent nothing")
	}
	for at := 1; ; at++ {
		if at > 200 {
			t.Fatal("no end to the reads")
		}
		f := build(t)
		f.at, f.lose = at, lose
		done := make(chan struct{})
		go func() { defer close(done); send(f) }()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatalf("stuck with the loss in read %d", at)
		}
		f.mu.Lock()
		lost := f.lose == nil
		f.mu.Unlock()
		if !lost {
			if at == 1 {
				t.Fatal("the sender reads nothing")
			}
			return
		}
		if holds, _, after, late := f.peer(); holds || late {
			t.Errorf("loss in read %d: the peer keeps the note=%v, text written after=%v, sent after the loss: %v", at, holds, late, after)
		} else if len(after) > 0 {
			t.Errorf("loss in read %d: sent after the loss: %v", at, after)
		}
	}
}

func TestFed_NothingOfANoteAfterItsLoss(t *testing.T) {
	emptySV := []byte{0}
	replica := func(t *testing.T) *reachFix {
		f := newReachFix(t, "RH/Sec.md", SessionOptions{})
		f.s.primeFolders()
		f.peer()
		return f
	}
	mirror := func(t *testing.T) *reachFix {
		f := newReachFix(t, "RH/Sec.md", SessionOptions{Mode: ModeMirror})
		f.s.primeFolders()
		f.peer()
		return f
	}
	senders := map[string]struct {
		build func(*testing.T) *reachFix
		send  func(*reachFix)
	}{
		"created":     {replica, func(f *reachFix) { f.home.links.NoteCreated(f.vault, reachID, "RH/Sec.md", "Sec") }},
		"moved":       {replica, func(f *reachFix) { f.home.links.NoteMoved(f.vault, reachID, "RH/Sec.md", "Sec") }},
		"frontmatter": {replica, func(f *reachFix) { f.home.links.NoteMetaChanged(f.vault, reachID) }},
		"edited": {replica, func(f *reachFix) {
			f.home.links.OnPersist(f.vault, reachID, []byte{0, 0}, "web")
		}},
		"given back": {replica, func(f *reachFix) { f.s.reannounce(reachID) }},
		"sent whole": {replica, func(f *reachFix) { f.s.sendWhole(reachID) }},
		"asked for":  {replica, func(f *reachFix) { _ = f.s.handleStep1(reachID, emptySV) }},
		"asking":     {replica, func(f *reachFix) { f.s.sendStep1(reachID) }},
		"asked for by a mirror": {mirror, func(f *reachFix) {
			_ = f.s.handleStep1(reachID, emptySV)
		}},
		"opening": {func(t *testing.T) *reachFix { return newReachFix(t, "RH/Sec.md", SessionOptions{}) },
			func(f *reachFix) { _ = f.s.sendOpening() }},
		"mirror opening": {func(t *testing.T) *reachFix { return newReachFix(t, "RH/Sec.md", SessionOptions{Mode: ModeMirror}) },
			func(f *reachFix) { _ = f.s.sendOpening() }},
		"mirror resume": {mirror, func(f *reachFix) { _ = f.s.sendOpeningFrom(1) }},
	}
	for lossName, lose := range reachLosses() {
		for name, s := range senders {
			t.Run(name+"/"+lossName, func(t *testing.T) { everyRead(t, s.build, s.send, lose) })
		}
	}
}

// A note that moves under a folder the peer may not read, while it is sent
// from its old path.
func TestFed_NothingOfANoteAfterItMovesAway(t *testing.T) {
	build := func(t *testing.T) *reachFix {
		f := newReachFix(t, "pub.md", SessionOptions{})
		f.entitle(false)
		f.s.primeFolders()
		f.peer()
		return f
	}
	lose := func(f *reachFix) {
		f.movedTo("RH/pub.md")
		f.home.links.NoteMoved(f.vault, reachID, "RH/pub.md", "Sec")
		f.late()
	}
	for name, send := range map[string]func(*reachFix){
		"created":     func(f *reachFix) { f.home.links.NoteCreated(f.vault, reachID, "pub.md", "Sec") },
		"moved":       func(f *reachFix) { f.home.links.NoteMoved(f.vault, reachID, "pub.md", "Sec") },
		"frontmatter": func(f *reachFix) { f.home.links.NoteMetaChanged(f.vault, reachID) },
		"edited":      func(f *reachFix) { f.home.links.OnPersist(f.vault, reachID, []byte{0, 0}, "web") },
		"sent whole":  func(f *reachFix) { f.s.sendWhole(reachID) },
		"asked for":   func(f *reachFix) { _ = f.s.handleStep1(reachID, []byte{0}) },
		"opening":     func(f *reachFix) { _ = f.s.sendOpening() },
	} {
		t.Run(name, func(t *testing.T) { everyRead(t, build, send, lose) })
	}
}

// A publish mirror is a public page: a note that leaves its scope while it is
// evaluated must not stay published, nor go on being updated.
func TestPublish_NothingOfANoteAfterItLeaves(t *testing.T) {
	build := func(t *testing.T) *reachFix {
		return newReachFix(t, "blog/a.md", SessionOptions{Mode: ModeMirror, Publish: &PublishPolicy{Allowed: true, Scope: "folder:blog"}})
	}
	held := func(t *testing.T) *reachFix {
		f := build(t)
		f.home.links.NoteCreated(f.vault, reachID, "blog/a.md", "Sec")
		if holds, _, _, _ := f.peer(); !holds {
			t.Fatal("not published")
		}
		return f
	}
	move := func(path string) func(*reachFix) {
		return func(f *reachFix) {
			f.movedTo(path)
			f.home.links.NoteMoved(f.vault, reachID, path, "Sec")
			f.late()
		}
	}
	losses := map[string]func(*reachFix){
		"out of scope":      move("other/a.md"),
		"into a restricted": move("RH/a.md"),
		"deleted":           reachLosses()["deleted"],
		// The rule comes to the note, whose id is opaque and stays: no delete
		// of an old id takes it down.
		"rule + PushControl": func(f *reachFix) {
			f.acl.install(f.home, "blog/")
			f.home.links.PushControl(f.vault, nil, nil)
			f.late()
		},
	}
	for lossName, lose := range losses {
		check := func(f *reachFix) {
			if f.s.isPublished(reachID) {
				f.t.Error("still in the mirror's set")
			}
		}
		lose := func(f *reachFix) { lose(f); check(f) }
		for name, s := range map[string]struct {
			build func(*testing.T) *reachFix
			send  func(*reachFix)
		}{
			"enters":    {build, func(f *reachFix) { f.home.links.NoteCreated(f.vault, reachID, "blog/a.md", "Sec") }},
			"evaluated": {build, func(f *reachFix) { f.home.links.NoteMetaChanged(f.vault, reachID) }},
			"moved":     {held, func(f *reachFix) { f.home.links.NoteMoved(f.vault, reachID, "blog/a.md", "Sec") }},
			"edited":    {held, func(f *reachFix) { f.home.links.OnPersist(f.vault, reachID, []byte{0, 0}, "web") }},
			"asked for": {held, func(f *reachFix) { _ = f.s.handleStep1(reachID, []byte{0}) }},
			"opening":   {build, func(f *reachFix) { _ = f.s.sendOpening() }},
		} {
			t.Run(name+"/"+lossName, func(t *testing.T) { everyRead(t, s.build, s.send, lose) })
		}
	}
}

// The loss is stored, and its hide comes only after the sender is done: what
// was written since is not sent, even if the note's old text was.
func TestFed_NothingWrittenAfterAStoredLoss(t *testing.T) {
	type sender = func(*reachFix)
	senders := map[string]sender{
		"created":     func(f *reachFix) { f.home.links.NoteCreated(f.vault, reachID, "blog/a.md", "Sec") },
		"moved":       func(f *reachFix) { f.home.links.NoteMoved(f.vault, reachID, "blog/a.md", "Sec") },
		"frontmatter": func(f *reachFix) { f.home.links.NoteMetaChanged(f.vault, reachID) },
		"asked for":   func(f *reachFix) { _ = f.s.handleStep1(reachID, []byte{0}) },
		"opening":     func(f *reachFix) { _ = f.s.sendOpening() },
	}
	for kind, o := range map[string]SessionOptions{
		"replica": {},
		"publish": {Mode: ModeMirror, Publish: &PublishPolicy{Allowed: true, Scope: "folder:blog"}},
	} {
		for name, send := range senders {
			t.Run(kind+"/"+name, func(t *testing.T) {
				for at := 1; ; at++ {
					f := newReachFix(t, "blog/a.md", o)
					f.entitle(false)
					f.s.primeFolders()
					if o.Publish != nil && name != "opening" && name != "created" {
						f.home.links.NoteCreated(f.vault, reachID, "blog/a.md", "Sec")
					}
					f.peer()
					f.at, f.lose = at, func(f *reachFix) { f.movedTo("RH/a.md"); f.late() }
					send(f)
					if f.lose != nil {
						return
					}
					f.at = 0
					f.home.links.NoteMoved(f.vault, reachID, "RH/a.md", "Sec")
					if holds, _, _, late := f.peer(); holds || late {
						t.Errorf("stored in read %d: the peer keeps the note=%v, text written after=%v", at, holds, late)
					}
				}
			})
		}
	}
}

// A sender that decided before a push queues in the middle of it: after the
// hide, before the document.
func TestFed_SenderCrossesAPush(t *testing.T) {
	f := newReachFix(t, "RH/Sec.md", SessionOptions{})
	f.s.primeFolders()
	f.peer()
	hidden, sent, pushed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	gaps := 0
	f.s.reach.gap = func() {
		f.mu.Lock()
		gaps++
		n := gaps
		f.mu.Unlock()
		switch n {
		case 1: // the sender, decided
			f.entitle(false)
			go func() { defer close(pushed); f.home.links.PushControl(f.vault, nil, nil) }()
			<-hidden
		case 3: // the push, after its hide (2) and before its document
			close(hidden)
			<-sent
		}
	}
	f.s.sendWhole(reachID)
	close(sent)
	<-pushed
	if holds, _, after, _ := f.peer(); holds || len(after) > 0 {
		t.Fatalf("the peer keeps the note=%v, sent after the hide: %v", holds, after)
	}
}

// A sender that starts in the middle of a push already goes by the document
// the peer is about to get, although the book's rules still allow the note.
func TestFed_SenderStartsDuringAPush(t *testing.T) {
	f := newReachFix(t, "RH/Sec.md", SessionOptions{})
	f.s.primeFolders()
	f.peer()
	gaps := 0
	f.s.reach.gap = func() {
		if gaps++; gaps == 2 { // hidden, the document not queued yet
			f.s.sendWhole(reachID)
		}
	}
	reachLosses()["narrower document"](f)
	if holds, _, after, _ := f.peer(); holds || len(after) > 0 || gaps < 2 {
		t.Fatalf("the peer keeps the note=%v, sent after the hide: %v, %d gaps", holds, after, gaps)
	}
}

// An opening that lists in the middle of a push which narrows the document
// goes by the new one too: its manifest does not name again, after the hide,
// what the push took back.
func TestFed_OpeningListsDuringAPush(t *testing.T) {
	f := newReachFix(t, "RH/Sec.md", SessionOptions{})
	hidden, pushed := make(chan struct{}), make(chan struct{})
	var gaps, lists atomic.Int32
	f.s.reach.gap = func() {
		if gaps.Add(1) != 2 { // the push, after its hide and before its document
			return
		}
		queued := len(f.s.sendCh)
		close(hidden)
		for end := time.Now().Add(2 * time.Second); len(f.s.sendCh) == queued && time.Now().Before(end); {
			time.Sleep(time.Millisecond)
		}
	}
	f.onList = func() {
		if lists.Add(1) == 1 {
			go func() { defer close(pushed); reachLosses()["narrower document"](f) }()
			<-hidden
		}
	}
	if err := f.s.sendOpening(); err != nil {
		t.Fatal(err)
	}
	<-pushed
	if holds, _, after, _ := f.peer(); holds || len(after) > 0 {
		t.Fatalf("the peer keeps the note=%v, sent after the hide: %v", holds, after)
	}
}

// A push that read the link's ceiling before it was narrowed does not put it
// back.
func TestFed_OldCeilingDoesNotComeBack(t *testing.T) {
	f := newReachFix(t, "RH/Sec.md", SessionOptions{})
	var narrow atomic.Bool
	var reads atomic.Int32
	reading, goOn := make(chan struct{}), make(chan struct{})
	f.s.deps.PeerCaps = func(context.Context, uuid.UUID, string) domain.CapabilitySet {
		caps := domain.CapabilitySet{domain.CapNoteRead}
		if narrow.Load() {
			caps = domain.CapabilitySet{}
		}
		if reads.Add(1) == 1 {
			close(reading)
			<-goOn
		}
		return caps
	}
	var wg sync.WaitGroup
	wg.Go(func() { f.home.links.PushControl(f.vault, nil, nil) })
	<-reading
	narrow.Store(true)
	wg.Go(func() { f.home.links.RefreshCaps(f.vault, peerA) })
	time.Sleep(50 * time.Millisecond)
	close(goOn)
	wg.Wait()
	if len(f.s.currentCaps()) != 0 {
		t.Fatal("the old ceiling is back")
	}
}

// A push that gives the note back sends it.
func TestFed_PushGivesTheNoteBack(t *testing.T) {
	f := newReachFix(t, "RH/Sec.md", SessionOptions{})
	f.entitle(false)
	f.s.primeFolders()
	f.peer()
	f.entitle(true)
	f.home.links.PushControl(f.vault, nil, nil)
	if holds, _, _, _ := f.peer(); !holds {
		t.Fatal("the peer does not have it")
	}
}

// The other side: a peer that lost the note and has it again while it is
// sent ends up with it.
func TestFed_NoteGivenAgainArrives(t *testing.T) {
	for at := 1; at <= 16; at++ {
		f := newReachFix(t, "RH/Sec.md", SessionOptions{})
		f.s.primeFolders()
		f.peer()
		f.at, f.lose = at, func(f *reachFix) {
			f.entitle(false)
			f.home.links.PushControl(f.vault, nil, nil)
			f.entitle(true)
			f.home.links.PushControl(f.vault, nil, nil)
		}
		f.s.sendWhole(reachID)
		if holds, _, _, _ := f.peer(); !holds {
			t.Errorf("lost and given again in read %d: the peer does not have it", at)
		}
	}
}

// Senders, pushes, moves and the opening at the same time (-race), with a
// writer: the peer ends without the note, and nothing waits for ever.
func TestFed_ReachUnderLoad(t *testing.T) {
	for range 30 {
		f := newReachFix(t, "RH/Sec.md", SessionOptions{})
		var wg sync.WaitGroup
		for _, fn := range []func(){
			func() { _ = f.s.sendOpening() },
			func() { f.home.links.NoteCreated(f.vault, reachID, "RH/Sec.md", "Sec") },
			func() { f.home.links.NoteMoved(f.vault, reachID, "RH/Sec.md", "Sec") },
			func() { f.home.links.NoteMetaChanged(f.vault, reachID) },
			func() { f.home.links.OnPersist(f.vault, reachID, []byte{0, 0}, "web") },
			func() { _ = f.s.handleStep1(reachID, []byte{0}) },
			func() { f.home.links.PushControl(f.vault, nil, nil) },
			func() { f.entitle(false); f.home.links.PushControl(f.vault, nil, nil) },
		} {
			wg.Add(1)
			go func() { defer wg.Done(); fn() }()
		}
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Fatal("stuck")
		}
		if holds, _, after, _ := f.peer(); holds {
			t.Fatalf("the peer keeps the note; after its last loss: %v", after)
		}
	}
}

// A read that fails is not a note that is gone: the link closes, and the
// peer never ends up without the note, or with it deleted, on a live link.
func TestFed_FailedReadClosesTheLink(t *testing.T) {
	for kind, o := range map[string]SessionOptions{
		"replica": {},
		"mirror":  {Mode: ModeMirror},
		"publish": {Mode: ModeMirror, Publish: &PublishPolicy{Allowed: true, Scope: "folder:blog"}},
	} {
		for name, send := range map[string]func(*reachFix) error{
			"created":     func(f *reachFix) error { f.home.links.NoteCreated(f.vault, reachID, "blog/a.md", "Sec"); return nil },
			"moved":       func(f *reachFix) error { f.home.links.NoteMoved(f.vault, reachID, "blog/a.md", "Sec"); return nil },
			"frontmatter": func(f *reachFix) error { f.home.links.NoteMetaChanged(f.vault, reachID); return nil },
			"edited":      func(f *reachFix) error { f.home.links.OnPersist(f.vault, reachID, []byte{0, 0}, "web"); return nil },
			"opening":     func(f *reachFix) error { return f.s.sendOpening() },
			"listed": func(f *reachFix) error {
				f.s.offerWait(reachID, func() ([][]byte, error) { return f.s.listed(reachID) })
				return nil
			},
			"listed again": func(f *reachFix) error {
				_, err := f.s.relist([]NoteMeta{{ID: reachID}}, []string{reachID})
				return err
			},
			"taken back":        func(f *reachFix) error { f.s.loseUnlessCarried(reachID); return nil },
			"in a resume":       func(f *reachFix) error { f.s.loseWait(reachID); return nil },
			"named by the peer": func(f *reachFix) error { f.s.hideStale(NoteMeta{ID: reachID}); return nil },
		} {
			if kind == "publish" && (name == "listed" || name == "taken back" || name == "in a resume" || name == "named by the peer") {
				continue // not on a publish link
			}
			t.Run(kind+"/"+name, func(t *testing.T) {
				for at := 1; ; at++ {
					f := newReachFix(t, "blog/a.md", o)
					f.s.primeFolders()
					if o.Publish != nil && name != "created" && name != "opening" {
						f.s.setPublished(reachID, true)
					}
					f.gets, f.failAt = 0, at
					err := send(f)
					if f.gets < at {
						if at == 1 && kind != "publish" && name != "opening" {
							t.Fatal("it read no note")
						}
						return
					}
					if err == nil && !f.s.ended() && !(name == "created" && at == 1) {
						t.Errorf("read %d failed: the link goes on", at)
					}
				}
			})
		}
	}
}

// A note deleted while a push that hides it runs: the peer is told.
func TestFed_DeletedDuringAPush(t *testing.T) {
	for name, silent := range map[string]bool{"told by the delete": false, "the delete could not tell": true} {
		t.Run(name, func(t *testing.T) {
			f := newReachFix(t, "RH/Sec.md", SessionOptions{})
			f.s.primeFolders()
			f.peer()
			if silent {
				f.home.links.deps.TombstonePath = func(context.Context, uuid.UUID, string) (string, bool) { return "", false }
			}
			done := false
			f.s.reach.gap = func() {
				if !done { // the push is about to queue its hide
					done = true
					reachLosses()["deleted"](f)
				}
			}
			f.entitle(false)
			f.home.links.PushControl(f.vault, nil, nil)
			if !done || !tookBack(f) {
				t.Fatal("the peer keeps the note")
			}
		})
	}
}

// A note that keeps its id moves into a folder the peer does not read, and is
// deleted before its move was told.
func TestFed_MovedInAndDeleted(t *testing.T) {
	f := newReachFix(t, "a.md", SessionOptions{})
	f.entitle(false)
	f.s.primeFolders()
	f.movedTo("RH/a.md")
	reachLosses()["deleted"](f)
	f.home.links.NoteMoved(f.vault, reachID, "RH/a.md", "Sec")
	if !tookBack(f) {
		t.Fatal("the peer keeps the note")
	}
}

func tookBack(f *reachFix) bool {
	for {
		select {
		case b := <-f.s.sendCh:
			if fr, err := DecodeFrame(b); err == nil && fr.NoteID == reachID && (fr.Type == frameNoteHide || fr.Type == frameNoteDelete) {
				return true
			}
		default:
			return false
		}
	}
}

// A move event told late names the path of now, not one inside a folder the
// peer does not read.
func TestFed_LateMoveNamesNoRestrictedPath(t *testing.T) {
	f := newReachFix(t, "b.md", SessionOptions{})
	f.entitle(false)
	f.s.primeFolders()
	f.home.links.NoteMoved(f.vault, reachID, "RH/secret-name.md", "Sec")
	f.home.links.NoteCreated(f.vault, reachID, "RH/secret-name.md", "Sec")
	moved := false
	for len(f.s.sendCh) > 0 {
		b := <-f.s.sendCh
		if bytes.Contains(b, []byte("secret-name")) {
			t.Fatal("the restricted path crossed")
		}
		if fr, err := DecodeFrame(b); err == nil && fr.Type == frameNoteMove {
			moved = fr.Note.Path == "b.md"
		}
	}
	if !moved {
		t.Fatal("the move was not told")
	}
}

// A move is told even when the document cannot be loaded.
func TestFed_MoveWithoutADocument(t *testing.T) {
	f := newReachFix(t, "b.md", SessionOptions{})
	f.s.primeFolders()
	f.s.deps.Rooms = brokenRooms{}
	f.home.links.NoteMoved(f.vault, reachID, "b.md", "Sec")
	for len(f.s.sendCh) > 0 {
		if fr, err := DecodeFrame(<-f.s.sendCh); err == nil && fr.Type == frameNoteMove && fr.Note.Path == "b.md" {
			return
		}
	}
	t.Fatal("the move was not told")
}

type brokenRooms struct{ DocAuthority }

func (brokenRooms) View(context.Context, uuid.UUID, string, func(*crdt.Doc) error) error {
	return errBroken
}

// What a push gives is sent outside its lock: a loss right after it is told
// before the rest of the gain.
func TestFed_LossDoesNotWaitForAGain(t *testing.T) {
	f := newReachFix(t, "RH/Sec.md", SessionOptions{})
	for i := range 20 {
		f.home.seedNote(t, f.vault, fmt.Sprintf("n%d", i), fmt.Sprintf("RH/n%d.md", i), "N", "text")
	}
	f.entitle(false)
	f.s.primeFolders()
	f.peer()
	f.entitle(true)
	first, release, given := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var stopped atomic.Bool
	sent := func() bool { f.s.folderMu.Lock(); defer f.s.folderMu.Unlock(); return len(f.s.folders.sent) > 0 }
	f.s.reach.gap = func() {
		if sent() && stopped.CompareAndSwap(false, true) { // the document went: the first note of the gain
			close(first)
			<-release
		}
	}
	go func() { defer close(given); f.home.links.PushControl(f.vault, nil, nil) }()
	<-first
	f.entitle(false)
	lost := make(chan struct{})
	go func() { defer close(lost); f.home.links.PushControl(f.vault, nil, nil) }()
	select {
	case <-lost:
	case <-time.After(10 * time.Second):
		t.Error("the loss waits for the gain")
	}
	close(release)
	<-given
	<-lost
	if holds, _, after, _ := f.peer(); holds || len(after) > 0 {
		t.Fatalf("the peer keeps the note=%v, sent after the hide: %v", holds, after)
	}
}

// A note made after a push that gives its folder listed the notes, and before
// the push ends, still reaches the peer.
func TestFed_CreatedDuringAPush(t *testing.T) {
	f := newReachFix(t, "a.md", SessionOptions{})
	f.entitle(false)
	f.s.primeFolders()
	f.peer()
	f.entitle(true)
	f.onList = func() {
		f.onList = nil
		f.home.seedNote(t, f.vault, "late", "RH/late.md", "Late", "text")
		f.home.links.NoteCreated(f.vault, "late", "RH/late.md", "Late")
	}
	f.home.links.PushControl(f.vault, nil, nil)
	for len(f.s.sendCh) > 0 {
		if fr, err := DecodeFrame(<-f.s.sendCh); err == nil && fr.Type == frameNoteAnnounce && fr.Note.ID == "late" {
			return
		}
	}
	t.Fatal("the peer never gets the note")
}

// A link closed over a note says so once, with ids and a reason only.
func TestFed_ClosedLinkIsLoggedOnce(t *testing.T) {
	for name, send := range map[string]func(*reachFix){
		"failed read":    func(f *reachFix) { f.failAt = f.gets + 1; f.s.sendWhole(reachID) },
		"keeps changing": func(f *reachFix) { f.s.reach.gap = func() { f.s.touch(reachID) }; f.s.sendWhole(reachID) },
		"taken back":     func(f *reachFix) { f.failAt = f.gets + 1; f.s.loseUnlessCarried(reachID) },
		"opening":        func(f *reachFix) { f.failAt = f.gets + 1; f.s.loseWait(reachID) },
		"edit": func(f *reachFix) {
			f.failAt = f.gets + 1
			f.home.links.OnPersist(f.vault, reachID, []byte{0, 0}, "web")
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newReachFix(t, "RH/secret-name.md", SessionOptions{})
			f.s.primeFolders()
			var log bytes.Buffer
			f.s.deps.Log = zerolog.New(&log)
			send(f)
			if !f.s.ended() {
				t.Fatal("the link goes on")
			}
			send(f) // already closed
			out := log.String()
			if strings.Count(out, `"level":"warn"`) != 1 {
				t.Fatalf("log: %s", out)
			}
			for _, want := range []string{peerA, f.vault.String(), reachID, `"reason":`} {
				if !strings.Contains(out, want) {
					t.Errorf("no %q in %s", want, out)
				}
			}
			if strings.Contains(out, "secret-name") || strings.Contains(out, `"Sec"`) {
				t.Errorf("path or title in %s", out)
			}
		})
	}
}

// A full queue builds and signs no document over and over.
func TestFed_ControlWaitsForRoomBeforeItSigns(t *testing.T) {
	f := newReachFix(t, "a.md", SessionOptions{})
	for f.s.tryQueue([]byte{0}) {
	}
	var built atomic.Int32
	done := make(chan bool)
	go func() { done <- f.s.queueControl(func() []byte { built.Add(1); return []byte{1} }) }()
	time.Sleep(5 * roomPoll)
	if n := built.Load(); n != 0 {
		t.Errorf("built %d times with no room", n)
	}
	for len(f.s.sendCh) >= cap(f.s.sendCh)/2 {
		<-f.s.sendCh
	}
	if !<-done || built.Load() != 1 {
		t.Errorf("built %d times", built.Load())
	}
}

// The opening stops reading the book when its link ends.
func TestFed_OpeningEndsWithItsLink(t *testing.T) {
	f := newReachFix(t, "a.md", SessionOptions{})
	for i := range 50 {
		f.home.seedNote(t, f.vault, fmt.Sprintf("n%d", i), fmt.Sprintf("n%d.md", i), "N", "text")
	}
	f.onList = f.s.close
	f.gets = 0
	_ = f.s.sendOpening()
	if f.gets > 5 {
		t.Errorf("%d notes read for a link that ended", f.gets)
	}
}

// The hide of a control push does not name the id a rule just gave a note to
// a peer that was never told of it.
func TestFed_PushDoesNotNameANewID(t *testing.T) {
	r := newRetake(t)
	r.home.seedNote(t, r.vault, "pay", "RH/pay.md", "Pay", "text")
	kept := folders.OpaqueID() // had its id before, and the peer knows it
	r.home.seedNote(t, r.vault, kept, "RH/kept.md", "Kept", "text")
	s := r.link(peerA, SessionOptions{}, true)
	newID := r.rekey("pay")
	r.rule("RH/")
	r.home.links.NoteDeleted(r.vault, "pay")
	r.home.links.PushControl(r.vault, nil, nil)
	gone, all := named(t, s)
	if !gone["pay"] || !gone[kept] {
		t.Errorf("gone %v", gone)
	}
	if all[newID] {
		t.Error("the new id crossed")
	}
	// The rule goes and comes back: the peer had the note in between.
	was := r.rules
	r.rules = nil
	r.home.links.PushControl(r.vault, nil, nil)
	if _, all := named(t, s); !all[newID] {
		t.Fatal("the note is open and was not sent")
	}
	r.rules = was
	r.home.links.PushControl(r.vault, nil, nil)
	if gone, _ := named(t, s); !gone[newID] {
		t.Error("the peer keeps a note that was closed again")
	}
}
