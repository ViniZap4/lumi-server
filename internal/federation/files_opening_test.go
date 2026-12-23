package federation

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// slowOpening is a link whose peer reads nothing, with the file opening
// waiting for room in the queue.
func slowOpening(t *testing.T, files int) (home *fileSide, acl *e6Home, s *Session, opened chan struct{}) {
	t.Helper()
	home = newFileSide(t, uuid.New(), testMax)
	acl = restrictedHome(home)
	body := ""
	for i := range files {
		name := fmt.Sprintf("open-%d.png", i)
		home.put("attachments/"+name, pngBytes(100, byte(i)))
		body += "![[" + name + "]] "
	}
	home.put("RH/lost.png", pngBytes(100, 200))
	home.note("open", "a.md", body)
	home.note("secret", "RH/Sec.md", "![[lost.png]]")
	conn, _ := newPipePair()
	fed := uuid.New()
	home.store.register(fed, home.vault, peerA)
	// The peer holds a file that is gone from the book.
	if err := home.store.UpsertFileLinks(context.Background(), []FileLink{{FederationID: fed, Direction: fileDirOut,
		Path: "attachments/back.png", Hash: sha256.Sum256([]byte("old")), Size: 3, State: fileStatePresent, UpdatedAt: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	s = home.links.NewSessionWith(context.Background(), conn, home.vault, peerA, "home", SessionOptions{PeerProto: RelayProtoVersion, FederationID: fed})
	home.links.add(s)
	t.Cleanup(s.close)
	s.loadCaps()
	s.primeFolders()
	for len(s.sendCh) < cap(s.sendCh)/2 {
		s.sendCh <- []byte{0}
	}
	s.fs.started = true
	opened = make(chan struct{})
	go func() { defer close(opened); s.fs.homeOpening() }()
	waitFor(t, "the set of the opening", func() bool { s.fs.mu.Lock(); defer s.fs.mu.Unlock(); return s.fs.opened })
	return home, acl, s, opened
}

// A peer that reads slowly holds up the list of files, and nothing that takes
// something back: pushes and a new ceiling count at once.
func TestFed_SlowFileOpeningHoldsNothingUp(t *testing.T) {
	home, acl, s, opened := slowOpening(t, 3)
	var narrow atomic.Bool
	s.deps.PeerCaps = func(context.Context, uuid.UUID, string) domain.CapabilitySet {
		if narrow.Load() {
			return domain.CapabilitySet{}
		}
		return domain.CapabilitySet{domain.CapNoteRead}
	}
	within := func(what string, fn func()) {
		t.Helper()
		done := make(chan struct{})
		go func() { defer close(done); fn() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s waits for the file opening", what)
		}
	}
	within("the first push", func() { home.links.PushControl(home.vault, nil, nil) })
	acl.set()
	within("the push that takes a note back", func() { home.links.PushControl(home.vault, nil, nil) })
	narrow.Store(true)
	within("the new ceiling", func() { home.links.RefreshCaps(home.vault, peerA) })
	s.pushMu.Lock() // a push that waits for the database
	within("the new ceiling, during a push", func() { home.links.RefreshCaps(home.vault, peerA) })
	s.pushMu.Unlock()
	if len(s.currentCaps()) != 0 {
		t.Error("the old ceiling holds")
	}
	select {
	case <-opened:
		t.Fatal("the file opening did not wait: the test proves nothing")
	default:
	}
	hidden, removed, listed := false, false, map[string]bool{}
	for done := false; !done; {
		select {
		case b := <-s.sendCh:
			f, err := DecodeFrame(b)
			if err != nil {
				continue // the filler
			}
			hidden = hidden || f.Type == frameNoteHide && f.NoteID == "secret"
			if f.File != nil {
				removed = removed || f.File.Type == frameFileRemove && f.File.Path == "RH/lost.png"
				for _, m := range f.File.Entries {
					listed[m.Path] = true
				}
				done = f.File.Type == frameFileManifest && !f.File.More
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no manifest")
		}
	}
	if !hidden || !removed || listed["RH/lost.png"] || len(listed) != 3 {
		t.Fatalf("note hidden=%v, file removed=%v, manifest %v", hidden, removed, listed)
	}
}

// The manifest is what the peer deletes by: a file it gained while the opening
// waited is on it, one that changed has its new content, and one that is gone
// is not named.
func TestFed_ManifestOfASlowOpeningIsOfNow(t *testing.T) {
	home, _, s, opened := slowOpening(t, 3)
	changed := home.put("attachments/open-1.png", pngBytes(100, 90))
	home.put("attachments/new.png", pngBytes(100, 91))
	home.put("attachments/back.png", pngBytes(100, 92))
	if err := home.book.Delete(context.Background(), home.vault, "attachments/open-0.png", uuid.Nil, "", ""); err != nil {
		t.Fatal(err)
	}
	home.editRefs("open", "![[open-0.png]] ![[open-1.png]] ![[open-2.png]] ![[new.png]] ![[back.png]]")
	waitFor(t, "the new file in the link's set", func() bool {
		s.fs.homeRecompute(true)
		s.fs.mu.Lock()
		defer s.fs.mu.Unlock()
		_, ok := s.fs.announced["attachments/new.png"]
		_, back := s.fs.announced["attachments/back.png"]
		return ok && back
	})
	got := map[string]Hash{}
	backGone := false
	for done := false; !done || len(s.sendCh) > 0; {
		select {
		case b := <-s.sendCh:
			f, err := DecodeFrame(b)
			if err != nil || f.File == nil {
				continue
			}
			for _, m := range f.File.Entries {
				got[m.Path] = m.Hash
			}
			if f.File.Path == "attachments/back.png" {
				backGone = f.File.Type == frameFileRemove
			}
		case <-opened:
			done, opened = true, nil
		case <-time.After(5 * time.Second):
			t.Fatal("no manifest")
		}
	}
	if backGone {
		t.Error("the last word on a file that came back is its removal")
	}
	_, gone := got["attachments/open-0.png"]
	_, gained := got["attachments/new.png"]
	if gone || !gained || got["attachments/open-1.png"] != changed || len(got) != 5 {
		t.Fatalf("manifest %v", got)
	}
}

// A file on a page already queued changes before the last one: the manifest
// ends with its new content.
func TestFed_ManifestPageIsCorrectedByALaterOne(t *testing.T) {
	_, _, s, opened := slowOpening(t, 1)
	drain := func() {
		for len(s.sendCh) > 0 {
			<-s.sendCh
		}
	}
	drain()
	<-opened
	drain()
	var metas []FileMeta
	s.fs.mu.Lock()
	s.fs.announced = map[string]announcedFile{}
	for i := range fileMaxManifestPage + 1 {
		m := FileMeta{Path: fmt.Sprintf("attachments/%05d.png", i), Hash: Hash{1}, Size: 1}
		metas = append(metas, m)
		s.fs.announced[m.Path] = announcedFile{meta: m}
	}
	s.fs.mu.Unlock()
	for len(s.sendCh) < cap(s.sendCh)/2-1 {
		s.sendCh <- []byte{0}
	}
	done := make(chan bool, 1)
	go func() { done <- s.fs.queueFileManifest(metas) }()
	waitFor(t, "the first page", func() bool { return len(s.sendCh) == cap(s.sendCh)/2 })
	first := metas[0]
	first.Hash = Hash{2}
	s.fs.mu.Lock()
	s.fs.announced[first.Path] = announcedFile{meta: first}
	s.fs.mu.Unlock()
	got, more := map[string]Hash{}, true
	for more {
		select {
		case b := <-s.sendCh:
			if f, err := DecodeFrame(b); err == nil && f.File != nil {
				for _, m := range f.File.Entries {
					got[m.Path] = m.Hash
				}
				more = f.File.More
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no last page")
		}
	}
	if !<-done || len(got) != fileMaxManifestPage+1 || got[first.Path] != first.Hash {
		t.Fatalf("%d files, the changed one has %v", len(got), got[first.Path])
	}
}

// A file on a page already queued is lost before the last one: the peer ends
// without it, although it holds the same bytes at another path and could make
// it again from the manifest alone. A file that is removed and put back
// between the pages stays.
func TestFed_ManifestPageLosesAFile(t *testing.T) {
	for _, old := range []bool{false, true} { // a home that queues no removal after the last page
		t.Run(fmt.Sprintf("home only announces=%v", old), func(t *testing.T) {
			fol := newFileSide(t, uuid.New(), testMax)
			p := peerHome(t, fol, linkOpts{})
			data, other := pngBytes(300, 1), pngBytes(300, 2)
			meta := func(path string, b []byte) FileMeta {
				return FileMeta{Path: path, Hash: sha256.Sum256(b), Size: uint64(len(b))}
			}
			lost, same, back := meta("RH/lost.png", data), meta("attachments/same.png", data), meta("attachments/back.png", other)
			p.serve[same.Path], p.serve[lost.Path], p.serve[back.Path] = data, data, other
			announce := func(m FileMeta) {
				p.send(FileFrame{Type: frameFileAnnounce, Path: m.Path, Hash: m.Hash, Size: m.Size})
			}
			for _, m := range []FileMeta{same, lost, back} {
				announce(m)
			}
			r := p.sess.fs.rx
			held := func(path string) bool { // landed, its row too
				r.mu.Lock()
				defer r.mu.Unlock()
				return r.rows[path] != nil && r.rows[path].State == fileStatePresent
			}
			waitFor(t, "the files", func() bool { return held(lost.Path) && held(same.Path) && held(back.Path) })
			remove := func(path string) { p.send(FileFrame{Type: frameFileRemove, Path: path, Reason: removeHidden}) }
			p.send(FileFrame{Type: frameFileManifest, Entries: []FileMeta{lost, back}, More: true})
			remove(lost.Path)
			remove(back.Path)
			announce(back)
			p.send(FileFrame{Type: frameFileManifest, Entries: []FileMeta{same}})
			if !old {
				remove(lost.Path)
			}
			waitFor(t, "the manifest", func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.listed != nil })
			waitFor(t, "the file that came back", func() bool { return held(back.Path) })
			time.Sleep(200 * time.Millisecond) // a copy from the same bytes would be made by now
			if fol.has(lost.Path) || !fol.has(same.Path) || !fol.has(back.Path) {
				t.Errorf("lost=%v same=%v back=%v", fol.has(lost.Path), fol.has(same.Path), fol.has(back.Path))
			}
			r.mu.Lock()
			defer r.mu.Unlock()
			if _, ok := r.listed[lost.Path]; ok || len(r.listed) != 2 {
				t.Errorf("listed: %v", r.listed)
			}
		})
	}
}

// Home's side of it, for a peer that keeps the pages as they came: the last
// word on a file lost between the pages is its removal.
func TestFed_ManifestIsFollowedByWhatItLost(t *testing.T) {
	home, _, s, opened := slowOpening(t, 1)
	drain := func() {
		for len(s.sendCh) > 0 {
			<-s.sendCh
		}
	}
	drain()
	<-opened
	drain()
	set := func(path string, h Hash) FileMeta {
		m := FileMeta{Path: path, Hash: h, Size: 1}
		s.fs.mu.Lock()
		s.fs.announced[path] = announcedFile{meta: m}
		s.fs.mu.Unlock()
		return m
	}
	forget := func(path string) {
		s.fs.mu.Lock()
		delete(s.fs.announced, path)
		s.fs.mu.Unlock()
	}
	// From here the set is this test's own, and the store knows nothing of it:
	// the recompute that the fixture's writes scheduled would take all of it
	// back, more frames than the queue holds.
	g := home.links.fileState()
	g.recMu.Lock()
	if at := g.recTimer[home.vault]; at == nil || !at.Stop() {
		time.Sleep(50 * time.Millisecond) // it may be running
	}
	g.recTimer[home.vault] = time.NewTimer(time.Hour) // nothing is scheduled while there is one
	g.recMu.Unlock()
	s.fs.announced = map[string]announcedFile{}
	var metas []FileMeta
	for i := range fileMaxManifestPage + 1 {
		metas = append(metas, set(fmt.Sprintf("attachments/%05d.png", i), Hash{1}))
	}
	for len(s.sendCh) < cap(s.sendCh)/2-1 {
		s.sendCh <- []byte{0}
	}
	done := make(chan bool, 1)
	go func() { done <- s.fs.queueFileManifest(metas) }()
	full := func() bool { return len(s.sendCh) == cap(s.sendCh)/2 }
	waitFor(t, "the first page", full)
	forget(metas[0].Path)
	last := map[string]uint64{} // path → the last frame that names it
	pages, more := 0, true
	read := func() {
		f, err := DecodeFrame(<-s.sendCh)
		if err != nil || f.File == nil {
			return
		}
		if f.File.Type != frameFileManifest {
			last[f.File.Path] = f.File.Type
			return
		}
		pages, more = pages+1, f.File.More
		for _, m := range f.File.Entries {
			last[m.Path] = frameFileManifest
		}
	}
	// The book gains a file before every page: the manifest ends all the same,
	// and what it does not have is announced after it.
	ok, ended := false, false
	for step := byte(1); !ended; step++ {
		if step == 60 {
			t.Fatal("no end to the manifest")
		}
		set(fmt.Sprintf("attachments/new-%d.png", step), Hash{step})
		read()
		waitFor(t, "the next frame", func() bool {
			select {
			case ok = <-done:
				ended = true
			default:
			}
			return ended || full()
		})
	}
	for len(s.sendCh) > 0 {
		read()
	}
	if !ok || more || pages > fileMaxCorrections+2 {
		t.Fatalf("queued=%v, %d pages, more=%v", ok, pages, more)
	}
	if last[metas[0].Path] != frameFileRemove {
		t.Error("the peer is left with the file it lost")
	}
	told, announced := 0, 0
	for p, by := range last {
		if strings.Contains(p, "new-") {
			told++
			if by == frameFileAnnounce {
				announced++
			}
		}
	}
	// The one that came between the last page and the look at what it does not
	// have is told as well; no other is.
	if told-announced != fileMaxCorrections || announced < 1 || announced > 2 {
		t.Errorf("%d new files told, %d of them after the manifest", told, announced)
	}
}

// What a push gives the peer is announced before anything else may compute the
// link's files: a removal decided after it is queued after it.
func TestFed_PushAnnouncesItsFilesBeforeARecompute(t *testing.T) {
	home, acl, s, opened := slowOpening(t, 1)
	for len(s.sendCh) > 0 {
		<-s.sendCh
	}
	<-opened
	given := acl.acl
	acl.set()
	home.links.PushControl(home.vault, nil, nil)
	acl.set(given...)
	ended := make(chan struct{})
	gaps := 0
	s.reach.gap = func() {
		if gaps++; gaps == 1 { // the end of the push: the document
			s.fs.mu.Lock()
			close(ended)
		}
	}
	pushed := make(chan struct{})
	go func() { defer close(pushed); home.links.PushControl(home.vault, nil, nil) }()
	<-ended
	for range 50 {
		time.Sleep(2 * time.Millisecond)
		if s.fs.calcMu.TryLock() {
			s.fs.calcMu.Unlock()
			s.fs.mu.Unlock()
			t.Fatal("a recompute may run before the announce")
		}
	}
	s.fs.mu.Unlock()
	<-pushed
}
