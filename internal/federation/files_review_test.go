package federation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/folders"
)

// Attachment fixes from the E10a security review (round 1): erasure with
// the follower switch off, held folders released, the home switch off,
// access losses under steady note writes, the quota of transfers on
// their way, and paths that differ only by case or normalisation.

// seedIn gives the follower a file this link landed earlier: the bytes
// in the book and a present in row.
func seedIn(t *testing.T, fol *fileSide, fed uuid.UUID, p string, data []byte) FileMeta {
	t.Helper()
	fol.put(p, data)
	m := meta(p, data)
	if err := fol.store.UpsertFileLinks(context.Background(), []FileLink{{FederationID: fed, Direction: fileDirIn,
		Path: p, Hash: m.Hash, Size: int64(m.Size), State: fileStatePresent, UpdatedAt: time.Now().UTC()}}); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestFederation_FileRemoveAppliedWithFollowerSwitchOff(t *testing.T) {
	_, fol := newPair(t)
	fed := uuid.New()
	a := seedIn(t, fol, fed, "attachments/a.png", pngBytes(400, 1))
	seedIn(t, fol, fed, "attachments/b.png", pngBytes(400, 2))
	c := seedIn(t, fol, fed, "attachments/c.png", pngBytes(400, 3))
	h := peerHome(t, fol, linkOpts{followFed: fed, followOff: true})

	// A delete at home: applied and acknowledged with the switch off.
	h.send(FileFrame{Type: frameFileRemove, Path: a.Path, Reason: removeDeleted})
	h.ack(a.Path, ackRemoved, 0)
	if fol.has(a.Path) {
		t.Fatal("fileRemove ignored with the follower switch off")
	}
	// The opening's removal pass: b is no longer listed.
	h.send(FileFrame{Type: frameFileManifest, Entries: []FileMeta{c}})
	h.ack("attachments/b.png", ackRemoved, 0)
	if fol.has("attachments/b.png") || !fol.has(c.Path) {
		t.Fatal("manifest removal pass skipped with the switch off")
	}
	if _, ok := fol.store.row(fed, fileDirIn, "attachments/b.png"); ok {
		t.Fatal("in row of a removed file kept")
	}
	// New content still does not flow.
	d := pngBytes(300, 4)
	n := meta("attachments/novo.png", d)
	h.serve[n.Path] = d
	h.send(FileFrame{Type: frameFileAnnounce, Path: n.Path, Hash: n.Hash, Size: n.Size})
	time.Sleep(200 * time.Millisecond)
	if h.wantCount(n.Path) != 0 || fol.has(n.Path) {
		t.Fatal("a follower with the switch off fetched a new file")
	}
}

// heldFollower wires a follower whose folder RH/ left home's document.
func heldFollower(fol *fileSide) (released *atomic.Bool) {
	released = &atomic.Bool{}
	fol.links.deps.HeldFolders = func(context.Context, uuid.UUID) []*folders.Rule {
		if released.Load() {
			return nil
		}
		return []*folders.Rule{{Prefix: "RH/", PrefixFold: folders.Fold("RH/")}}
	}
	fol.links.deps.ReleaseHeld = func(context.Context, uuid.UUID, []string) { released.Store(true) }
	return released
}

func TestFederation_HeldReleaseRemovesUnlistedFiles(t *testing.T) {
	fastRetries(t) // the manifest wait is 200 ms
	type tc struct {
		name     string
		proto    int
		manifest bool // home sends a complete manifest listing RH/listada.png
		failRow  bool
	}
	for _, c := range []tc{
		{name: "listed_kept_unlisted_removed", manifest: true},
		{name: "manifest_wait_timeout", manifest: false},
		{name: "home_below_proto4", proto: 3},
		{name: "removal_fails_keeps_held", manifest: false, failRow: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, fol := newPair(t)
			released := heldFollower(fol)
			fed := uuid.New()
			listed := seedIn(t, fol, fed, "RH/listada.png", pngBytes(300, 1))
			seedIn(t, fol, fed, "RH/folha.png", pngBytes(300, 2))
			seedIn(t, fol, fed, "Docs/aberto.png", pngBytes(300, 3))
			h := peerHome(t, fol, linkOpts{followFed: fed, proto: c.proto})
			if c.manifest {
				open := meta("Docs/aberto.png", pngBytes(300, 3))
				h.send(FileFrame{Type: frameFileManifest, Entries: []FileMeta{open, listed}})
				waitFor(t, "manifest taken", func() bool {
					h.sess.fs.rx.mu.Lock()
					defer h.sess.fs.rx.mu.Unlock()
					return h.sess.fs.rx.listed != nil
				})
			}
			fol.store.mu.Lock()
			fol.store.failRow = c.failRow
			fol.store.mu.Unlock()
			// The note opening is done: the folder settles.
			h.sess.opened.Store(true)
			h.sess.flushHeld()
			if c.failRow {
				time.Sleep(500 * time.Millisecond)
				if released.Load() {
					t.Fatal("released although a held file could not be removed")
				}
				return
			}
			waitFor(t, "held folder released", released.Load)
			if fol.has("RH/folha.png") {
				t.Fatal("a file home did not list stayed readable after the release")
			}
			if _, ok := fol.store.row(fed, fileDirIn, "RH/folha.png"); ok {
				t.Fatal("row of the purged file kept")
			}
			if got := fol.has("RH/listada.png"); got != c.manifest {
				t.Fatalf("listed file present = %v, want %v", got, c.manifest)
			}
			if !fol.has("Docs/aberto.png") {
				t.Fatal("a file outside the held folder was removed")
			}
		})
	}
}

func TestFederation_AttachmentHomeSwitchOffKeepsHeldFiles(t *testing.T) {
	home, fol := newPair(t)
	v1, v2 := pngBytes(800, 1), pngBytes(800, 2)
	home.put("attachments/foto.png", v1)
	home.note("n1", "a.md", "![[foto.png]]\n")
	hf, ff := uuid.New(), uuid.New()
	l := linkFiles(t, home, fol, linkOpts{homeFed: hf, followFed: ff})
	waitFor(t, "landed and acknowledged", func() bool {
		r, ok := home.store.row(hf, fileDirOut, "attachments/foto.png")
		return bytes.Equal(fol.read("attachments/foto.png"), v1) && ok && r.State == fileStatePresent
	})
	l.cancel()
	waitFor(t, "link down", func() bool { return len(home.links.sessionsFor(home.vault)) == 0 })
	// The file changes at home while the link is down; it comes back
	// with home's switch off.
	home.put("attachments/foto.png", v2)
	l2 := linkFiles(t, home, fol, linkOpts{homeFed: hf, followFed: ff, homeOff: true})
	waitFor(t, "file manifest settled on the follower", func() bool {
		rx := l2.follower.fs.rx
		rx.mu.Lock()
		defer rx.mu.Unlock()
		return rx.settled
	})
	time.Sleep(3 * fileRecomputeDelay)
	if n := l2.spy.countFile(t, frameFileRemove, ""); n != 0 {
		t.Fatalf("switch off sent %d fileRemove for a file the peer holds", n)
	}
	var listedAt Hash
	for _, f := range l2.spy.fileFrames(t) {
		if f.Type == frameFileManifest {
			for _, e := range f.Entries {
				if e.Path == "attachments/foto.png" {
					listedAt = e.Hash
				}
			}
		}
	}
	if listedAt != meta("", v1).Hash {
		t.Fatal("switch off: the held file was not listed at the hash the peer holds")
	}
	if !bytes.Equal(fol.read("attachments/foto.png"), v1) {
		t.Fatal("switch off removed or replaced a file already received")
	}
	if r, ok := fol.store.row(ff, fileDirIn, "attachments/foto.png"); !ok || r.State != fileStatePresent {
		t.Fatalf("follower in row %+v %v", r, ok)
	}
	if l2.spy.chunkBytes(t, "attachments/foto.png") != 0 {
		t.Fatal("switch off streamed bytes")
	}
}

// noteWriter edits a note every 80 ms until stopped (steady writes that
// keep a reference flush pending).
func noteWriter(home *fileSide, id string) (stop func()) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-done:
				return
			case <-time.After(80 * time.Millisecond):
			}
			home.bodies.Store(id, "rascunho\n")
			home.links.NoteFileWritten("book", "rascunho.md")
		}
	}()
	return func() { close(done); wg.Wait() }
}

func TestFederation_AttachmentAccessLossNotDeferredByNoteWrites(t *testing.T) {
	t.Run("delete", func(t *testing.T) {
		home, _ := newPair(t)
		data := pngBytes(500, 1)
		home.put("attachments/foto.png", data)
		home.note("n1", "a.md", "![[foto.png]]\n")
		home.note("w", "rascunho.md", "rascunho\n")
		p := peerFollower(t, home, linkOpts{})
		m := p.manifest()["attachments/foto.png"]
		stop := noteWriter(home, "w")
		defer stop()
		time.Sleep(200 * time.Millisecond)
		if err := home.book.Delete(context.Background(), home.vault, m.Path, uuid.New(), "", ""); err != nil {
			t.Fatal(err)
		}
		// waitFor allows 5 s; the writes go on the whole time.
		p.waitFile("fileRemove while notes are written", func(f FileFrame) bool {
			return f.Type == frameFileRemove && f.Path == m.Path && f.Reason == removeDeleted
		})
	})
	t.Run("note_moved_out_of_reach", func(t *testing.T) {
		home, _ := newPair(t)
		restrictedHome(home) // RH/ readable by peerA only
		data := pngBytes(500, 2)
		home.put("attachments/foto.png", data)
		home.note("n1", "Docs/a.md", "![[foto.png]]\n")
		home.note("w", "rascunho.md", "rascunho\n")
		p := peerFollower(t, home, linkOpts{peer: peerB})
		if _, ok := p.manifest()["attachments/foto.png"]; !ok {
			t.Fatal("file not sent")
		}
		stop := noteWriter(home, "w")
		defer stop()
		time.Sleep(200 * time.Millisecond)
		n, _ := home.notes.Get(context.Background(), home.vault, "n1")
		n.Path = "RH/a.md"
		_ = home.notes.Upsert(context.Background(), n)
		at := time.Now()
		home.links.NoteMoved(home.vault, "n1", "RH/a.md", "a")
		p.waitFile("fileRemove hidden", func(f FileFrame) bool {
			return f.Type == frameFileRemove && f.Path == "attachments/foto.png" && f.Reason == removeHidden
		})
		if d := time.Since(at); d >= fileRecomputeDelay {
			t.Fatalf("access loss took %v: it must not wait for the coalescing delay", d)
		}
	})
	t.Run("stream_stops_on_access_loss", func(t *testing.T) {
		home, _ := newPair(t)
		home.links.deps.Files.BytesPerSecond = 256 << 10 // the link gets 64 KiB/s
		e6 := restrictedHome(home)
		folha := pngBytes(1<<20, 5)
		home.put("RH/folha.png", folha)
		home.note("rh", "RH/Folha.md", "![[folha.png]]\n")
		p := peerFollower(t, home, linkOpts{peer: peerA})
		m := p.manifest()["RH/folha.png"]
		time.Sleep(3 * fileRecomputeDelay) // the puts' recomputation is done
		p.want(m)
		waitFor(t, "first chunk", func() bool { return p.chunkBytes(m.Path) > 0 })
		// The grant goes; no control push, no recomputation yet.
		e6.set()
		p.waitFile("nack", func(f FileFrame) bool { return f.Type == frameBlobNack && f.Path == m.Path })
		got := p.chunkBytes(m.Path)
		time.Sleep(1500 * time.Millisecond)
		if after := p.chunkBytes(m.Path); after != got || after >= len(folha)/2 {
			t.Fatalf("stream went on after the access loss: %d then %d bytes", got, after)
		}
	})
}

func TestFederation_AttachmentQuotaReservesInFlight(t *testing.T) {
	_, fol := newPair(t)
	fol.links.deps.Files.QuotaBytes = func(context.Context, string) int64 { return 1000 }
	h := peerHome(t, fol, linkOpts{})
	h.script = func(FileFrame) []FileFrame { return nil } // transfers stay on their way
	a, b := meta("q/a.png", pngBytes(600, 1)), meta("q/b.png", pngBytes(600, 2))
	h.send(FileFrame{Type: frameFileAnnounce, Path: a.Path, Hash: a.Hash, Size: a.Size})
	waitFor(t, "want for a", func() bool { return h.wantCount(a.Path) == 1 })
	h.send(FileFrame{Type: frameFileAnnounce, Path: b.Path, Hash: b.Hash, Size: b.Size})
	h.ack(b.Path, ackSkipped, causeQuota)
	if h.wantCount(b.Path) != 0 {
		t.Fatal("a second transfer was asked for beyond the quota")
	}
}

func TestFederation_AttachmentCaseAndNormalizationCollision(t *testing.T) {
	_, fol := newPair(t)
	h := peerHome(t, fol, linkOpts{})
	// Distinct paths at home that one file system may take as the same
	// name (case, NFC vs NFD).
	paths := []string{"fotos/Foto.png", "fotos/foto.png", "fotos/café.png", "fotos/café.png"}
	var metas []FileMeta
	data := map[string][]byte{}
	for i, p := range paths {
		d := pngBytes(500, byte(10+i))
		data[p] = d
		h.serve[p] = d
		metas = append(metas, meta(p, d))
	}
	h.send(FileFrame{Type: frameFileManifest, Entries: metas})
	for _, p := range paths {
		h.ack(p, ackPresent, 0)
	}
	// Two more openings: the same manifest must not move bytes again.
	nWants := func() int {
		h.mu.Lock()
		defer h.mu.Unlock()
		return len(h.wants)
	}
	wants := nWants()
	for i := 0; i < 2; i++ {
		h.send(FileFrame{Type: frameFileManifest, Entries: metas})
		time.Sleep(300 * time.Millisecond)
	}
	if got := nWants(); got != wants {
		t.Fatalf("the same manifest fetched again (%d → %d wants): colliding paths flip-flop", wants, got)
	}
	// Every file is kept, each once.
	seen := map[string]bool{}
	rows, _ := fol.store.FileLinks(context.Background(), h.sess.fedID, fileDirIn)
	for _, r := range rows {
		if r.State != fileStatePresent {
			t.Fatalf("row %s state %s", r.Path, r.State)
		}
		got := fol.read(fol.localOf(t, h.sess, r.Path))
		if !bytes.Equal(got, data[r.Path]) {
			t.Fatalf("%s: bytes of another path", r.Path)
		}
		seen[r.Path] = true
	}
	if len(seen) != len(paths) {
		t.Fatalf("kept %d of %d files", len(seen), len(paths))
	}
	// The first of each pair to land keeps its path; the second lands at
	// a name derived from its own path only.
	alias := func(p string) string {
		sum := sha256.Sum256([]byte(p))
		return fmt.Sprintf("%s (%x).png", strings.TrimSuffix(p, ".png"), sum[:4])
	}
	for _, pair := range [][2]string{{paths[0], paths[1]}, {paths[2], paths[3]}} {
		a, b := fol.localOf(t, h.sess, pair[0]), fol.localOf(t, h.sess, pair[1])
		first, second := pair[0], pair[1]
		if a != pair[0] {
			first, second = pair[1], pair[0]
			a, b = b, a
		}
		if a != first || b != alias(second) {
			t.Fatalf("pair %q landed at %q and %q", pair, a, b)
		}
		// Removing the aliased one removes its own bytes only.
		h.send(FileFrame{Type: frameFileRemove, Path: second, Reason: removeDeleted})
		h.ack(second, ackRemoved, 0)
		if !bytes.Equal(fol.read(first), data[first]) || fol.has(b) {
			t.Fatal("removing one of a colliding pair touched the other")
		}
	}
}

// localOf is where the follower keeps a received path (its in row).
func (f *fileSide) localOf(t *testing.T, s *Session, p string) string {
	t.Helper()
	r, ok := f.store.row(s.fedID, fileDirIn, p)
	if !ok {
		t.Fatalf("no in row for %s", p)
	}
	return r.localPath()
}

func TestFederation_AttachmentSwitchOffDeleteReputStillRemoves(t *testing.T) {
	for _, on := range []bool{false, true} {
		name := "switch_off"
		if on {
			name = "switch_on"
		}
		t.Run(name, func(t *testing.T) {
			home, _ := newPair(t)
			v1, v2 := pngBytes(700, 1), pngBytes(700, 2)
			home.put("attachments/foto.png", v1)
			home.note("n1", "a.md", "![[foto.png]]\n")
			fed := uuid.New()
			m1 := meta("attachments/foto.png", v1)
			// The peer holds v1 from an earlier session.
			if err := home.store.UpsertFileLinks(context.Background(), []FileLink{{FederationID: fed, Direction: fileDirOut,
				Path: m1.Path, Hash: m1.Hash, Size: int64(m1.Size), State: fileStatePresent, UpdatedAt: time.Now().UTC()}}); err != nil {
				t.Fatal(err)
			}
			p := peerFollower(t, home, linkOpts{homeFed: fed, homeOff: !on})
			if got := p.manifest()[m1.Path]; got.Hash != m1.Hash {
				t.Fatal("held file not listed")
			}
			time.Sleep(3 * fileRecomputeDelay)
			// Delete and put again inside the coalescing window.
			if err := home.book.Delete(context.Background(), home.vault, m1.Path, uuid.New(), "", ""); err != nil {
				t.Fatal(err)
			}
			home.put(m1.Path, v2)
			p.waitFile("fileRemove of the erased bytes", func(f FileFrame) bool {
				return f.Type == frameFileRemove && f.Path == m1.Path && f.Reason == removeDeleted
			})
			p.send(FileFrame{Type: frameFileAck, Path: m1.Path, Hash: m1.Hash, State: ackRemoved})
			if !on {
				waitFor(t, "erasure trail settled", func() bool {
					_, ok := home.store.row(fed, fileDirOut, m1.Path)
					return !ok
				})
				time.Sleep(3 * fileRecomputeDelay)
				for _, f := range p.files() {
					if f.Type == frameFileAnnounce {
						t.Fatal("switch off announced the new version")
					}
				}
				return
			}
			// Switch on: the remove precedes the new version's announce.
			m2 := meta(m1.Path, v2)
			p.waitFile("announce of the new version", func(f FileFrame) bool {
				return f.Type == frameFileAnnounce && f.Path == m1.Path && f.Hash == m2.Hash
			})
			rmAt, annAt := -1, -1
			for i, f := range p.files() {
				if f.Type == frameFileRemove && f.Path == m1.Path && rmAt < 0 {
					rmAt = i
				}
				if f.Type == frameFileAnnounce && f.Path == m1.Path && annAt < 0 {
					annAt = i
				}
			}
			if rmAt < 0 || annAt < rmAt {
				t.Fatalf("remove at %d, announce at %d", rmAt, annAt)
			}
			waitFor(t, "out row pending at the new hash", func() bool {
				r, ok := home.store.row(fed, fileDirOut, m1.Path)
				return ok && r.Hash == m2.Hash && r.State == fileStatePending
			})
		})
	}
}
