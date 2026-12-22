package federation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fws "github.com/fasthttp/websocket"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/websocket/v2"
	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// A link that home closes ends at once, whatever its peer does, and the peer is
// disconnected: over a real connection, where Close alone does nothing. The
// writer has stopped by then, also from a write that was blocked: the handler
// gives the connection back.
func TestFed_ClosedLinkEnds(t *testing.T) {
	for _, name := range []string{"quiet", "streaming", "reads nothing", "reads slowly"} {
		t.Run(name, func(t *testing.T) {
			side, vault, dial, ended := relayServer(t)
			for range 20 { // connections are pooled: one after the other
				conn := dial()
				wrote := make(chan struct{})
				go func() {
					defer close(wrote)
					for name == "streaming" && conn.WriteMessage(fws.BinaryMessage, EncodeNoteDelete("none")) == nil {
					}
				}()
				reads := make(chan error, 1)
				blocked := name == "reads nothing" || name == "reads slowly"
				if blocked {
					s := side.links.sessionsFor(vault)[0]
					big := EncodeNoteSync("big", make([]byte, 1<<20))
					for range 40 { // more than the socket buffers take
						s.send(big)
					}
				}
				if name != "reads nothing" {
					go func() {
						for {
							if _, _, err := conn.ReadMessage(); err != nil {
								reads <- err
								return
							}
							if blocked {
								time.Sleep(time.Millisecond)
							}
						}
					}()
				}
				if blocked {
					time.Sleep(20 * time.Millisecond)
				}
				// Two at a time, as a revoke and a pause may.
				go side.links.ClosePeer(vault, peerA)
				side.links.ClosePeer(vault, peerA)
				select {
				case <-ended:
				case <-time.After(5 * time.Second):
					t.Fatal("the link is still there")
				}
				if n := len(side.links.sessionsFor(vault)); n != 0 {
					t.Fatalf("%d sessions left", n)
				}
				if name != "reads nothing" {
					select {
					case <-reads:
					case <-time.After(5 * time.Second):
						t.Fatal("the peer is still connected")
					}
				}
				_ = conn.Close()
				<-wrote
			}
		})
	}
}

// A peer that reads nothing loses its link after the time a write may take,
// though nobody closes it.
func TestFed_BlockedWriteEndsTheLink(t *testing.T) {
	was := writeTimeout
	writeTimeout = 200 * time.Millisecond
	t.Cleanup(func() { writeTimeout = was })
	side, vault, dial, ended := relayServer(t)
	conn := dial()
	defer conn.Close()
	s := side.links.sessionsFor(vault)[0]
	frame := EncodeNoteSync("big", make([]byte, 30<<10))
	for range 1000 {
		s.send(frame)
	}
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the link is still there")
	}
}

// A peer that is busy takes in a long manifest, or sends its own opening, inside
// its read loop: it reads nothing meanwhile, while home fills the connection.
// It is not gone, and keeps its link.
func TestFed_BusyPeerKeepsTheLink(t *testing.T) {
	was := writeTimeout
	writeTimeout /= 600 // 10 minutes are a second here
	t.Cleanup(func() { writeTimeout = was })
	side, vault, dial, ended := relayServer(t)
	conn := dial()
	defer conn.Close()
	s := side.links.sessionsFor(vault)[0]
	const n = 1000
	for range n { // more than the buffers take
		s.send(EncodeNoteSync("big", make([]byte, 30<<10)))
	}
	time.Sleep(300 * time.Millisecond) // three minutes; 30 s were too few
	if s.wrote.Load() > n/2 {
		t.Fatal("home was never blocked")
	}
	for got := 0; got < n; {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, b, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("after %d frames: %v", got, err)
		}
		if f, err := DecodeFrame(b); err == nil && f.NoteID == "big" {
			got++
		}
	}
	select {
	case <-ended:
		t.Fatal("the link ended")
	default:
	}
}

// The reconciler goes by link row: a session whose row may not run, was deleted
// or was replaced ends, and the one of the running row goes on, on both sides.
// (Today a book has one row per peer: vault_federations is unique on them.)
func TestFed_ReconcileGoesByRow(t *testing.T) {
	for _, role := range []string{"home", "follower"} {
		t.Run(role, func(t *testing.T) {
			side, vault := newRelaySide(t), uuid.New()
			m := &Manager{links: side.links, log: zerolog.Nop(), loops: map[string]context.CancelFunc{}}
			loop, stop := context.WithCancel(context.Background())
			defer stop()
			m.loops[loopKey(vault, peerA)] = stop
			open := func(row uuid.UUID) *Session {
				conn, _ := newPipePair()
				s := side.links.NewSessionWith(context.Background(), conn, vault, peerA, role, SessionOptions{FederationID: row})
				go func() { _ = s.Run() }()
				t.Cleanup(s.close)
				waitFor(t, "the session", func() bool { return slices.Contains(side.links.sessionsFor(vault), s) })
				return s
			}
			row := domain.Federation{ID: uuid.New(), VaultID: vault, PeerURL: peerA, Role: role, Status: "active"}
			link, gone := open(row.ID), open(uuid.New())
			round := func(rows ...domain.Federation) {
				m.reconcile(context.Background(), rows, side.links.all(), map[uuid.UUID]time.Time{})
			}
			for range 3 {
				round(row)
			}
			if link.ended() || loop.Err() != nil {
				t.Fatal("the running link ended")
			}
			if !gone.ended() {
				t.Fatal("a session of a row that is gone goes on")
			}
			// One that opened after the rows were read is not judged by them.
			m.reconcile(context.Background(), nil, nil, map[uuid.UUID]time.Time{})
			if link.ended() {
				t.Fatal("a session that is younger than the rows ended")
			}
			row.Status = "revoked"
			round(row)
			if !link.ended() || role == "follower" && loop.Err() == nil {
				t.Fatal("a revoked link goes on")
			}
		})
	}
}

// doorChanges are what may come between the handshake and the moment the
// session can be found; each ends the link before its first frame.
func doorChanges(fx *fedFixture, row uuid.UUID, peer string) map[string]func() {
	var late atomic.Bool
	fx.svc.now = func() time.Time {
		if late.Load() {
			return time.Now().Add(2 * time.Hour)
		}
		return time.Now()
	}
	exp, store := time.Now().Add(time.Hour), newFakeTrustStore()
	_ = store.InsertTrusted(context.Background(), domain.TrustedServer{ID: uuid.New(), URL: peer, PublicKey: fx.feds.rows[row].PeerPubKey, ExpiresAt: &exp})
	fx.svc.SetTrust(store, nil)
	set := func(change func(*domain.Federation)) func() {
		return func() {
			f := fx.feds.rows[row]
			change(&f)
			fx.feds.rows[row] = f
		}
	}
	return map[string]func(){
		"revoked":       set(func(f *domain.Federation) { f.Status = "revoked" }),
		"paused":        set(func(f *domain.Federation) { now := time.Now(); f.PausedAt = &now }),
		"files off":     set(func(f *domain.Federation) { f.Files = !f.Files }),
		"trust expired": func() { late.Store(true) },
		"replaced": func() {
			f := fx.feds.rows[row]
			delete(fx.feds.rows, row)
			f.ID = uuid.New()
			fx.feds.rows[f.ID] = f
		},
	}
}

func TestFed_ChangeAtTheDoorIsSeen(t *testing.T) {
	names := []string{"none", "revoked", "paused", "files off", "trust expired", "replaced"}
	for _, name := range names {
		t.Run("home/"+name, func(t *testing.T) {
			p := newRevokePair(t)
			side := newRelaySide(t)
			vault, peer := p.home.vault.ID, p.homeRow.PeerURL
			change := doorChanges(p.home, p.homeRow.ID, peer)[name]
			h := NewRelayHandlers(p.home.svc, side.links, zerolog.Nop())
			app := fiber.New(fiber.Config{DisableStartupMessage: true, Immutable: true})
			ended := make(chan struct{})
			app.Use("/:vault/sync", h.upgradeGuard)
			app.Get("/:vault/sync", func(c *fiber.Ctx) error {
				if change != nil {
					change()
				}
				return c.Next()
			}, websocket.New(func(c *websocket.Conn) { h.handleConn(c); close(ended) }))
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go func() { _ = app.Listener(ln) }()
			t.Cleanup(func() { _ = app.Shutdown() })
			nonce := h.nonces.mint(vault, peer)
			sig := ed25519.Sign(p.follower.svc.priv, SyncAuthMessage(nonce, vault.String(), peer))
			q := url.Values{"peer_url": {peer}, "nonce": {nonce}, "sig": {hex.EncodeToString(sig)}, "proto": {"4"}}
			conn, _, err := fws.DefaultDialer.Dial("ws://"+ln.Addr().String()+"/"+vault.String()+"/sync?"+q.Encode(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _, err = conn.ReadMessage()
			if name == "none" {
				if err != nil {
					t.Fatalf("the link did not open: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("the opening was sent")
			}
			select {
			case <-ended:
			case <-time.After(5 * time.Second):
				t.Fatal("the link is still there")
			}
		})
		t.Run("follower/"+name, func(t *testing.T) {
			p := newRevokePair(t)
			p.follower.svc.client = &fakeHome{challenge: func(ChallengeRequest) (string, error) { return "nonce", nil }}
			row := p.follower.feds.rows[p.followerRow.ID]
			row.Mode = ModeMirror // sends the first frame
			p.follower.feds.rows[row.ID] = row
			change := doorChanges(p.follower, row.ID, pairHomeURL)[name]
			mine, theirs := newPipePair()
			m := NewManager(p.follower.svc, newRelaySide(t).links, func(context.Context, string) (wsConn, error) {
				if change != nil {
					change()
				}
				return mine, nil
			}, zerolog.Nop())
			ran := make(chan error, 1)
			go func() { ran <- m.connectOnce(context.Background(), p.home.vault.ID, pairHomeURL) }()
			if name == "none" {
				if _, _, err := theirs.ReadMessage(); err != nil {
					t.Fatalf("the link did not open: %v", err)
				}
				_ = theirs.Close()
				<-ran
				return
			}
			select {
			case err := <-ran:
				if !errors.Is(err, errLinkChanged) {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the link opened")
			}
			if len(theirs.in) != 0 {
				t.Fatal("something was sent")
			}
			select {
			case <-mine.state.closed:
			default:
				t.Fatal("the connection was left open")
			}
		})
	}
}

// unhurriedConn takes its time over every frame; stuck, it never ends one.
type unhurriedConn struct {
	*pipeConn
	each  time.Duration
	stuck atomic.Bool
}

func (c *unhurriedConn) WriteMessage(k int, b []byte) error {
	time.Sleep(c.each)
	if c.stuck.Load() {
		<-c.state.closed
		return io.ErrClosedPipe
	}
	return c.pipeConn.WriteMessage(k, b)
}

// A deleted book's files are erased on a peer that reads slowly too: the link
// closes once the last fileRemove is written. A peer that reads nothing does
// not hold up the delete, and what it was not told is counted.
func TestFed_BookDeleteWaitsForASlowPeer(t *testing.T) {
	const files = 700
	for _, stuck := range []bool{false, true} {
		t.Run(fmt.Sprintf("stuck=%v", stuck), func(t *testing.T) {
			was := eraseStall
			eraseStall = 500 * time.Millisecond
			t.Cleanup(func() { eraseStall = was })
			e := newErasureFixture(t)
			mine, theirs := newPipePair()
			conn := &unhurriedConn{pipeConn: mine, each: 5 * time.Millisecond}
			s := e.side.links.NewSessionWith(context.Background(), conn, e.fx.vault.ID, peerA, "home",
				SessionOptions{PeerProto: RelayProtoVersion, FederationID: e.fedID})
			var log bytes.Buffer
			s.deps.Log = zerolog.New(&log)
			go func() { _ = s.Run() }()
			t.Cleanup(s.close)
			told := make(chan int, 1)
			go func() {
				n := 0
				for {
					_, b, err := theirs.ReadMessage()
					if err != nil {
						told <- n
						return
					}
					if f, err := DecodeFrame(b); err == nil && f.File != nil && f.File.Type == frameFileRemove {
						n++
					}
				}
			}()
			waitFor(t, "the session", func() bool { return len(e.side.links.sessionsFor(e.fx.vault.ID)) == 1 && s.wrote.Load() > 0 })
			s.fs.mu.Lock()
			for i := range files {
				s.fs.announced[fmt.Sprintf("attachments/%d.png", i)] = announcedFile{}
			}
			s.fs.mu.Unlock()
			conn.stuck.Store(stuck)
			start := time.Now()
			after := e.svc.BeforeVaultDelete(context.Background(), e.fx.vault.ID)
			took := time.Since(start)
			wrote := s.wrote.Load()
			after(true)
			if stuck {
				if took > 5*time.Second {
					t.Errorf("the delete waited %s", took)
				}
				if !strings.Contains(log.String(), `"left":`) {
					t.Errorf("nothing in the log: %s", log.String())
				}
				return
			}
			if log.Len() != 0 || wrote < files {
				t.Errorf("%d frames written, log %s", wrote, log.String())
			}
			if n := <-told; n != files {
				t.Errorf("the peer was told of %d of %d files", n, files)
			}
		})
	}
}

// While a slow peer is told of the erased files the book can still change, and
// the tick runs: nothing is offered behind the fileRemove. A delete that fails
// closes the link, and the next one lists the files again.
func TestFed_NothingIsOfferedWhileABookIsErased(t *testing.T) {
	e := newErasureFixture(t)
	e.side.put("attachments/foto.png", pngBytes(500, 1))
	e.side.note("n1", "a.md", "![[foto.png]] ![[new.png]]\n")
	open := func() (*Session, func() []FileFrame) {
		mine, theirs := newPipePair()
		conn := &unhurriedConn{pipeConn: mine, each: 2 * time.Millisecond}
		s := e.side.links.NewSessionWith(context.Background(), conn, e.fx.vault.ID, peerA, "home",
			SessionOptions{PeerProto: RelayProtoVersion, FederationID: e.fedID})
		var mu sync.Mutex
		var got []FileFrame
		go func() { _ = s.Run() }()
		t.Cleanup(s.close)
		go func() {
			for {
				_, b, err := theirs.ReadMessage()
				if err != nil {
					return
				}
				if f, err := DecodeFrame(b); err == nil && f.File != nil {
					mu.Lock()
					got = append(got, *f.File)
					mu.Unlock()
				}
			}
		}()
		return s, func() []FileFrame {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(got)
		}
	}
	listed := func(fs []FileFrame) bool {
		return slices.ContainsFunc(fs, func(f FileFrame) bool {
			return f.Type == frameFileManifest && slices.ContainsFunc(f.Entries, func(m FileMeta) bool { return m.Path == "attachments/foto.png" })
		})
	}
	s, frames := open()
	waitFor(t, "the file opening", func() bool { return listed(frames()) })
	s.fs.mu.Lock()
	for i := range 300 {
		s.fs.announced[fmt.Sprintf("attachments/%d.png", i)] = announcedFile{}
	}
	s.fs.mu.Unlock()
	after := make(chan func(bool), 1)
	go func() { after <- e.svc.BeforeVaultDelete(context.Background(), e.fx.vault.ID) }()
	removes := func() (n int) {
		for _, f := range frames() {
			if f.Type == frameFileRemove {
				n++
			}
		}
		return n
	}
	waitFor(t, "a fileRemove", func() bool { return removes() > 0 })
	e.side.put("attachments/new.png", pngBytes(500, 2))
	s.fs.homeRecompute(false)
	served := func(by string) {
		s.fs.mu.Lock()
		defer s.fs.mu.Unlock()
		if len(s.fs.announced) != 0 {
			t.Fatalf("%s gives the files back: a want would be served", by)
		}
	}
	served("a recomputation")
	s.fs.announce([]FileMeta{{Path: "attachments/new.png", Size: 1}}) // a control push that was under way
	s.fs.mu.Lock()
	s.fs.opened = false // an opening that was still to come
	s.fs.mu.Unlock()
	s.fs.homeOpening()
	served("an opening")
	done := <-after
	waitFor(t, "every fileRemove", func() bool { return removes() == 301 })
	seen := false
	for _, f := range frames() {
		seen = seen || f.Type == frameFileRemove
		if seen && f.Type != frameFileRemove {
			t.Fatalf("frame type %d for %q behind a fileRemove", f.Type, f.Path)
		}
	}
	if s.ended() {
		t.Fatal("the link ended before the delete")
	}
	done(false)
	if !s.ended() {
		t.Fatal("the delete failed and the link goes on with no files")
	}
	_, frames = open()
	waitFor(t, "the files again", func() bool { return listed(frames()) })
}

// A link that ends once the last frame is written leaves none; one that ends
// with a frame in the writer's hand leaves it.
func TestFed_FlushCountsWhatWasNotWritten(t *testing.T) {
	for _, c := range []struct {
		name    string
		written int // of 3
		left    int
	}{{"all written", 3, 0}, {"one in hand", 1, 2}, {"none taken", 0, 3}} {
		t.Run(c.name, func(t *testing.T) {
			conn, _ := newPipePair()
			s := newRelaySide(t).links.NewSessionWith(context.Background(), conn, uuid.New(), peerA, "home", SessionOptions{})
			ran := make(chan int, 1)
			go func() { ran <- s.flush([][]byte{{1}, {2}, {3}}, time.Minute, time.Minute) }()
			waitFor(t, "the queue", func() bool { return len(s.sendCh) == 3 })
			for range c.written {
				<-s.sendCh
			}
			if c.name == "one in hand" {
				<-s.sendCh
				s.unwritten = true
			}
			close(s.pumped)
			s.close()
			if left := <-ran; left != c.left {
				t.Fatalf("%d left, want %d", left, c.left)
			}
		})
	}
}

// Once the link has closed, the flush of a book's delete waits for the writer
// and leaves the connection alone: it may be somebody else's by then. A writer
// that does not end does not hold it up.
func TestFed_FlushNeverTouchesTheConnection(t *testing.T) {
	for _, ends := range []bool{true, false} {
		t.Run(fmt.Sprintf("writer ends=%v", ends), func(t *testing.T) {
			conn := &slowWriter{deadlines: make(chan struct{}, 1024), closed: make(chan struct{})}
			s := newRelaySide(t).links.NewSessionWith(context.Background(), conn, uuid.New(), peerA, "home", SessionOptions{})
			ran := make(chan int, 1)
			go func() { ran <- s.flush([][]byte{{1}}, time.Minute, 500*time.Millisecond) }()
			waitFor(t, "the queue", func() bool { return len(s.sendCh) == 1 })
			<-s.sendCh // the writer has it, and is blocked
			s.close()
			set := len(conn.deadlines) // the close's own
			select {
			case <-ran:
				t.Fatal("the flush did not wait for the writer")
			case <-time.After(200 * time.Millisecond):
			}
			want := 1
			if ends {
				want = 0
				close(s.pumped)
			}
			select {
			case left := <-ran:
				if left != want {
					t.Errorf("%d left, want %d", left, want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the flush goes on")
			}
			if n := len(conn.deadlines); n != set {
				t.Errorf("the flush set %d deadlines", n-set)
			}
		})
	}
}

// The writer may have been offering idle since before the frames were queued:
// they are written once it offers it again.
func TestFed_FlushIsNotFooledByAnEarlierIdle(t *testing.T) {
	conn, _ := newPipePair()
	s := newRelaySide(t).links.NewSessionWith(context.Background(), conn, uuid.New(), peerA, "home", SessionOptions{})
	ran := make(chan int, 1)
	go func() { ran <- s.flush([][]byte{{1}}, 5*time.Second, 5*time.Second) }()
	s.idle <- struct{}{}
	select {
	case <-ran:
		t.Fatal("a queued frame counts as written")
	case <-time.After(50 * time.Millisecond):
	}
	<-s.sendCh
	s.idle <- struct{}{}
	if left := <-ran; left != 0 {
		t.Fatalf("%d left", left)
	}
}

// relayServer is home behind a real server. dial returns a connected peer that
// has read the manifest; ended ticks when a handler has returned.
func relayServer(t *testing.T) (side *relaySide, vault uuid.UUID, dial func() *fws.Conn, ended chan struct{}) {
	side, vault, ended = newRelaySide(t), uuid.New(), make(chan struct{}, 64)
	link := vault // the row's id, one link per server
	h := &RelayHandlers{links: side.links, log: zerolog.Nop()}
	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	app.Get("/sync", func(c *fiber.Ctx) error {
		c.Locals(relayVaultKey, vault)
		c.Locals(relayPeerKey, peerA)
		c.Locals(relayProtoKey, RelayProtoVersion)
		c.Locals(relayFedKey, link)
		c.Locals(relayAdmitKey, func(context.Context) bool { return true })
		return c.Next()
	}, websocket.New(func(c *websocket.Conn) {
		h.handleConn(c)
		ended <- struct{}{}
	}))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.Listener(ln) }()
	t.Cleanup(func() { _ = app.Shutdown() })
	return side, vault, func() *fws.Conn {
		conn, _, err := fws.DefaultDialer.Dial("ws://"+ln.Addr().String()+"/sync", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := conn.ReadMessage(); err != nil {
			t.Fatal(err)
		}
		return conn
	}, ended
}

// slowWriter is a connection whose write ends at the second deadline: the
// writer was between its own deadline and the write when the first one came.
type slowWriter struct {
	net.Conn
	writing   chan struct{}
	deadlines chan struct{}
	closed    chan struct{}
	writes    atomic.Int32
	inWrite   atomic.Bool
}

func (c *slowWriter) ReadMessage() (int, []byte, error) { <-c.closed; return 0, nil, io.EOF }
func (c *slowWriter) WriteMessage(int, []byte) error {
	c.inWrite.Store(true)
	defer c.inWrite.Store(false)
	if c.writes.Add(1) == 1 {
		close(c.writing)
	}
	<-c.deadlines
	<-c.deadlines
	return nil
}
func (c *slowWriter) Close() error                     { close(c.closed); return nil }
func (c *slowWriter) NetConn() net.Conn                { return c }
func (c *slowWriter) SetWriteDeadline(time.Time) error { return nil }
func (c *slowWriter) SetDeadline(time.Time) error {
	c.deadlines <- struct{}{}
	return nil
}

// Run returns after the write under way, and nothing is written after a close.
func TestFed_RunWaitsForTheWriter(t *testing.T) {
	side := newRelaySide(t)
	conn := &slowWriter{writing: make(chan struct{}), deadlines: make(chan struct{}, 1024), closed: make(chan struct{})}
	s := side.links.NewSessionWith(context.Background(), conn, uuid.New(), peerA, "home", SessionOptions{PeerProto: RelayProtoVersion})
	ran := make(chan struct{})
	go func() { _ = s.Run(); close(ran) }()
	<-conn.writing
	s.send(EncodeNoteDelete("after"))
	s.close()
	select {
	case <-ran:
	case <-time.After(5 * time.Second):
		t.Fatal("the writer is still blocked")
	}
	if conn.inWrite.Load() {
		t.Error("Run returned during a write")
	}
	if n := conn.writes.Load(); n != 1 {
		t.Errorf("%d frames written, the first one before the close", n)
	}
}
