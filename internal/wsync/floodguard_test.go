package wsync

import (
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	fws "github.com/fasthttp/websocket"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

func shortWriteTimeout(t *testing.T, d time.Duration) {
	old := writeTimeout.Swap(int64(d))
	t.Cleanup(func() { writeTimeout.Store(old) })
}

func shortCloseGrace(t *testing.T, d time.Duration) {
	old := closeGrace.Swap(int64(d))
	t.Cleanup(func() { closeGrace.Store(old) })
}

// viewerServer has note n1 with text, a viewer who can only read it, and an editor.
func viewerServer(t *testing.T, text string) (*ticketEnv, uuid.UUID) {
	t.Helper()
	viewer := uuid.New()
	editor := uuid.New()
	env := startTicketServer(t, map[string]uuid.UUID{"viewer": viewer, "editor": editor},
		stubResolver{viewer: {domain.CapNoteRead}, editor: {domain.CapNoteRead, domain.CapNoteEdit}}, map[string]bool{"n1": true})
	env.write(t, text)
	return env, viewer
}

func (e *ticketEnv) write(t *testing.T, text string) {
	t.Helper()
	if _, err := e.hub.ApplyText(t.Context(), e.vault, "n1", text, nil, ApplyOptions{Origin: "tui"}); err != nil {
		t.Fatal(err)
	}
}

// slowConn takes at most 32 KiB from a small buffer and then rests.
type slowConn struct {
	net.Conn
	rest time.Duration
}

func (c slowConn) Read(b []byte) (int, error) {
	if c.rest > 0 {
		time.Sleep(c.rest)
	}
	return c.Conn.Read(b[:min(len(b), 32<<10)])
}

// join opens a read socket and reads the server's SyncStep1.
func (e *ticketEnv) join(t *testing.T, rest time.Duration) (conn *fws.Conn, serverSV []byte) {
	t.Helper()
	return e.joinAs(t, "viewer", ModeRead, rest, smallBuffer)
}

// smallBuffer is a client's receive buffer that a note of 1 MB does not fit in. It is
// over the 64 KiB segments of Linux's loopback: under them the kernel sends only when
// its probe timer fires, and the test would measure that.
const smallBuffer = 128 << 10

// joinAs is join for a user and a mode, with a receive buffer (0: what the system gives).
func (e *ticketEnv) joinAs(t *testing.T, user, mode string, rest time.Duration, buffer int) (conn *fws.Conn, serverSV []byte) {
	t.Helper()
	st, tr := e.mintMode(t, user, "n1", `{"mode":"`+mode+`"}`)
	if st != http.StatusCreated {
		t.Fatalf("ticket: %d", st)
	}
	d := fws.Dialer{HandshakeTimeout: 5 * time.Second, ReadBufferSize: 32 << 10, NetDial: func(network, addr string) (net.Conn, error) {
		c, err := net.Dial(network, addr)
		if err != nil {
			return nil, err
		}
		if buffer > 0 {
			_ = c.(*net.TCPConn).SetReadBuffer(buffer)
		}
		return slowConn{c, rest}, nil
	}}
	conn, _, err := d.Dial(e.base+"/api/vaults/"+e.vault.String()+"/notes/n1/sync?ticket="+tr.Ticket, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	m := nextSync(t, conn)
	if m.SyncSub != SyncStep1 {
		t.Fatalf("first frame %+v", m)
	}
	return conn, m.Body
}

func nextSync(t *testing.T, conn *fws.Conn) ParsedMessage {
	t.Helper()
	for {
		_, raw, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if m, err := DecodeMessage(raw); err == nil && m.Type == MessageSync {
			return m
		}
	}
}

func send(t *testing.T, conn *fws.Conn, frame []byte) {
	t.Helper()
	if err := conn.WriteMessage(fws.BinaryMessage, frame); err != nil {
		t.Fatal(err)
	}
}

// onlySub is the one subscriber of n1.
func (e *ticketEnv) onlySub(t *testing.T) *Subscriber {
	t.Helper()
	room := e.hub.RoomIfActive(e.vault, "n1")
	if room == nil {
		t.Fatal("no room")
	}
	room.subsMu.RLock()
	defer room.subsMu.RUnlock()
	for s := range room.subs {
		return s
	}
	t.Fatal("no subscriber")
	return nil
}

// A reader asks 300 times for a note of 1 MB and never reads: one answer waits at a
// time, and the socket ends.
func TestFlood_SocketThatNeverReads(t *testing.T) {
	shortWriteTimeout(t, time.Second)
	shortCloseGrace(t, time.Second)
	env, viewer := viewerServer(t, strings.Repeat("a", 1<<20))
	conn, _ := env.join(t, 0)
	sub := env.onlySub(t)
	for i := 0; i < 300; i++ {
		if conn.WriteMessage(fws.BinaryMessage, EncodeSyncStep1([]byte{0})) != nil {
			break // closed already
		}
	}
	most := 0
	for end := time.Now().Add(8 * time.Second); env.hub.UserConnections(viewer) > 0; time.Sleep(5 * time.Millisecond) {
		most = max(most, len(sub.Out))
		if time.Now().After(end) {
			t.Fatalf("still open; %d messages waited", most)
		}
	}
	if most > 1 {
		t.Errorf("%d answers of 1 MB waited, want 1", most)
	}
}

// A reader on a slow line gets all of a big note, which takes several times the write
// deadline, and again after it reconnects with what it has.
func TestFlood_SlowReaderStillSyncs(t *testing.T) {
	shortWriteTimeout(t, 700*time.Millisecond)
	text := strings.Repeat("0123456789abcde\n", 4<<20/16)
	env, _ := viewerServer(t, text)
	conn, sv := env.join(t, 15*time.Millisecond)
	doc := crdt.NewDoc()
	defer doc.Close()
	start := time.Now()
	send(t, conn, EncodeSyncStep2([]byte{0, 0}))
	send(t, conn, EncodeSyncStep1([]byte{0}))
	for round := 0; ; round++ {
		m := nextSync(t, conn)
		if m.SyncSub != SyncStep2 {
			t.Fatalf("round %d: %d", round, m.SyncSub)
		}
		if err := doc.ApplyUpdate(m.Body); err != nil {
			t.Fatal(err)
		}
		if got, _ := doc.Text(); got != text {
			t.Fatalf("round %d: %d bytes of text, want %d", round, len(got), len(text))
		}
		if round == 0 {
			if took := time.Since(start); took < 2*time.Duration(writeTimeout.Load()) {
				t.Errorf("took %v: not slow enough to prove anything", took)
			}
		}
		if round == 3 {
			return
		}
		_ = conn.Close()
		text = text[:len(text)-1-round] + "é" // the reader misses this one
		env.write(t, text)
		conn, sv = env.join(t, time.Millisecond)
		ours, _ := doc.StateVectorV1()
		echo, err := doc.EncodeDiffSince(sv)
		if err != nil {
			t.Fatal(err)
		}
		send(t, conn, EncodeSyncStep2(echo))
		send(t, conn, EncodeSyncStep1(ours))
	}
}

// Each SyncStep1 has its answer (LumiKit counts them), also when many come at once.
func TestFlood_EverySyncStep1IsAnswered(t *testing.T) {
	env, _ := viewerServer(t, strings.Repeat("a", 300<<10))
	conn, _ := env.join(t, 0)
	const n = 20
	for i := 0; i < n; i++ {
		send(t, conn, EncodeSyncStep1([]byte{0}))
	}
	for i := 0; i < n; i++ {
		if m := nextSync(t, conn); m.SyncSub != SyncStep2 || len(m.Body) < 300<<10 {
			t.Fatalf("answer %d: kind %d, %d bytes", i, m.SyncSub, len(m.Body))
		}
	}
	send(t, conn, EncodeSyncStep1([]byte{0x80})) // malformed: no answer, and none is lost after it
	send(t, conn, EncodeSyncStep1([]byte{0}))
	if m := nextSync(t, conn); m.SyncSub != SyncStep2 {
		t.Fatalf("kind %d", m.SyncSub)
	}
}

// A reader that sends back what it got stays, whatever happens to the note meanwhile;
// one that sends anything of its own is closed 4403 and changes nothing.
func TestFlood_ReaderEchoes(t *testing.T) {
	env, _ := viewerServer(t, "one two three")
	conn, sv := env.join(t, 0)
	doc := crdt.NewDoc()
	defer doc.Close()
	texts := []string{"one three", "zero one three", "", "é😀 again"}
	for i, text := range texts {
		send(t, conn, EncodeSyncStep1(nil))
		for {
			m := nextSync(t, conn)
			if err := doc.ApplyUpdate(m.Body); err != nil {
				t.Fatal(err)
			}
			if m.SyncSub == SyncStep2 {
				break
			}
		}
		env.write(t, text)
		for _, since := range [][]byte{sv, nil} { // y-websocket's answer; a whole replica
			echo, err := doc.EncodeDiffSince(since)
			if err != nil {
				t.Fatal(err)
			}
			send(t, conn, EncodeSyncStep2(echo))
		}
		send(t, conn, EncodeSyncUpdate([]byte{0, 0, 1, 2, 3}))
		if i%2 == 1 {
			_ = conn.Close()
			conn, sv = env.join(t, 0)
		}
	}
	forged := crdt.NewDoc()
	defer forged.Close()
	evil, err := forged.ApplyTextDiff("forged", "")
	if err != nil {
		t.Fatal(err)
	}
	send(t, conn, EncodeSyncUpdate(evil))
	if code := readUntilClose(t, conn); code != CloseForbidden {
		t.Errorf("close code %d, want %d", code, CloseForbidden)
	}
	if got, _ := env.hub.LiveText(env.vault, "n1"); got != texts[len(texts)-1] {
		t.Errorf("text %q", got)
	}
}

// A reader that was closed 4403 and goes on sending is not heard any more, and its
// place is free soon.
func TestFlood_ClosedSocketEnds(t *testing.T) {
	shortCloseGrace(t, 500*time.Millisecond)
	env, viewer := viewerServer(t, "text")
	conn, _ := env.join(t, 0)
	conn.SetCloseHandler(func(int, string) error { return nil }) // never answers
	forged := crdt.NewDoc()
	defer forged.Close()
	evil, err := forged.ApplyTextDiff("forged", "")
	if err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); env.hub.UserConnections(viewer) > 0; time.Sleep(20 * time.Millisecond) {
		_ = conn.WriteMessage(fws.BinaryMessage, EncodeSyncUpdate(evil))
		_ = conn.WriteMessage(fws.PongMessage, nil)
		if time.Now().After(end) {
			t.Fatal("still open")
		}
	}
}

// typed is an update with text that nobody has, as an editor's keys make it.
func typed(t *testing.T, text string) []byte {
	t.Helper()
	d := crdt.NewDoc()
	defer d.Close()
	u, err := d.ApplyTextDiff(text, "")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(8 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal(what)
		}
	}
}

// The server cannot write to an editor any more; the edit that comes behind is kept,
// and one that never stops sending does not keep the socket.
func TestFlood_FailedWriteKeepsTheEditBehindIt(t *testing.T) {
	shortWriteTimeout(t, 300*time.Millisecond)
	shortCloseGrace(t, 2*time.Second)
	env, _ := viewerServer(t, strings.Repeat("a", 4<<20))
	conn, _ := env.joinAs(t, "editor", ModeEdit, 0, smallBuffer)
	sub := env.onlySub(t)
	send(t, conn, EncodeSyncStep1([]byte{0})) // and does not read the answer
	waitFor(t, "the write did not fail", sub.ended)
	if code, _ := sub.CloseCode(); code != 0 {
		t.Fatalf("close code %d", code)
	}
	_ = conn.WriteControl(fws.PingMessage, nil, time.Now().Add(time.Second)) // its pong fails too
	send(t, conn, EncodeSyncUpdate(typed(t, "last words")))
	waitFor(t, "the edit is lost", func() bool {
		text, _ := env.hub.LiveText(env.vault, "n1")
		return strings.Contains(text, "last words")
	})
	waitFor(t, "still open", func() bool {
		_ = conn.WriteMessage(fws.BinaryMessage, EncodeSyncUpdate([]byte{0, 0}))
		return env.hub.UserConnections(sub.UserID) == 0
	})
}

// A session that was revoked is not heard after its close, whether it answers it or not.
func TestFlood_RevokedSessionIsNotHeard(t *testing.T) {
	shortCloseGrace(t, time.Second)
	env, _ := viewerServer(t, "text")
	conn, _ := env.joinAs(t, "editor", ModeEdit, 0, 0)
	conn.SetCloseHandler(func(int, string) error { return nil })
	sub := env.onlySub(t)
	env.logout("editor")
	env.handler.RevalidateUser(sub.UserID)
	waitFor(t, "still open", sub.ended)
	if code, _ := sub.CloseCode(); code != CloseUnauthorized {
		t.Errorf("close code %d, want %d", code, CloseUnauthorized)
	}
	_ = conn.WriteMessage(fws.BinaryMessage, EncodeSyncUpdate(typed(t, "too late")))
	if code := readUntilClose(t, conn); code != CloseUnauthorized {
		t.Errorf("the client saw %d, want %d", code, CloseUnauthorized)
	}
	waitFor(t, "still connected", func() bool { return env.hub.UserConnections(sub.UserID) == 0 })
	if text, _ := env.hub.LiveText(env.vault, "n1"); text != "text" {
		t.Errorf("text %q", text)
	}
}

// A phone at 40 or 20 KB/s takes a note of 4 MB in one go, with the real deadlines and
// the buffers of the system, and stays connected: the ping that waited goes out right
// behind the note. 6 minutes: by hand, LUMI_TEST_SLOW=1.
func TestFlood_SlowPhone(t *testing.T) {
	if os.Getenv("LUMI_TEST_SLOW") == "" {
		t.Skip("LUMI_TEST_SLOW not set")
	}
	for name, rest := range map[string]time.Duration{"40KBs": 800 * time.Millisecond, "20KBs": 1600 * time.Millisecond} {
		t.Run(name, func(t *testing.T) { slowPhone(t, rest) })
	}
}

// slowPhone reads 32 KiB and rests, again and again.
func slowPhone(t *testing.T, rest time.Duration) {
	text := strings.Repeat("0123456789abcde\n", 4<<20/16)
	env, _ := viewerServer(t, text)
	conn, _ := env.joinAs(t, "viewer", ModeRead, rest, 0)
	sub := env.onlySub(t)
	_ = conn.SetReadDeadline(time.Now().Add(8 * time.Minute))
	start := time.Now()
	send(t, conn, EncodeSyncStep1([]byte{0}))
	m := nextSync(t, conn)
	took := time.Since(start)
	t.Logf("%d bytes in %v", len(m.Body), took)
	if took < 2*time.Duration(writeTimeout.Load()) {
		t.Errorf("took %v: not slow enough to prove anything", took)
	}
	doc := crdt.NewDoc()
	defer doc.Close()
	if err := doc.ApplyUpdate(m.Body); err != nil {
		t.Fatal(err)
	}
	if got, _ := doc.Text(); got != text {
		t.Errorf("%d bytes of text, want %d", len(got), len(text))
	}
	lost := make(chan error, 1)
	go func() {
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				lost <- err
				return
			}
		}
	}()
	select {
	case err := <-lost:
		t.Fatalf("closed after the note: %v", err)
	case <-time.After(10 * time.Second):
	}
	if sub.ended() {
		t.Error("the server ended the socket after the note")
	}
}

// A room that closes says nothing about its readers: 4403 would be final for them.
func TestFlood_ClosingRoomRefusesNobody(t *testing.T) {
	hub, room, _ := echoRoom(t, uuid.New())
	other := crdt.NewDoc()
	defer other.Close()
	u, err := other.ApplyTextDiff("x", "")
	if err != nil {
		t.Fatal(err)
	}
	hub.Close()
	if changed, err := room.WouldChange(u); changed || err != nil {
		t.Errorf("%v %v", changed, err)
	}
}

func TestFlood_BudgetOfASocket(t *testing.T) {
	hub, room, subs := echoRoom(t, uuid.New(), uuid.New())
	s := subs[0]
	big := EncodeSyncUpdate(make([]byte, sendBudget+1))
	small := EncodeSyncUpdate(make([]byte, sendBudget/4))
	drain := func() {
		t.Helper()
		for len(s.Out) > 0 {
			if m := <-s.Out; !isAnswer(m) {
				s.sent.bytes.Add(-int64(len(m)))
			}
		}
		if n := s.sent.bytes.Load(); n != 0 {
			t.Fatalf("%d bytes left over", n)
		}
	}
	if !s.push(big) || s.push(small) {
		t.Error("a message over the budget waits alone")
	}
	if !s.push(EncodeSyncStep2(make([]byte, sendBudget))) {
		t.Error("an answer has its own place")
	}
	drain()
	for i := 0; i < 3; i++ {
		if !s.push(small) {
			t.Fatalf("message %d", i)
		}
	}
	room.broadcast(small, subs[1])
	select {
	case <-s.Done:
	default:
		t.Error("a socket over its budget stays")
	}
	drain()
	one := hub.NewSubscriber(uuid.New())
	one.Out = make(chan []byte) // full
	if one.push(small) || one.sent.bytes.Load() != 0 {
		t.Error("a refused message counts")
	}
}

func TestFlood_Pacer(t *testing.T) {
	var p pacer
	now := time.Now()
	u := uuid.New()
	for round := 0; round < 5; round++ { // 32 sockets reconnect: a SyncStep1 and an echo each
		for i := 0; i < 2*DefaultMaxUserConnections; i++ {
			if w := p.take(u, now); w != 0 {
				t.Fatalf("round %d: waits %v", round, w)
			}
		}
		now = now.Add(100 * time.Millisecond)
	}
	for p.take(u, now) == 0 {
	}
	var longest time.Duration
	for i := 1; i < DefaultMaxUserConnections; i++ {
		longest = max(longest, p.take(u, now))
	}
	if longest > 2*time.Second || longest < time.Second {
		t.Errorf("the last of 32 sockets waits %v", longest)
	}
	if w := p.take(uuid.New(), now); w != 0 {
		t.Errorf("another user waits %v", w)
	}
	now = now.Add(time.Hour)
	for i := 0; i < 1200; i++ {
		p.take(uuid.New(), now.Add(time.Duration(i)*time.Second))
	}
	if len(p.users) > 1024 {
		t.Errorf("%d users are remembered", len(p.users))
	}

	// A socket that ends does not wait to the end.
	hub := NewHub(crdt.NewRegistry(newMemRepo()))
	defer hub.Close()
	s := hub.NewSubscriber(u)
	for i := 0; i < paceBurst+100*pacePerSec; i++ {
		hub.pacer.take(u, time.Now())
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); hub.pace(s) }()
	s.CloseSubscriber()
	wg.Wait()
}
