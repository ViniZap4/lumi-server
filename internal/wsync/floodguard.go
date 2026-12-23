package wsync

import (
	"errors"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gofiber/websocket/v2"
	"github.com/google/uuid"
)

// What one socket, and one user, can make the server hold and compute.

// writeTimeout ends a socket whose peer takes nothing for this long. A long message
// goes out in frames of writeChunk with a deadline each, so a slow peer has as long as
// it needs. Tests change it.
var writeTimeout = newLimit(30 * time.Second)

// socketBuffer is the kernel's send buffer of a socket. A deadline measures when the
// kernel takes bytes, not when the peer gets them: in a buffer that grew to megabytes
// there is no room for longer than writeTimeout while a slow peer empties it.
const socketBuffer = 256 << 10

// closeGrace is how long a socket is still read after its subscription ended: for the
// answer to a close frame, or for the edits that were on their way (stillHeard). Tests
// change it.
var closeGrace = newLimit(5 * time.Second)

// limit is a duration that can change while sockets read it.
type limit struct{ atomic.Int64 }

func newLimit(d time.Duration) *limit {
	l := &limit{}
	l.Store(int64(d))
	return l
}

func (l *limit) deadline() time.Time { return time.Now().Add(time.Duration(l.Load())) }

const (
	writeChunk = 64 << 10

	// sendBudget is how many bytes may wait in Out besides the one answer to a
	// SyncStep1. A message that is larger waits alone.
	sendBudget = 8 << 20

	// Answers to SyncStep1 and checks of a reader's update, per user. 32 sockets that
	// reconnect use 64 at once, and an Apple client that types asks 3 times a second.
	paceBurst  = 512
	pacePerSec = 16
)

// sendState counts what waits in a subscriber's Out.
type sendState struct {
	bytes atomic.Int64 // without the answer

	mu        sync.Mutex
	answering bool   // an answer to a SyncStep1 is in Out or on its way there
	owed      int    // SyncStep1 frames that came meanwhile
	owedSV    []byte // state vector of the last of them
}

// push queues msg, or returns false: Out is full, by messages or by bytes.
func (s *Subscriber) push(msg []byte) bool {
	n := int64(len(msg))
	if isAnswer(msg) {
		n = 0
	}
	if total := s.sent.bytes.Add(n); n > 0 && total > sendBudget && total != n {
		s.sent.bytes.Add(-n)
		return false
	}
	select {
	case s.Out <- msg:
		return true
	default:
		s.sent.bytes.Add(-n)
		return false
	}
}

// isAnswer tells the answer to a SyncStep1 from everything else in Out.
func isAnswer(msg []byte) bool {
	return len(msg) > 1 && msg[0] == byte(MessageSync) && msg[1] == byte(SyncStep2)
}

// answerStep1 sends sub what the doc has and sv has not. One answer at a time is held
// for a socket. Clients count the answers (LumiKit takes the nth one as proof that its
// nth SyncStep1 arrived), so each of the others gets its own, later and since the
// newest vector.
func (r *Room) answerStep1(sub *Subscriber, sv []byte) {
	st := &sub.sent
	st.mu.Lock()
	if st.answering {
		st.owed++
		st.owedSV = sv
		st.mu.Unlock()
		return
	}
	st.answering = true
	st.mu.Unlock()
	r.answer(sub, sv)
}

func (r *Room) answer(sub *Subscriber, sv []byte) {
	for {
		diff, err := r.doc.EncodeDiffSince(sv)
		if err == nil {
			if !sub.push(EncodeSyncStep2(diff)) {
				sub.CloseSubscriber()
			}
			return
		}
		// Not a state vector: no answer.
		var more bool
		if sv, more = sub.sent.next(); !more {
			return
		}
	}
}

// next takes the next SyncStep1 to answer once the last answer is out.
func (st *sendState) next() (sv []byte, more bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.owed == 0 {
		st.answering, st.owedSV = false, nil
		return nil, false
	}
	st.owed--
	return st.owedSV, true
}

var errEnded = errors.New("wsync: subscription ended")

// ended reports whether the server or the socket ended the subscription.
func (s *Subscriber) ended() bool {
	select {
	case <-s.Done:
		return true
	default:
		return false
	}
}

// stillHeard reports whether a frame that came is acted on. After a close code none
// is. When the subscription ended without one (a write failed, the queue was full) the
// edits already sent are taken until closeGrace ends: the tab may be gone, and the
// sender with it. Nobody is left to be answered, so nothing else is.
func (s *Subscriber) stillHeard(msg ParsedMessage) bool {
	if code, _ := s.CloseCode(); code != 0 {
		return false
	}
	return !s.ended() || !s.ReadOnly && msg.Type == MessageSync && msg.SyncSub != SyncStep1
}

// limitSocketBuffer sets socketBuffer on the TCP connection under c.
func limitSocketBuffer(c *websocket.Conn) {
	conn := c.NetConn()
	if h, ok := conn.(interface{ UnsafeConn() net.Conn }); ok { // fasthttp's hijacked one
		conn = h.UnsafeConn()
	}
	if tcp, ok := conn.(interface{ SetWriteBuffer(int) error }); ok {
		_ = tcp.SetWriteBuffer(socketBuffer)
	}
}

// alive gives the peer of an open socket another pongTimeout. Close does not end the
// read of a hijacked connection (fasthttp closes it when the handler returns), only
// this deadline does: once sub ended it is never moved later than closeGrace.
func alive(c *websocket.Conn, sub *Subscriber) error {
	err := c.SetReadDeadline(time.Now().Add(pongTimeout))
	if sub.ended() { // maybe since the caller looked: undo it
		err = c.SetReadDeadline(closeGrace.deadline())
	}
	return err
}

// sendQueued writes a message taken from sub.Out.
func sendQueued(c *websocket.Conn, room *Room, sub *Subscriber, msg []byte) error {
	// Pings wait for the end of a long message: that it moves shows a live peer.
	err := writeData(c, msg, func() error {
		if sub.ended() {
			return errEnded
		}
		return alive(c, sub)
	})
	if err != nil {
		return err
	}
	if !isAnswer(msg) {
		sub.sent.bytes.Add(-int64(len(msg)))
	} else if sv, more := sub.sent.next(); more {
		room.answer(sub, sv)
	}
	return nil
}

// writeData writes one binary message, and calls moved after each part of a long
// one, which may end it there.
// Only the goroutine that writes data calls it.
func writeData(c *websocket.Conn, msg []byte, moved func() error) error {
	if len(msg) <= writeChunk {
		_ = c.SetWriteDeadline(writeTimeout.deadline())
		return c.WriteMessage(websocket.BinaryMessage, msg)
	}
	w, err := c.NextWriter(websocket.BinaryMessage)
	if err != nil {
		return err
	}
	for len(msg) > 0 {
		n := min(len(msg), writeChunk)
		_ = c.SetWriteDeadline(writeTimeout.deadline())
		if _, err := w.Write(msg[:n]); err != nil {
			return err
		}
		msg = msg[n:]
		if moved != nil {
			if err := moved(); err != nil {
				return err
			}
		}
	}
	_ = c.SetWriteDeadline(writeTimeout.deadline())
	return w.Close()
}

// pacer is a token bucket per user. It makes a socket wait and never closes it: each
// socket waits for one token at a time, so with the cap of 32 sockets for 2 s at most.
type pacer struct {
	mu    sync.Mutex
	users map[uuid.UUID]*paceBucket
}

type paceBucket struct {
	tokens float64 // below zero: taken in advance
	at     time.Time
}

// take spends a token of user and returns how long to wait for it.
func (p *pacer) take(user uuid.UUID, now time.Time) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	refilled := func(b *paceBucket) float64 {
		return math.Min(paceBurst, b.tokens+now.Sub(b.at).Seconds()*pacePerSec)
	}
	b := p.users[user]
	if b == nil {
		if p.users == nil {
			p.users = map[uuid.UUID]*paceBucket{}
		}
		if len(p.users) >= 1024 {
			for u, old := range p.users {
				if refilled(old) >= paceBurst {
					delete(p.users, u)
				}
			}
		}
		b = &paceBucket{tokens: paceBurst, at: now}
		p.users[user] = b
	}
	b.tokens, b.at = refilled(b)-1, now
	if b.tokens >= 0 {
		return 0
	}
	return time.Duration(-b.tokens / pacePerSec * float64(time.Second))
}

// pace holds a socket's reader until its user has a token, or the socket ends.
func (h *Hub) pace(sub *Subscriber) {
	wait := h.pacer.take(sub.UserID, time.Now())
	if wait <= 0 {
		return
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
	case <-sub.Done:
	}
}
