package wsync

import (
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Awareness handling (CRDT client protocol §10 S7).
//
// y-protocols clients (web/y-websocket) send lib0 awareness updates. The
// server keeps a small per-room register (clientID → clock, state, the
// subscriber that originated it), like the reference y-websocket server,
// so that when a subscriber leaves it can broadcast a VALID awareness
// update that retires its clients (clock+1, state null) and so it can
// answer QueryAwareness.
//
// The legacy Apple client sends a JSON PresenceState object inside the
// awareness frame instead. JSON frames are relayed only to other legacy
// subscribers, and lib0 frames only to non-legacy ones, so neither
// dialect receives a payload it cannot decode. The legacy JSON "left"
// frame is likewise sent only to legacy subscribers.
//
// Every y-websocket client sends each awareness update that it receives back to
// the server. Such an echo carries a clock that the register has, and goes no
// further: with n people in a room one update would be n-1 frames for each.

const (
	dialectUnknown int32 = iota
	dialectYjs
	dialectLegacyJSON
)

// maxAwarenessClients bounds the per-room register. A client that finds it full
// is not shown: its echoes could not be told from its updates.
const maxAwarenessClients = 1024

// maxAwarenessNumber is above the ids and clocks that are taken: a JavaScript client
// reads no larger number, and refuses the whole frame, and one that counts on from
// the largest of 64 bits stops.
const maxAwarenessNumber = 1<<53 - 1

// maxAwarenessGone bounds each half of the memory of clients that left.
const maxAwarenessGone = 512

// awarenessTracker records the awareness dialect a subscriber speaks.
type awarenessTracker struct {
	dialect atomic.Int32
}

type awEntry struct {
	clock uint64
	state string // JSON text; "null" means removed
	owner *Subscriber
}

// awGone is the last clock of a client that left, for echoes that come later.
type awGone struct {
	clock uint64
	user  uuid.UUID
}

// AwarenessEntry is one decoded record of a y-protocols awareness update.
type AwarenessEntry struct {
	ClientID uint64
	Clock    uint64
	State    string // JSON; "null" = client removed
}

var errBadAwareness = errors.New("wsync: malformed awareness update")

// DecodeAwarenessUpdate parses a lib0 awareness update. It must consume
// the whole buffer.
func DecodeAwarenessUpdate(b []byte) ([]AwarenessEntry, error) {
	n, off, err := readVarUint(b)
	if err != nil {
		return nil, errBadAwareness
	}
	if n > uint64(len(b)) {
		return nil, errBadAwareness
	}
	out := make([]AwarenessEntry, 0, n)
	for i := uint64(0); i < n; i++ {
		client, k, err := readVarUint(b[off:])
		if err != nil {
			return nil, errBadAwareness
		}
		off += k
		clock, k, err := readVarUint(b[off:])
		if err != nil {
			return nil, errBadAwareness
		}
		off += k
		state, k, err := readVarBytes(b[off:])
		if err != nil || !utf8.Valid(state) {
			return nil, errBadAwareness
		}
		off += k
		out = append(out, AwarenessEntry{ClientID: client, Clock: clock, State: string(state)})
	}
	if off != len(b) {
		return nil, errBadAwareness
	}
	return out, nil
}

// EncodeAwarenessUpdate is the inverse of DecodeAwarenessUpdate.
func EncodeAwarenessUpdate(entries []AwarenessEntry) []byte {
	out := writeVarUint(nil, uint64(len(entries)))
	for _, e := range entries {
		out = writeVarUint(out, e.ClientID)
		out = writeVarUint(out, e.Clock)
		out = writeVarBytes(out, []byte(e.State))
	}
	return out
}

// handleAwareness records and relays an inbound awareness frame body.
func (r *Room) handleAwareness(body []byte, from *Subscriber) {
	if entries, err := DecodeAwarenessUpdate(body); err == nil {
		first := from.aw.dialect.CompareAndSwap(dialectUnknown, dialectYjs)
		fresh := r.recordAwareness(entries, from, first && len(entries) == 1)
		if len(fresh) == 0 {
			return
		}
		r.broadcastFiltered(EncodeAwareness(EncodeAwarenessUpdate(fresh)), from, func(s *Subscriber) bool {
			return s.aw.dialect.Load() != dialectLegacyJSON
		})
		return
	}
	if len(body) > 0 && body[0] == '{' && json.Valid(body) {
		from.aw.dialect.CompareAndSwap(dialectUnknown, dialectLegacyJSON)
		r.broadcastFiltered(EncodeAwareness(body), from, func(s *Subscriber) bool {
			return s.aw.dialect.Load() == dialectLegacyJSON
		})
		return
	}
	// Neither dialect: drop rather than poison peers' decoders.
}

// recordAwareness takes entries into the register and returns those that are new.
// A state is new when its clock is higher than the last one known of its client,
// also of one that left, or when nothing is known of it. A "null" is new only from
// the socket that owns the client, with the clock that it had (y-websocket leaves
// so) or a higher one: peers say the same of who was silent for a while. hello: the
// frame is the socket's first one and has one client, which is how a client names
// itself when it connects.
func (r *Room) recordAwareness(entries []AwarenessEntry, from *Subscriber, hello bool) (fresh []AwarenessEntry) {
	r.awMu.Lock()
	defer r.awMu.Unlock()
	if r.aw == nil {
		r.aw = map[uint64]*awEntry{}
	}
	for _, e := range entries {
		if e.ClientID > maxAwarenessNumber || e.Clock >= maxAwarenessNumber {
			continue
		}
		e.State = strings.TrimSpace(e.State) // " null" is a null too
		cur, ok := r.aw[e.ClientID]
		switch {
		case ok && e.State == "null":
			if cur.owner != from || e.Clock < cur.clock {
				continue
			}
			r.retireLocked(e.ClientID, e.Clock, from.UserID)
			fresh = append(fresh, e)
			continue
		case e.State == "null": // left already, or never seen
			continue
		case ok:
			if e.Clock <= cur.clock {
				if hello && e.Clock == cur.clock && cur.owner.UserID == from.UserID {
					// The client is back before its old socket is gone: that
					// one does not take it along when it closes.
					cur.owner = from
				}
				continue
			}
		default:
			if len(r.aw) >= maxAwarenessClients {
				continue
			}
			g, left := r.gone[e.ClientID]
			if !left {
				g, left = r.goneOld[e.ClientID]
			}
			if left && e.Clock <= g.clock && !(hello && g.user == from.UserID) {
				continue
			}
		}
		if !json.Valid([]byte(e.State)) {
			continue // no client can read the frame that it is in
		}
		// The first subscriber to deliver a newer clock is the originator:
		// peers re-broadcasting it carry the same clock.
		r.aw[e.ClientID] = &awEntry{clock: e.Clock, state: e.State, owner: from}
		fresh = append(fresh, e)
	}
	return fresh
}

// retireLocked takes a client out of the register and remembers its clock. Under
// awMu.
func (r *Room) retireLocked(id, clock uint64, user uuid.UUID) {
	delete(r.aw, id)
	if r.gone == nil || len(r.gone) >= maxAwarenessGone {
		r.gone, r.goneOld = map[uint64]awGone{}, r.gone
	}
	r.gone[id] = awGone{clock, user}
}

// queryAwareness answers a QueryAwareness with every known state.
func (r *Room) queryAwareness(to *Subscriber) {
	r.awMu.Lock()
	entries := make([]AwarenessEntry, 0, len(r.aw))
	for id, e := range r.aw {
		entries = append(entries, AwarenessEntry{ClientID: id, Clock: e.clock, State: e.state})
	}
	r.awMu.Unlock()
	if len(entries) == 0 {
		return
	}
	select {
	case to.Out <- EncodeAwareness(EncodeAwarenessUpdate(entries)):
	default:
	}
}

// broadcastPresenceLeave retires the departed subscriber's awareness
// clients: a y-protocols update with clock+1 and state null (what
// awarenessProtocol.removeAwarenessStates produces) for y-protocols
// peers, and the legacy JSON {"left":true} frame for legacy peers.
func (r *Room) broadcastPresenceLeave(sub *Subscriber) {
	r.awMu.Lock()
	var gone []AwarenessEntry
	for id, e := range r.aw {
		if e.owner == sub {
			gone = append(gone, AwarenessEntry{ClientID: id, Clock: e.clock + 1, State: "null"})
			r.retireLocked(id, e.clock+1, sub.UserID)
		}
	}
	r.awMu.Unlock()
	if len(gone) > 0 {
		r.broadcastFiltered(EncodeAwareness(EncodeAwarenessUpdate(gone)), sub, func(s *Subscriber) bool {
			return s.aw.dialect.Load() != dialectLegacyJSON
		})
	}

	if sub.ClientID == uuid.Nil {
		return
	}
	payload, err := json.Marshal(struct {
		ClientID    string `json:"client_id"`
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Color       string `json:"color"`
		Left        bool   `json:"left"`
	}{ClientID: sub.ClientID.String(), Left: true})
	if err != nil {
		return
	}
	r.broadcastFiltered(EncodeAwareness(payload), sub, func(s *Subscriber) bool {
		return s.aw.dialect.Load() == dialectLegacyJSON
	})
}
