package wsync

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/crdt"
)

// DefaultIdleTTL is how long a Room with no subscribers may sit in the
// Hub before being evicted (doc closed, entry removed). Five minutes
// matches a typical "user opened a note in the background tab and is
// going to come back" window.
const DefaultIdleTTL = 5 * time.Minute

// DefaultSendBuffer is the per-subscriber outbound channel depth. Slow
// clients that block longer than this many queued messages are dropped.
const DefaultSendBuffer = 256

// DefaultMaxUserConnections is the per-user concurrent WS cap. Past
// this, TryAcquireUserSlot returns false and the upgrade handler
// closes with a "policy violation" code (1008, terminal for clients).
// Every open pane, board and canvas holds one socket, and one person
// often runs the web app in two tabs plus the Mac app (whose split
// panes and pooled sessions add up): 10 was hit in normal use and the
// refused view stopped syncing for good. 32 keeps the DoS bound
// (goroutines + a 256-frame buffer each) while covering real use.
const DefaultMaxUserConnections = 32

// DefaultMirrorDebounce is the per-room delay between the last
// CRDT update and the FS mirror write. Sized to coalesce a sustained
// typing burst (each Yjs op arrives independently) into a single FS
// write per ~500 ms while keeping the file freshness window short
// enough for TUI / apple clients tailing the dir to feel responsive.
const DefaultMirrorDebounce = 500 * time.Millisecond

// loadTimeout bounds a room's initial LoadDoc. The load runs on the
// hub's root context, not the first caller's, so one cancelled HTTP
// request cannot fail the load for every concurrent waiter.
const loadTimeout = 30 * time.Second

// mirrorFlushTimeout bounds the synchronous mirror run during eviction
// and hub shutdown (the root context may already be cancelled there).
const mirrorFlushTimeout = 5 * time.Second

// Origin labels recorded in note_yjs_updates.origin_kind when an
// update arrives over this transport.
const OriginLive = "web"

// OriginFSWatcher is the origin_kind tag for updates originating from
// the external filesystem watcher. Distinct from OriginLive so the
// audit log shows "user edited via Finder/$EDITOR" separately from
// "user edited via web client". FS-origin updates never schedule the
// disk mirror (the file already holds the change).
const OriginFSWatcher = "fs-watcher"

// FSMirrorFunc writes the current CRDT text back to the on-disk
// markdown file. Wired in main.go to notes.Service.WriteBodyFromCRDT.
// Nil means "no mirror" — useful for tests and for deployments that
// do not yet have notes.Service in the dep graph.
type FSMirrorFunc func(ctx context.Context, vaultID uuid.UUID, noteID, text string) error

// MirrorMode selects what happens to the on-disk file after a change.
type MirrorMode int

const (
	// MirrorDebounced schedules the room's debounced mirror (live edits,
	// federation updates).
	MirrorDebounced MirrorMode = iota
	// MirrorNow writes the file synchronously before returning (REST
	// writes, so the response reflects what is on disk).
	MirrorNow
	// MirrorNone skips the mirror (fs-watcher input: the file is the
	// source of the change).
	MirrorNone
)

// ApplyOptions describes the provenance of a mutation routed through the
// Hub's authoritative document.
type ApplyOptions struct {
	// Actor is recorded as note_yjs_updates.origin_user_id (uuid.Nil for
	// system writes).
	Actor uuid.UUID
	// Origin is note_yjs_updates.origin_kind ("web", "tui", "fs-watcher",
	// "federation:<peer>", …). It also drives federation echo suppression.
	Origin string
	// Mirror selects the disk-mirror behaviour.
	Mirror MirrorMode
	// WantText fills ApplyResult.Text and ApplyResult.StateVector (read
	// under the room lock, right after the change). Off by default: the
	// full text copy and state-vector encode are wasted work on the hot
	// paths (live WS edits, relay), which discard them.
	WantText bool
	// ChangesetID is recorded as note_yjs_updates.changeset_id: the
	// changeset (SPEC-OPS §12) an executor write belongs to. Empty for
	// every other writer.
	ChangesetID string
	// WantState fills ApplyResult.State (full encoded doc right after the
	// change, read under the room lock). Off by default: encoding the
	// whole doc is wasted work on hot paths (relay, live edits).
	WantState bool
	// Recommit commits, broadcasts and mirrors the update also when the doc
	// has it already. For a request that may be a repeat: its first run may
	// have failed after the doc took the change, at the commit or at the
	// disk mirror, and "nothing changed" would then report as saved what is
	// not. An empty update stays a no-op.
	Recommit bool
}

// ApplyResult reports the outcome of a mutation on the authoritative doc.
type ApplyResult struct {
	// Changed is false when the update/text was a no-op (nothing
	// persisted, broadcast or mirrored).
	Changed bool
	// Update is the lib0-v1 update that was applied (nil when !Changed).
	Update []byte
	// Text and StateVector describe the document right after the change;
	// only set when ApplyOptions.WantText.
	Text        string
	StateVector []byte
	// State is the full lib0-v1 encoded doc after the change; only set
	// when ApplyOptions.WantState.
	State []byte
	// MirrorErr is set when Mirror==MirrorNow and the disk write failed;
	// the CRDT change itself is persisted and broadcast regardless.
	MirrorErr error
}

// ErrHubClosed is returned once the Hub has been shut down.
var ErrHubClosed = errors.New("wsync: hub is closed")

// errRoomEvicted is returned for a mutation on a room that was evicted
// or dropped while the caller held it.
var errRoomEvicted = errors.New("wsync: room evicted")

// Room is the per-note collaboration channel: it owns the single
// authoritative in-memory *crdt.Doc for the note while anyone (a WS
// subscriber or a transient REST/fs-watcher/federation writer) holds it,
// fans updates out to subscribers, and persists each change exactly once
// through the CRDT registry.
type Room struct {
	vaultID uuid.UUID
	noteID  string

	// ready is closed once doc/loadErr are set.
	ready   chan struct{}
	doc     *crdt.Doc
	loadErr error

	// refs counts subscribers plus transient holders. Guarded by hub.mu.
	refs int
	// dropped marks a room removed by DropNote while still referenced:
	// the last release shuts it down. Guarded by hub.mu.
	dropped bool
	// idleTimer is guarded by hub.mu.
	idleTimer *time.Timer

	subs       map[*Subscriber]struct{}
	subsMu     sync.RWMutex
	hub        *Hub
	persistCtx context.Context

	// opMu serialises mutations: apply → enqueue for group commit, so the
	// update log order matches the apply order and the no-op check cannot
	// interleave with another writer. The commit itself (and the
	// broadcast that follows it) happens outside opMu, so several writers
	// of one note can share a batch.
	opMu    sync.Mutex
	evicted atomic.Bool
	// served is set once a WebSocket subscriber joined (the room then
	// lingers after its last release).
	served atomic.Bool

	// Commit sequencing: applied counts updates handed to the group
	// committer, settled the ones whose commit finished (durably or with
	// an error). Guarded by seqMu; settledCh is non-nil while someone
	// waits for settled to advance.
	seqMu     sync.Mutex
	applied   uint64
	settled   uint64
	settledCh chan struct{}

	// Update-log counters, seeded from the load and bumped per commit, so
	// the hot path never COUNTs the log (research 03 b.2 #3). They may
	// drift slightly; MaybeCompact verifies before compacting.
	logCount atomic.Int64
	logBytes atomic.Int64
	// compactMu is held for a whole compaction (DropNote waits on it);
	// compacting keeps at most one in flight; repair asks the next one to
	// run regardless of size because an append failed after the update
	// was already applied to the doc.
	compactMu  sync.Mutex
	compacting atomic.Bool
	repair     atomic.Bool

	// awareness register (presence.go)
	awMu sync.Mutex
	aw   map[uint64]*awEntry
	// gone are the clients that left lately, in two halves: the older one is
	// forgotten when the newer one is full (retireLocked).
	gone, goneOld map[uint64]awGone

	mirrorTimer *time.Timer
	mirrorGen   uint64
	mirrorMu    sync.Mutex
	// mirrorWriteMu serialises disk-mirror writes; each reads the doc
	// text inside it, so the last write always carries the newest text.
	mirrorWriteMu sync.Mutex

	probeMu sync.Mutex // one WouldChange at a time
}

// Subscriber represents a single WebSocket connection within a Room.
// Out is the outbound message queue: writers should push, the connection
// pump goroutine ranges over it. Done closes when the subscriber should
// stop.
//
// ClientID is the per-session presence identity declared by the client
// at connect time via the `?client_id=<uuid>` query param (legacy JSON
// presence, Apple client). Optional.
type Subscriber struct {
	UserID   uuid.UUID
	ClientID uuid.UUID
	Out      chan []byte
	Done     chan struct{}
	doneCh   sync.Once

	// closeCode/closeReason are set (before Done closes) when the server
	// ends the subscription for a reason the client must see as a close
	// code, e.g. 4404 when the note is deleted.
	closeMu     sync.Mutex
	closeCode   int
	closeReason string

	aw   awarenessTracker
	sent sendState // floodguard.go

	// ReadOnly marks a read-ticket socket: it receives the doc and live
	// updates and never writes (any changing update closes it, 4403).
	ReadOnly bool
}

// CloseSubscriber closes Done idempotently so the pump goroutine can exit.
func (s *Subscriber) CloseSubscriber() {
	s.doneCh.Do(func() { close(s.Done) })
}

// CloseWithCode records a WebSocket close code for the connection pump to
// send, then closes Done. The first recorded code wins.
func (s *Subscriber) CloseWithCode(code int, reason string) {
	s.closeMu.Lock()
	if s.closeCode == 0 {
		s.closeCode, s.closeReason = code, reason
	}
	s.closeMu.Unlock()
	s.CloseSubscriber()
}

// CloseCode returns the code recorded by CloseWithCode (0 when none).
func (s *Subscriber) CloseCode() (int, string) {
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	return s.closeCode, s.closeReason
}

// Hub indexes rooms by (vault_id, note_id) so every reader and writer of
// a note shares a single in-memory doc. Also tracks per-user concurrent
// connection counts so a single user cannot exhaust server goroutines or
// memory by opening thousands of WS sessions.
//
// Invariant (CRDT client protocol §10 S2): every mutation of a note's
// CRDT — live WS, REST /diff and PATCH body, fs-watcher, federation —
// goes through Hub.ApplyUpdate / Hub.ApplyText (or a Room method), never
// through a doc loaded separately from storage. That keeps live clients
// informed and stops the debounced mirror from writing stale text.
type Hub struct {
	registry *crdt.Registry

	mu      sync.Mutex
	rooms   map[string]*Room
	idleTTL time.Duration
	sendBuf int
	rootCtx context.Context
	rootCxl context.CancelFunc
	closed  atomic.Bool

	slotsMu      sync.Mutex
	userSlots    map[uuid.UUID]int
	maxUserSlots int

	mirrorMu       sync.RWMutex
	mirrorFn       FSMirrorFunc
	mirrorDebounce time.Duration

	// bumps coalesces content-change notifications per note (feed seq).
	bumps *coalescer

	// writeGuard vetoes a mutation before it touches the doc (mirror
	// vaults accept only federation origins). nil allows everything.
	writeGuard WriteGuard

	pacer pacer // floodguard.go

	// gc holds the adaptive group committers for update-log appends; a
	// note always maps to the same one (gcFor), which keeps its order.
	gc         []*groupCommitter
	gcShards   int
	gcMaxDelay time.Duration
	gcMaxBatch int
	gcObserve  func(size int, linger time.Duration)
}

// WriteGuard decides whether a mutation with the given origin may change a
// note of vaultID. A non-nil error refuses it; nothing is applied.
type WriteGuard func(vaultID uuid.UUID, origin string) error

// WithWriteGuard installs a WriteGuard at construction.
func WithWriteGuard(g WriteGuard) HubOption {
	return func(h *Hub) { h.writeGuard = g }
}

// guard runs the write guard (nil-safe).
func (h *Hub) guard(vaultID uuid.UUID, origin string) error {
	if h.writeGuard == nil {
		return nil
	}
	return h.writeGuard(vaultID, origin)
}

// HubOption configures Hub at construction.
type HubOption func(*Hub)

// WithIdleTTL overrides the default idle eviction window.
func WithIdleTTL(d time.Duration) HubOption {
	return func(h *Hub) { h.idleTTL = d }
}

// WithSendBuffer overrides the default per-subscriber outbound buffer.
func WithSendBuffer(n int) HubOption {
	return func(h *Hub) { h.sendBuf = n }
}

// WithMaxUserConnections overrides the default per-user WS connection
// cap. Use 0 to disable the cap entirely (not recommended in
// production).
func WithMaxUserConnections(n int) HubOption {
	return func(h *Hub) { h.maxUserSlots = n }
}

// WithFSMirror installs an FS-mirror callback at construction. Equivalent
// to calling SetFSMirror right after NewHub.
func WithFSMirror(fn FSMirrorFunc) HubOption {
	return func(h *Hub) { h.mirrorFn = fn }
}

// WithMirrorDebounce overrides DefaultMirrorDebounce.
func WithMirrorDebounce(d time.Duration) HubOption {
	return func(h *Hub) { h.mirrorDebounce = d }
}

// SetFSMirror swaps the active FS-mirror callback. Safe at runtime;
// nil disables mirroring.
func (h *Hub) SetFSMirror(fn FSMirrorFunc) {
	h.mirrorMu.Lock()
	h.mirrorFn = fn
	h.mirrorMu.Unlock()
}

func (h *Hub) mirror() FSMirrorFunc {
	h.mirrorMu.RLock()
	defer h.mirrorMu.RUnlock()
	return h.mirrorFn
}

// NewHub constructs a Hub backed by the supplied CRDT registry.
func NewHub(registry *crdt.Registry, opts ...HubOption) *Hub {
	if registry == nil {
		panic("wsync.NewHub: registry is required")
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &Hub{
		registry:       registry,
		rooms:          make(map[string]*Room),
		idleTTL:        DefaultIdleTTL,
		sendBuf:        DefaultSendBuffer,
		rootCtx:        ctx,
		rootCxl:        cancel,
		userSlots:      make(map[uuid.UUID]int),
		maxUserSlots:   DefaultMaxUserConnections,
		mirrorDebounce: DefaultMirrorDebounce,
		gcMaxDelay:     DefaultGroupCommitMaxDelay,
		gcMaxBatch:     DefaultGroupCommitMaxBatch,
		gcShards:       DefaultGroupCommitShards,
	}
	for _, o := range opts {
		o(h)
	}
	if h.gcShards < 1 {
		h.gcShards = 1
	}
	h.gc = make([]*groupCommitter, h.gcShards)
	for i := range h.gc {
		h.gc[i] = newGroupCommitter(registry, h.gcMaxDelay, h.gcMaxBatch, h.gcObserve)
	}
	return h
}

// Close evicts every room and stops accepting new joins. Updates already
// queued for group commit are written first, then pending debounced
// mirrors are flushed. Active subscribers are signalled via their Done
// channels; their pump goroutines should exit promptly.
func (h *Hub) Close() {
	if !h.closed.CompareAndSwap(false, true) {
		return
	}
	h.rootCxl()
	for _, c := range h.gc {
		c.close()
	}
	h.bumps.close()
	h.mu.Lock()
	rooms := make([]*Room, 0, len(h.rooms))
	for _, r := range h.rooms {
		if r.idleTimer != nil {
			r.idleTimer.Stop()
			r.idleTimer = nil
		}
		r.evicted.Store(true)
		rooms = append(rooms, r)
	}
	h.rooms = map[string]*Room{}
	h.mu.Unlock()
	for _, r := range rooms {
		r.shutdown()
	}
}

func roomKey(vaultID uuid.UUID, noteID string) string {
	return vaultID.String() + "/" + noteID
}

// acquire returns the note's room, loading the doc on first use, and
// takes a reference on it. Exactly one LoadDoc runs per room; concurrent
// acquirers wait for it. Pair with release.
func (h *Hub) acquire(ctx context.Context, vaultID uuid.UUID, noteID string) (*Room, error) {
	if h.closed.Load() {
		return nil, ErrHubClosed
	}
	key := roomKey(vaultID, noteID)

	h.mu.Lock()
	if h.closed.Load() {
		h.mu.Unlock()
		return nil, ErrHubClosed
	}
	room, ok := h.rooms[key]
	if ok {
		room.refs++
		if room.idleTimer != nil {
			room.idleTimer.Stop()
			room.idleTimer = nil
		}
		h.mu.Unlock()
		select {
		case <-room.ready:
		case <-ctx.Done():
			h.release(room, false)
			return nil, ctx.Err()
		}
		if room.loadErr != nil {
			h.release(room, false)
			return nil, room.loadErr
		}
		return room, nil
	}
	room = &Room{
		vaultID:    vaultID,
		noteID:     noteID,
		ready:      make(chan struct{}),
		refs:       1,
		subs:       make(map[*Subscriber]struct{}),
		hub:        h,
		persistCtx: h.rootCtx,
	}
	h.rooms[key] = room
	h.mu.Unlock()

	loadCtx, cancel := context.WithTimeout(h.rootCtx, loadTimeout)
	doc, stats, err := h.registry.LoadDocStats(loadCtx, vaultID, noteID)
	cancel()
	if err != nil {
		room.loadErr = err
		h.mu.Lock()
		if h.rooms[key] == room {
			delete(h.rooms, key)
		}
		room.evicted.Store(true)
		h.mu.Unlock()
		close(room.ready)
		return nil, err
	}
	room.doc = doc
	room.logCount.Store(stats.Count)
	room.logBytes.Store(stats.Bytes)
	close(room.ready)
	return room, nil
}

// retain takes an extra reference on a room that is still registered and
// live (background work such as a compaction), so it is not evicted and
// its doc not closed underneath. Pair with release.
func (h *Hub) retain(room *Room) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if room.evicted.Load() || h.rooms[roomKey(room.vaultID, room.noteID)] != room {
		return false
	}
	room.refs++
	if room.idleTimer != nil {
		room.idleTimer.Stop()
		room.idleTimer = nil
	}
	return true
}

// release drops a reference. When the last one goes, a room that served
// WS subscribers lingers for idleTTL (cheap reconnects); a room held only
// by a transient writer is evicted right away (flushing any pending
// mirror), so bulk REST/fs-watcher traffic does not pin docs in memory.
func (h *Hub) release(room *Room, linger bool) {
	key := roomKey(room.vaultID, room.noteID)
	h.mu.Lock()
	room.refs--
	if room.dropped && room.refs == 0 && room.loadErr == nil {
		room.dropped = false // shut down exactly once
		h.mu.Unlock()
		room.shutdown()
		return
	}
	if room.refs > 0 || h.rooms[key] != room || room.loadErr != nil {
		h.mu.Unlock()
		return
	}
	if linger && h.idleTTL > 0 {
		if room.idleTimer != nil {
			room.idleTimer.Stop()
		}
		room.idleTimer = time.AfterFunc(h.idleTTL, func() { h.tryEvict(room) })
		h.mu.Unlock()
		return
	}
	delete(h.rooms, key)
	room.evicted.Store(true)
	h.mu.Unlock()
	room.shutdown()
}

// tryEvict evicts room if it is still idle and still registered.
func (h *Hub) tryEvict(room *Room) {
	key := roomKey(room.vaultID, room.noteID)
	h.mu.Lock()
	if room.refs > 0 || h.rooms[key] != room {
		h.mu.Unlock()
		return
	}
	delete(h.rooms, key)
	room.idleTimer = nil
	room.evicted.Store(true)
	h.mu.Unlock()
	room.shutdown()
}

// DropNote ends the note's in-memory CRDT history, if a room holds one.
// Called when the note is deleted (and defensively before a note id is
// seeded again), so a lingering room can never serve — or persist onto
// the new note — the previous lineage's doc (protocol §12). The room is
// unregistered at once (the next acquirer loads the new history), its
// pending debounced mirror is discarded (the file now belongs to nobody
// or to the new note), every subscriber is closed with code/reason, and
// the doc is closed once the last in-flight holder releases it.
func (h *Hub) DropNote(vaultID uuid.UUID, noteID string, code int, reason string) {
	h.DropNoteFor(vaultID, noteID, func(uuid.UUID) (int, string) { return code, reason })
}

// DropNoteFor is DropNote with a close code chosen per subscriber's user
// (a re-key: 4404 "rekeyed" for those who still see the note, 4410 for
// those who lost it, docs/SPEC-ENTERPRISE.md §8.7).
func (h *Hub) DropNoteFor(vaultID uuid.UUID, noteID string, pick func(userID uuid.UUID) (int, string)) {
	key := roomKey(vaultID, noteID)
	h.mu.Lock()
	room := h.rooms[key]
	if room == nil {
		h.mu.Unlock()
		return
	}
	delete(h.rooms, key)
	room.evicted.Store(true)
	if room.idleTimer != nil {
		room.idleTimer.Stop()
		room.idleTimer = nil
	}
	idle := room.refs == 0
	if !idle {
		room.dropped = true
	}
	h.mu.Unlock()

	// Let writes of this history finish before the caller starts the next
	// one (ResetNote, delete + recreate): an apply already past its
	// eviction check enqueues under opMu, so after taking opMu once every
	// such write is queued; wait for those commits, then for an in-flight
	// compaction, so no row or snapshot of the old history lands later.
	room.opMu.Lock()
	room.opMu.Unlock() //nolint:staticcheck // empty critical section is the barrier
	settleCtx, cancel := context.WithTimeout(context.Background(), mirrorFlushTimeout)
	_ = room.waitSettled(settleCtx)
	cancel()
	room.compactMu.Lock()
	room.compactMu.Unlock() //nolint:staticcheck // barrier

	room.mirrorMu.Lock()
	if room.mirrorTimer != nil {
		room.mirrorTimer.Stop()
		room.mirrorTimer = nil
	}
	room.mirrorMu.Unlock()

	room.subsMu.RLock()
	subs := make([]*Subscriber, 0, len(room.subs))
	for sub := range room.subs {
		subs = append(subs, sub)
	}
	room.subsMu.RUnlock()
	codes := map[uuid.UUID][2]any{}
	for _, sub := range subs {
		c, ok := codes[sub.UserID]
		if !ok {
			code, reason := pick(sub.UserID)
			c = [2]any{code, reason}
			codes[sub.UserID] = c
		}
		sub.CloseWithCode(c[0].(int), c[1].(string))
	}
	if idle {
		room.shutdown()
	}
}

// Prewarm loads the note's room (running lazy init if the note was never
// seeded) and lets it linger for the idle TTL, so a WebSocket join that
// follows (ws-ticket → upgrade) finds the doc — and the note's CRDT
// epoch — already settled.
func (h *Hub) Prewarm(ctx context.Context, vaultID uuid.UUID, noteID string) error {
	room, err := h.acquire(ctx, vaultID, noteID)
	if err != nil {
		return err
	}
	h.release(room, true)
	return nil
}

// Join attaches sub to the (vault_id, note_id) room, loading the doc
// from persistent storage on first connection. Returns the room so the
// caller can drive the Yjs handshake (server-side SyncStep1 + reading
// the client's incoming messages). The caller is responsible for
// calling Leave when the subscriber disconnects.
func (h *Hub) Join(ctx context.Context, vaultID uuid.UUID, noteID string, sub *Subscriber) (*Room, error) {
	room, err := h.acquire(ctx, vaultID, noteID)
	if err != nil {
		return nil, err
	}
	room.subsMu.Lock()
	room.subs[sub] = struct{}{}
	room.subsMu.Unlock()
	room.served.Store(true)
	return room, nil
}

// Leave detaches the subscriber and starts the idle timer if it was the
// last holder. Remaining subscribers receive an awareness update that
// removes the departed client's awareness entries (see presence.go).
func (h *Hub) Leave(room *Room, sub *Subscriber) {
	if room == nil || sub == nil {
		return
	}
	room.subsMu.Lock()
	_, present := room.subs[sub]
	delete(room.subs, sub)
	room.subsMu.Unlock()
	sub.CloseSubscriber()
	if !present {
		return
	}
	room.broadcastPresenceLeave(sub)
	h.release(room, true)
}

// RoomIfActive returns the live Room for (vaultID, noteID) without
// creating one, or nil. Read-only callers may use it; mutations must use
// ApplyUpdate / ApplyText so they are serialised with live traffic.
func (h *Hub) RoomIfActive(vaultID uuid.UUID, noteID string) *Room {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.rooms[roomKey(vaultID, noteID)]
	if r == nil {
		return nil
	}
	select {
	case <-r.ready:
		if r.loadErr != nil {
			return nil
		}
		return r
	default:
		return nil
	}
}

// LiveText returns the text of the note's live doc when a room holds it
// (ok=false otherwise; nothing is loaded). The doc is the authority and
// the .md file trails it by the mirror debounce, so readers that react to
// the change feed (which moves at commit) must prefer this.
func (h *Hub) LiveText(vaultID uuid.UUID, noteID string) (string, bool) {
	room := h.RoomIfActive(vaultID, noteID)
	if room == nil {
		return "", false
	}
	text, err := room.doc.Text()
	if err != nil {
		return "", false
	}
	return text, true
}

// ApplyUpdate merges a lib0-v1 update into the note's authoritative doc
// (the live room's doc when one is active, else a transiently loaded one
// registered as the room for the duration), persists it once, broadcasts
// it to every live subscriber and mirrors per opts. No-op updates change
// nothing and report Changed=false.
func (h *Hub) ApplyUpdate(ctx context.Context, vaultID uuid.UUID, noteID string, update []byte, opts ApplyOptions) (ApplyResult, error) {
	room, err := h.acquire(ctx, vaultID, noteID)
	if err != nil {
		return ApplyResult{}, err
	}
	defer h.release(room, false)
	return room.applyUpdate(update, nil, opts)
}

// ApplyText replaces the note's text with newText, expressed as minimal
// ranged ops against the authoritative doc's current text (LWW for any
// part the caller did not see — callers must only use it where that is
// the intended semantics: fs-watcher input, PATCH body, or a /diff whose
// base matches the current state).
//
// When expectSV is non-nil the write happens only if the doc's current
// state vector equals it; otherwise crdt.ErrBaseMismatch is returned and
// nothing changes. The check and the write are atomic.
func (h *Hub) ApplyText(ctx context.Context, vaultID uuid.UUID, noteID, newText string, expectSV []byte, opts ApplyOptions) (ApplyResult, error) {
	room, err := h.acquire(ctx, vaultID, noteID)
	if err != nil {
		return ApplyResult{}, err
	}
	defer h.release(room, false)
	return room.applyText(newText, expectSV, opts)
}

// View runs fn against the note's authoritative doc for reading (state
// vector, diff, text, full state). fn must not mutate the doc.
//
// View first waits until every update applied before the call has
// settled in the group commit, so a state vector read here never covers
// an update that is still on its way to Postgres. That keeps the REST
// state-vector acknowledgement of offline edits (CRDT client protocol
// §12.6) a proof of durability.
func (h *Hub) View(ctx context.Context, vaultID uuid.UUID, noteID string, fn func(*crdt.Doc) error) error {
	room, err := h.acquire(ctx, vaultID, noteID)
	if err != nil {
		return err
	}
	defer h.release(room, false)
	if err := room.waitSettled(ctx); err != nil {
		return err
	}
	return fn(room.doc)
}

// HoldText runs fn with the note's current text while nobody can change it:
// what fn decides from the text still holds when it returns. fn may read the
// note (View), and must neither write its text nor end its history (DropNote):
// both wait for the lock that is held here.
func (h *Hub) HoldText(ctx context.Context, vaultID uuid.UUID, noteID string, fn func(text string) error) error {
	room, err := h.acquire(ctx, vaultID, noteID)
	if err != nil {
		return err
	}
	defer h.release(room, false)
	room.opMu.Lock()
	defer room.opMu.Unlock()
	if room.evicted.Load() {
		return errRoomEvicted
	}
	text, err := room.doc.Text()
	if err != nil {
		return err
	}
	return fn(text)
}

// ApplyPlanned computes a change from the note's current text with plan
// and applies the resulting ranged edits (crdt.Edit, UTF-16 offsets) to
// the authoritative doc in one yrs transaction, under the room's op lock
// so no other writer interleaves between the read and the write. The
// update is then committed, broadcast and mirrored like any other.
//
// opts.Origin must be a server-derived op origin (ValidPlannedOrigin):
// "op:<client>" or "ai:<runtime>", derived from the credential, never
// read from a request body (PHASE3-PROPOSAL C7).
func (h *Hub) ApplyPlanned(ctx context.Context, vaultID uuid.UUID, noteID string, plan crdt.Planner, opts ApplyOptions) (ApplyResult, error) {
	if !ValidPlannedOrigin(opts.Origin) {
		return ApplyResult{}, fmt.Errorf("%w: %q", ErrPlannedOrigin, opts.Origin)
	}
	room, err := h.acquire(ctx, vaultID, noteID)
	if err != nil {
		return ApplyResult{}, err
	}
	defer h.release(room, false)
	return room.applyPlanned(plan, opts)
}

// ApplyPlannedSeq is ApplyPlanned for a sequence of ops on one note
// (SPEC-OPS §10.2 step 3): under the room's op lock plan reads the
// current text and returns one edit batch per op, each in the
// coordinates of the text the previous batches leave; all of them are
// applied in ONE yrs transaction, so the note gets a single update row,
// one broadcast and one mirror. A plan error, or any invalid batch,
// leaves the note untouched.
func (h *Hub) ApplyPlannedSeq(ctx context.Context, vaultID uuid.UUID, noteID string, plan crdt.SeqPlanner, opts ApplyOptions) (ApplyResult, error) {
	if !ValidPlannedOrigin(opts.Origin) {
		return ApplyResult{}, fmt.Errorf("%w: %q", ErrPlannedOrigin, opts.Origin)
	}
	room, err := h.acquire(ctx, vaultID, noteID)
	if err != nil {
		return ApplyResult{}, err
	}
	defer h.release(room, false)
	return room.applyPlannedSeq(plan, opts)
}

// WouldChange reports whether update holds anything the doc does not have.
// It refuses only with crdt.ErrUnsafeUpdate: a doc that cannot be read (its
// room is closing) says nothing about the peer.
func (r *Room) WouldChange(update []byte) (bool, error) {
	if crdt.IsEmptyUpdate(update) {
		return false, nil
	}
	r.probeMu.Lock()
	defer r.probeMu.Unlock()
	news, err := r.doc.HasNews(update)
	if err != nil && !errors.Is(err, crdt.ErrUnsafeUpdate) {
		return false, nil
	}
	return news, err
}

// Doc exposes the underlying CRDT document for handshake reads (state
// vector / diff). Callers must not mutate it directly (use the Apply
// methods) nor retain the pointer past the subscriber's lifetime.
func (r *Room) Doc() *crdt.Doc {
	return r.doc
}

// ApplyAndBroadcast applies a live (WS) update to the room's doc,
// persists it via the CRDT registry, and fans it out to every subscriber
// except origin. originUser is the user id recorded in
// note_yjs_updates.origin_user_id. No-op updates (e.g. the [0,0]
// SyncStep2 sent by every up-to-date client on connect) are dropped.
func (r *Room) ApplyAndBroadcast(update []byte, origin *Subscriber, originUser uuid.UUID) error {
	_, err := r.applyUpdate(update, origin, ApplyOptions{Actor: originUser, Origin: OriginLive, Mirror: MirrorDebounced})
	return err
}

// ApplyAndBroadcastFromFS applies an externally-sourced update (the FS
// watcher having read a file edited outside the app), persists it
// tagged "fs-watcher", and broadcasts to ALL subscribers. No mirror.
func (r *Room) ApplyAndBroadcastFromFS(update []byte) error {
	_, err := r.applyUpdate(update, nil, ApplyOptions{Origin: OriginFSWatcher, Mirror: MirrorNone})
	return err
}

// ApplyAndBroadcastFederation applies an update relayed from a federated
// peer server (v3 F2). Broadcasts to ALL local subscribers and schedules
// the FS mirror. originKind is "federation:<peer-url>" so the registry
// persist hook can suppress echoing the update back to its source link.
func (r *Room) ApplyAndBroadcastFederation(update []byte, originKind string) error {
	_, err := r.applyUpdate(update, nil, ApplyOptions{Origin: originKind, Mirror: MirrorDebounced})
	return err
}

func (r *Room) applyUpdate(update []byte, origin *Subscriber, opts ApplyOptions) (ApplyResult, error) {
	return r.mutate(origin, opts, func() ([]byte, error) {
		// A peer that aliased the doc's >= 2^32 client IDs (yswift
		// 0.2.1) would re-insert the whole text: refuse (crdt.ErrClientIDAlias).
		if err := r.doc.CheckClientAlias(update); err != nil {
			return nil, err
		}
		changed, err := r.doc.ApplyUpdateChanged(update)
		if err != nil || (!changed && (!opts.Recommit || crdt.IsEmptyUpdate(update))) {
			return nil, err
		}
		return update, nil
	})
}

func (r *Room) applyText(newText string, expectSV []byte, opts ApplyOptions) (ApplyResult, error) {
	return r.mutate(nil, opts, func() ([]byte, error) {
		if expectSV != nil {
			want, err := crdt.DecodeStateVector(expectSV)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", crdt.ErrBaseMismatch, err)
			}
			rawCur, err := r.doc.StateVectorV1()
			if err != nil {
				return nil, err
			}
			cur, err := crdt.DecodeStateVector(rawCur)
			if err != nil {
				return nil, err
			}
			if !cur.Equal(want) {
				return nil, crdt.ErrBaseMismatch
			}
		}
		return r.doc.ApplyTextDiff(newText, opts.Origin)
	})
}

// applyPlanned applies the edits plan computes against the current text
// (see Hub.ApplyPlanned). The planner runs under the room's op lock and
// the doc lock: it must be pure (no doc access, no I/O).
func (r *Room) applyPlanned(plan crdt.Planner, opts ApplyOptions) (ApplyResult, error) {
	if !ValidPlannedOrigin(opts.Origin) {
		return ApplyResult{}, fmt.Errorf("%w: %q", ErrPlannedOrigin, opts.Origin)
	}
	return r.mutate(nil, opts, func() ([]byte, error) {
		return r.doc.ApplyPlanned(plan, opts.Origin)
	})
}

// applyPlannedSeq applies a planned sequence of edit batches (see
// Hub.ApplyPlannedSeq) under the room's op lock and the doc lock.
func (r *Room) applyPlannedSeq(plan crdt.SeqPlanner, opts ApplyOptions) (ApplyResult, error) {
	if !ValidPlannedOrigin(opts.Origin) {
		return ApplyResult{}, fmt.Errorf("%w: %q", ErrPlannedOrigin, opts.Origin)
	}
	return r.mutate(nil, opts, func() ([]byte, error) {
		return r.doc.ApplyPlannedSeq(plan, opts.Origin)
	})
}

// mutate runs apply (which changes r.doc and returns the update, or an
// empty update for a no-op) under opMu, enqueues the update for group
// commit while still holding opMu (so commit order matches apply order),
// then releases opMu and waits until the update is durable. The
// broadcast, feed bump and debounced mirror run in the committer right
// after the commit; a synchronous mirror (MirrorNow) runs here.
//
// Persist-before-broadcast holds: nobody receives the update before its
// log row is written, and a failed append is never broadcast. A failed
// append leaves the change in the in-memory doc (as before group commit);
// the room then forces a compaction on its next successful commit so the
// snapshot carries the change and later rows that depend on it load.
func (r *Room) mutate(from *Subscriber, opts ApplyOptions, apply func() ([]byte, error)) (ApplyResult, error) {
	if err := r.hub.guard(r.vaultID, opts.Origin); err != nil {
		return ApplyResult{}, err
	}
	r.opMu.Lock()
	if r.evicted.Load() {
		r.opMu.Unlock()
		return ApplyResult{}, errRoomEvicted
	}
	update, err := apply()
	if err != nil {
		r.opMu.Unlock()
		return ApplyResult{}, err
	}
	if len(update) == 0 {
		res := r.resultLocked(false, nil, opts)
		r.opMu.Unlock()
		return res, nil
	}
	res := r.resultLocked(true, update, opts)
	req := &commitReq{
		room: r, update: update, actor: opts.Actor, origin: opts.Origin,
		changeset: opts.ChangesetID,
		from:      from, mirror: opts.Mirror, done: make(chan error, 1),
	}
	r.seqMu.Lock()
	r.applied++
	req.seq = r.applied
	r.seqMu.Unlock()
	if !r.hub.gcFor(r.vaultID, r.noteID).enqueue(req) {
		r.repair.Store(true)
		r.settle(req.seq)
		r.opMu.Unlock()
		return ApplyResult{}, ErrHubClosed
	}
	r.opMu.Unlock()

	if err := <-req.done; err != nil {
		return ApplyResult{}, err
	}
	if opts.Mirror == MirrorNow && opts.Origin != OriginFSWatcher {
		res.MirrorErr = r.flushMirror(r.hub.rootCtx)
	}
	return res, nil
}

// afterCommit runs on the group committer, in queue order, once req's
// append finished: on success the feed bump, the broadcast, the debounced
// mirror and the compaction check; on failure only the repair mark. It
// then settles req's sequence number.
func (r *Room) afterCommit(req *commitReq, err error) {
	if err != nil {
		r.repair.Store(true)
		r.settle(req.seq)
		return
	}
	// Feed seq: schedule the coalesced content bump (<= 1/s per note).
	r.hub.bumps.touch(r.vaultID, r.noteID)
	r.broadcast(EncodeSyncUpdate(req.update), req.from)
	if req.origin != OriginFSWatcher && req.mirror == MirrorDebounced {
		// fs-watcher input: the file is the source of this change, and
		// mirroring would race the fswatch suppression window.
		r.scheduleMirror()
	}
	stats := crdt.LogStats{Count: r.logCount.Add(1), Bytes: r.logBytes.Add(int64(len(req.update)))}
	if stats.OverThreshold() || r.repair.Load() {
		r.startCompaction()
	}
	r.settle(req.seq)
}

// settle records that the commit with sequence seq finished.
func (r *Room) settle(seq uint64) {
	r.seqMu.Lock()
	if seq > r.settled {
		r.settled = seq
	}
	if r.settledCh != nil {
		close(r.settledCh)
		r.settledCh = nil
	}
	r.seqMu.Unlock()
}

// waitSettled blocks until every update applied before the call has
// settled (committed or failed), or ctx ends. It is free when nothing is
// in flight.
func (r *Room) waitSettled(ctx context.Context) error {
	r.seqMu.Lock()
	target := r.applied
	for r.settled < target {
		if r.settledCh == nil {
			r.settledCh = make(chan struct{})
		}
		ch := r.settledCh
		r.seqMu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
		r.seqMu.Lock()
	}
	r.seqMu.Unlock()
	return nil
}

// compactTimeout bounds one background compaction.
const compactTimeout = 30 * time.Second

// startCompaction folds the update log into a snapshot in the background
// (at most one at a time per room). The room is retained for the
// duration so it is not evicted (and its doc not closed) underneath.
func (r *Room) startCompaction() {
	if !r.compacting.CompareAndSwap(false, true) {
		return
	}
	if !r.hub.retain(r) {
		r.compacting.Store(false)
		return
	}
	go r.compact()
}

func (r *Room) compact() {
	defer func() {
		r.compacting.Store(false)
		r.hub.release(r, r.served.Load())
	}()
	r.compactMu.Lock()
	defer r.compactMu.Unlock()
	if r.evicted.Load() {
		return
	}
	force := r.repair.Swap(false)
	preCount, preBytes := r.logCount.Load(), r.logBytes.Load()
	ctx, cancel := context.WithTimeout(r.hub.rootCtx, compactTimeout)
	defer cancel()
	// Safe off opMu: every row in the log was applied to r.doc before it
	// was enqueued, and the room is the note's only writer, so the state
	// encoded after reading the highest id covers every row it deletes.
	stats, _, err := r.hub.registry.MaybeCompact(ctx, r.vaultID, r.noteID, r.doc, force)
	if err != nil {
		if force {
			r.repair.Store(true)
		}
		return
	}
	// Re-base the counters on the measured log, keeping increments made
	// by commits that landed meanwhile.
	r.logCount.Add(stats.Count - preCount)
	r.logBytes.Add(stats.Bytes - preBytes)
}

func (r *Room) resultLocked(changed bool, update []byte, opts ApplyOptions) ApplyResult {
	res := ApplyResult{Changed: changed, Update: update}
	if opts.WantText {
		res.Text, _ = r.doc.Text()
		res.StateVector, _ = r.doc.StateVectorV1()
	}
	if opts.WantState {
		res.State, _ = r.doc.EncodeStateAsUpdate()
	}
	return res
}

// scheduleMirror starts (or resets) a per-room debounce timer. On
// fire it reads the doc's current text and invokes the Hub's
// FSMirror callback. The room's mutex keeps the timer single-shot
// even under high-frequency update bursts.
func (r *Room) scheduleMirror() {
	if r.hub.mirrorDebounce <= 0 {
		return
	}
	r.mirrorMu.Lock()
	defer r.mirrorMu.Unlock()
	if r.mirrorTimer != nil {
		r.mirrorTimer.Stop()
	}
	r.mirrorGen++
	gen := r.mirrorGen
	r.mirrorTimer = time.AfterFunc(r.hub.mirrorDebounce, func() { r.fireMirror(gen) })
}

func (r *Room) fireMirror(gen uint64) {
	if r.evicted.Load() {
		return
	}
	r.mirrorMu.Lock()
	if gen != r.mirrorGen || r.mirrorTimer == nil {
		// Superseded by a newer schedule, or flushed already.
		r.mirrorMu.Unlock()
		return
	}
	r.mirrorTimer = nil
	r.mirrorMu.Unlock()
	_ = r.writeMirror(r.hub.rootCtx)
}

// flushMirror cancels any pending debounced mirror and writes now.
func (r *Room) flushMirror(ctx context.Context) error {
	r.mirrorMu.Lock()
	if r.mirrorTimer != nil {
		r.mirrorTimer.Stop()
		r.mirrorTimer = nil
	}
	r.mirrorMu.Unlock()
	return r.writeMirror(ctx)
}

func (r *Room) writeMirror(ctx context.Context) error {
	fn := r.hub.mirror()
	if fn == nil {
		return nil
	}
	r.mirrorWriteMu.Lock()
	defer r.mirrorWriteMu.Unlock()
	text, err := r.doc.Text()
	if err != nil {
		return err
	}
	return fn(ctx, r.vaultID, r.noteID, text)
}

// BroadcastAwareness fans out an awareness blob to all subscribers
// other than origin. Awareness is never persisted.
func (r *Room) BroadcastAwareness(awareness []byte, origin *Subscriber) {
	r.broadcast(EncodeAwareness(awareness), origin)
}

// broadcast pushes msg into every subscriber's Out channel except
// origin. Subscribers whose outbound queue is full (messages or bytes) are
// dropped (their Done is closed) and catch up when they reconnect.
func (r *Room) broadcast(msg []byte, origin *Subscriber) {
	r.broadcastFiltered(msg, origin, nil)
}

func (r *Room) broadcastFiltered(msg []byte, origin *Subscriber, keep func(*Subscriber) bool) {
	r.subsMu.RLock()
	subs := make([]*Subscriber, 0, len(r.subs))
	for s := range r.subs {
		if s == origin || (keep != nil && !keep(s)) {
			continue
		}
		subs = append(subs, s)
	}
	r.subsMu.RUnlock()

	for _, s := range subs {
		if !s.push(msg) {
			// Slow consumer — disconnect rather than block everyone
			// behind it.
			s.CloseSubscriber()
		}
	}
}

// shutdown runs once the room is unregistered: flush a pending mirror
// (so the last debounced edit reaches disk), signal subscribers, close
// the doc.
func (r *Room) shutdown() {
	<-r.ready
	if r.loadErr != nil {
		return
	}
	r.opMu.Lock()
	defer r.opMu.Unlock()

	r.mirrorMu.Lock()
	pending := r.mirrorTimer != nil
	if pending {
		r.mirrorTimer.Stop()
		r.mirrorTimer = nil
	}
	r.mirrorMu.Unlock()
	if pending {
		ctx, cancel := context.WithTimeout(context.Background(), mirrorFlushTimeout)
		_ = r.writeMirror(ctx)
		cancel()
	}

	r.subsMu.Lock()
	subs := make([]*Subscriber, 0, len(r.subs))
	for s := range r.subs {
		subs = append(subs, s)
	}
	r.subs = map[*Subscriber]struct{}{}
	r.subsMu.Unlock()
	for _, s := range subs {
		s.CloseSubscriber()
	}
	_ = r.doc.Close()
}

// NewSubscriber allocates a Subscriber with the configured Hub send
// buffer. ClientID defaults to uuid.Nil — pass it via
// NewSubscriberWithClient when the client declares a presence identity
// at connect time.
func (h *Hub) NewSubscriber(userID uuid.UUID) *Subscriber {
	return &Subscriber{
		UserID: userID,
		Out:    make(chan []byte, h.sendBuf),
		Done:   make(chan struct{}),
	}
}

// NewSubscriberWithClient allocates a Subscriber carrying a presence
// ClientID. Equivalent to NewSubscriber when clientID is uuid.Nil.
func (h *Hub) NewSubscriberWithClient(userID, clientID uuid.UUID) *Subscriber {
	s := h.NewSubscriber(userID)
	s.ClientID = clientID
	return s
}

// TryAcquireUserSlot atomically checks the per-user WS cap and
// increments the counter on success. Returns false if the cap is
// already reached. Pair every successful call with ReleaseUserSlot.
//
// A zero uuid (anonymous) is allowed without limit — auth gates run
// before this so anonymous WS arrivals are already rejected; if a
// caller forgets to thread the user id we'd rather not deny the
// connection on a missing-userID bug.
func (h *Hub) TryAcquireUserSlot(userID uuid.UUID) bool {
	if h.maxUserSlots <= 0 || userID == uuid.Nil {
		return true
	}
	h.slotsMu.Lock()
	defer h.slotsMu.Unlock()
	cur := h.userSlots[userID]
	if cur >= h.maxUserSlots {
		return false
	}
	h.userSlots[userID] = cur + 1
	return true
}

// ReleaseUserSlot decrements the per-user counter. Never goes
// negative; calling on a user with no recorded slot is a no-op.
func (h *Hub) ReleaseUserSlot(userID uuid.UUID) {
	if userID == uuid.Nil {
		return
	}
	h.slotsMu.Lock()
	defer h.slotsMu.Unlock()
	cur := h.userSlots[userID]
	if cur <= 1 {
		delete(h.userSlots, userID)
		return
	}
	h.userSlots[userID] = cur - 1
}

// UserConnections returns the current count for userID. Intended for
// telemetry / tests; never returns a negative number.
func (h *Hub) UserConnections(userID uuid.UUID) int {
	h.slotsMu.Lock()
	defer h.slotsMu.Unlock()
	return h.userSlots[userID]
}

// TotalConnections returns the number of authenticated WS connections
// across all users (admin status).
func (h *Hub) TotalConnections() int {
	h.slotsMu.Lock()
	defer h.slotsMu.Unlock()
	n := 0
	for _, c := range h.userSlots {
		n += c
	}
	return n
}
