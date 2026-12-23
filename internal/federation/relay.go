// F2 content-plane relay: one WebSocket per (vault, peer link) multiplexing
// per-note Yjs sync. Both roles run the same Session; the home side sends
// the opening manifest. Live updates enter through the crdt.Registry persist
// hook (the one choke point every write path crosses) and fan out to every
// active link except the one they arrived on.
package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/metrics"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

// binaryMessage is the WebSocket binary opcode; local constant so the relay
// core does not depend on a specific websocket package.
const binaryMessage = 2

// sendBuffer bounds per-link outbound queues. A link that cannot drain this
// fast is closed and left to the reconnect loop — blocking the write path
// on a slow peer is never acceptable.
const sendBuffer = 1024

// OriginFederationPrefix tags updates that arrived over a federation link:
// origin_kind = OriginFederationPrefix + peerURL.
const OriginFederationPrefix = "federation:"

// wsConn is the transport surface a Session needs. Satisfied by
// *websocket.Conn (both gofiber and fasthttp flavours) and by the in-memory
// pipe used in tests.
type wsConn interface {
	ReadMessage() (messageType int, data []byte, err error)
	WriteMessage(messageType int, data []byte) error
	Close() error
}

// MirrorFunc writes a note's current text to the vault filesystem.
// Implemented by notes.Service.WriteBodyFromCRDT (which also suppresses the
// resulting fswatch event).
type MirrorFunc func(ctx context.Context, vaultID uuid.UUID, noteID, text string) error

// NoteMetaRepo is the note-metadata surface the relay needs.
type NoteMetaRepo interface {
	Upsert(ctx context.Context, n domain.Note) error
	Get(ctx context.Context, vaultID uuid.UUID, id string) (domain.Note, error)
	ListForVault(ctx context.Context, vaultID uuid.UUID, limit, offset int) ([]domain.Note, error)
}

// DocAuthority is the single owner of each note's in-memory CRDT doc
// (implemented by *wsync.Hub). Relayed updates go through it so they reach
// connected clients immediately and are serialised with every other
// writer. nil-safe for tests: without it the relay loads, persists and
// mirrors through the registry directly — only correct when no Hub exists.
type DocAuthority interface {
	ApplyUpdate(ctx context.Context, vaultID uuid.UUID, noteID string, update []byte, opts wsync.ApplyOptions) (wsync.ApplyResult, error)
	View(ctx context.Context, vaultID uuid.UUID, noteID string, fn func(*crdt.Doc) error) error
}

// DeleteFunc removes a note (row + file + CRDT cascade) without notifying
// the federation layer back. Implemented by notes.Service.DeleteFromFederation.
type DeleteFunc func(ctx context.Context, vaultID uuid.UUID, noteID string) error

// MoveFunc applies a rename/move without notifying the federation layer
// back. Implemented by notes.Service.MoveFromFederation.
type MoveFunc func(ctx context.Context, vaultID uuid.UUID, noteID, newPath, newTitle string) error

// F3 control-plane callbacks; all nil-safe (F2-only setups skip them).
type (
	// ControlCurrentFunc returns home's signed control document for
	// session-open push. Implemented by Service.CurrentControlState.
	ControlCurrentFunc func(ctx context.Context, vaultID uuid.UUID) (state, sig []byte, ok bool)
	// ControlApplyFunc verifies+stores a document on the follower and
	// returns the applied cursor. Implemented by Service.ApplyControlState.
	ControlApplyFunc func(ctx context.Context, vaultID uuid.UUID, peerURL string, state, sig []byte) (int64, error)
	// ControlAckedFunc records follower progress on the home side.
	// Implemented by Service.RecordControlAck.
	ControlAckedFunc func(vaultID uuid.UUID, peerURL string, seq int64)
)

// RelayDeps is everything a Session needs to apply and read note state.
type RelayDeps struct {
	Registry *crdt.Registry
	Rooms    DocAuthority
	Notes    NoteMetaRepo
	Mirror   MirrorFunc
	Delete   DeleteFunc
	Move     MoveFunc
	Log      zerolog.Logger

	ControlCurrent ControlCurrentFunc
	ControlApply   ControlApplyFunc
	ControlAcked   ControlAckedFunc

	// PeerCaps is the home-side capability ceiling of a follower link
	// (G3): what home's control state grants that server's users.
	// Implemented by Service.PeerCapabilities. nil denies every write a
	// follower relays (fail closed).
	PeerCaps PeerCapsFunc
	// Audit records relay security events (denied follower writes,
	// mirror violations). nil-safe.
	Audit RelayAuditFunc
	// Tombstone reports the latest tombstone of a note id and the epoch
	// of the history it ended (G2). nil disables tombstone-aware
	// reconciliation.
	Tombstone TombstoneFunc
	// FolderRules reads a book's restricted folders
	// (docs/SPEC-ENTERPRISE.md §8, §14.5). Until E6 a note under any rule
	// crosses no link, and home drops follower frames touching one. nil =
	// no rules anywhere.
	FolderRules func(ctx context.Context, vaultID uuid.UUID) ([]*folders.Rule, error)
	// Hide (follower) drops a note home says the link lost, with a
	// "hidden" tombstone (never an erasure that would travel back).
	// nil falls back to Delete.
	Hide DeleteFunc
	// HeldFolders (follower) returns folders that left home's document
	// and are still enforced here until the link has checked which of
	// their notes home lists (§14.5); ReleaseHeld stops enforcing the
	// named ones (by folded prefix). nil: nothing is held.
	HeldFolders func(ctx context.Context, vaultID uuid.UUID) []*folders.Rule
	ReleaseHeld func(ctx context.Context, vaultID uuid.UUID, prefixFolds []string)
	// Park / Unpark / DropParked (follower) keep a hidden note's history
	// pending instead of erasing it (park.go). nil: a hide erases it.
	Park       func(ctx context.Context, vaultID uuid.UUID, noteID, epoch string, state []byte) error
	Unpark     func(ctx context.Context, vaultID uuid.UUID, noteID, epoch string) ([]byte, error)
	DropParked func(ctx context.Context, vaultID uuid.UUID, noteID string) error
	// TombstoneReason (follower) reports the reason of a note id's latest
	// tombstone ("" when none); a "hidden" one is not an offline delete.
	TombstoneReason func(ctx context.Context, vaultID uuid.UUID, noteID string) (string, error)
	// TombstonePath (home) reports the path a deleted note had, so its
	// delete reaches only links that carried it (§8.6/§8.7: a restricted
	// note's id never reaches a peer that never held it).
	TombstonePath func(ctx context.Context, vaultID uuid.UUID, noteID string) (string, bool)
	// TombstoneRekeyed (home) reports the id a note went on under, when its
	// latest tombstone is a re-key (§8.7).
	TombstoneRekeyed func(ctx context.Context, vaultID uuid.UUID, noteID string) (newID string, ok bool)
	// NotesByEpoch (home) reports the live notes (id and path) that have a
	// CRDT history: a re-key keeps the history, so a peer's old copy is known
	// by it after the tombstone was pruned. nil: not looked for.
	NotesByEpoch func(ctx context.Context, vaultID uuid.UUID, epoch string) ([]domain.Note, error)
	// Frontmatter / ApplyFrontmatter replicate frontmatter (G1) over
	// frameNoteMeta2 to v2 peers. nil disables (sending resp. applying).
	Frontmatter      FrontmatterFunc
	ApplyFrontmatter ApplyFrontmatterFunc

	// One-way mirrors (mirror.go); all nil-safe.
	// MirrorViolation (home) records a content frame from a mirror; the
	// session closes the link itself.
	MirrorViolation func(ctx context.Context, vaultID uuid.UUID, peerURL, frame, noteID string)
	// MirrorAcked (home) stores a mirror's acknowledged home seq.
	MirrorAcked func(vaultID uuid.UUID, peerURL string, seq int64)
	// HomeSeqApplied (mirror) stores the home seq the copy applied.
	HomeSeqApplied func(vaultID uuid.UUID, peerURL string, seq int64)
	// Head (home) returns the vault seq announced to mirrors.
	Head func(ctx context.Context, vaultID uuid.UUID) (int64, error)
	// LocalWriteBlocked (mirror) is told about a persisted update whose
	// origin is not the home link (should never happen: the hub guard
	// refuses local writes first).
	LocalWriteBlocked func(vaultID uuid.UUID, noteID, origin string)

	// M2 operations (relay_mirror.go); all nil-safe.
	// Changes (home) pages the vault's change log for an incremental
	// resume (§A7.2). nil always answers a resume with the full manifest.
	Changes ChangesFunc
	// ResetDoc (mirror) drops a note's local CRDT history under the same
	// row and epoch (live room closed, snapshot and update log deleted) so
	// it can be rebuilt from home's full state (§A9). nil disables the
	// rebuild (divergence is still reported).
	ResetDoc func(ctx context.Context, vaultID uuid.UUID, noteID string) error
	// Divergent is told about a mirror copy whose state vector is not
	// dominated by home's (side is "home" or "mirror").
	Divergent func(vaultID uuid.UUID, peerURL, noteID, side string)
	// ReadBody (mirror) returns the note's body as stored on disk (no
	// frontmatter) for the integrity pass; domain.ErrNotFound when the
	// file is missing. nil skips the file comparison.
	ReadBody func(ctx context.Context, vaultID uuid.UUID, noteID string) (string, error)
	// IntegrityDone (mirror) records a finished integrity pass (§A10).
	IntegrityDone func(vaultID uuid.UUID, peerURL string, r IntegrityReport)
	// ControlFor (home) returns the control document for one link: a
	// publish mirror gets a minimised, re-signed copy (publish.go). nil
	// sends ControlCurrent's document to every link.
	ControlFor func(ctx context.Context, vaultID uuid.UUID, peerURL string) (state, sig []byte, ok bool)
	// ControlLink (home, E6) returns the control document of a replica
	// or mirror link: narrowed to its peer's remote groups and folders.
	// nil sends ControlCurrent's document. proto is the peer's relay
	// protocol: below 3 it gets no groups or folders (it cannot apply
	// them, and folder names are metadata).
	ControlLink func(ctx context.Context, vaultID uuid.UUID, peerURL string, proto int) (state, sig []byte, ok bool)

	// Files carries attachments on replica and mirror links (relay
	// protocol 4, docs/SPEC-ENTERPRISE.md §14.8). nil: notes only.
	Files *FileDeps
}

// ChangesFunc pages a vault's change log (notes.Service.Changes).
type ChangesFunc func(ctx context.Context, vaultID uuid.UUID, after int64, limit int) (domain.NoteChanges, error)

// FrontmatterFunc returns a note's frontmatter as a JSON object of the keys
// not derived from the CRDT or the note row (tags, created_at, unknown
// keys), or nil when the note has none to replicate (canvas, no file yet).
type FrontmatterFunc func(ctx context.Context, vaultID uuid.UUID, noteID string) ([]byte, error)

// ApplyFrontmatterFunc writes replicated frontmatter keys into the local
// note (replacing every non-derived key), without notifying the relay.
type ApplyFrontmatterFunc func(ctx context.Context, vaultID uuid.UUID, noteID string, frontmatterJSON []byte) error

// TombstoneFunc returns the epoch of the latest tombstone of noteID ("" when
// it predates epoch tracking) and whether one exists.
type TombstoneFunc func(ctx context.Context, vaultID uuid.UUID, noteID string) (epoch string, found bool, err error)

// PeerCapsFunc returns the capability ceiling of the link to peerURL.
type PeerCapsFunc func(ctx context.Context, vaultID uuid.UUID, peerURL string) domain.CapabilitySet

// RelayAuditFunc records a relay audit event. Must not block for long.
type RelayAuditFunc func(ctx context.Context, vaultID uuid.UUID, action string, payload map[string]any)

// ---- Links: the live-session registry -------------------------------------------

// Links tracks active relay sessions and is the fan-out target for the
// registry persist hook and the note-created notifier.
type Links struct {
	mu      sync.RWMutex
	byVault map[uuid.UUID][]*Session

	deps    RelayDeps
	rootCtx context.Context
	// health holds per-link counters (§14.6), keyed vault|peer.
	health sync.Map

	// fileG is the per-server attachment state (files_link.go).
	fileOnce sync.Once
	fileG    *fileGlobal
}

func NewLinks(rootCtx context.Context, deps RelayDeps) *Links {
	if deps.Registry == nil || deps.Notes == nil || deps.Mirror == nil {
		panic("federation.NewLinks: missing dependency")
	}
	if rootCtx == nil {
		rootCtx = context.Background()
	}
	return &Links{byVault: map[uuid.UUID][]*Session{}, deps: deps, rootCtx: rootCtx}
}

// SetDeps adjusts the relay dependencies at wiring time (before any
// session starts): callbacks that need the federation service, built
// after the Links.
func (l *Links) SetDeps(fn func(*RelayDeps)) { fn(&l.deps) }

func (l *Links) add(s *Session) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.byVault[s.vaultID] = append(l.byVault[s.vaultID], s)
}

func (l *Links) remove(s *Session) {
	l.mu.Lock()
	defer l.mu.Unlock()
	sessions := l.byVault[s.vaultID]
	for i, existing := range sessions {
		if existing == s {
			l.byVault[s.vaultID] = append(sessions[:i], sessions[i+1:]...)
			break
		}
	}
	if len(l.byVault[s.vaultID]) == 0 {
		delete(l.byVault, s.vaultID)
	}
}

func (l *Links) sessionsFor(vaultID uuid.UUID) []*Session {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]*Session, len(l.byVault[vaultID]))
	copy(out, l.byVault[vaultID])
	return out
}

func (l *Links) all() []*Session {
	l.mu.RLock()
	defer l.mu.RUnlock()
	var out []*Session
	for _, ss := range l.byVault {
		out = append(out, ss...)
	}
	return out
}

// OnPersist is the crdt.Registry hook: forward every persisted update to all
// links on the vault except the one it arrived on. Non-blocking by
// construction (Session.send drops the link rather than waiting).
func (l *Links) OnPersist(vaultID uuid.UUID, noteID string, update []byte, originKind string) {
	sessions := l.sessionsFor(vaultID)
	if len(sessions) == 0 {
		return
	}
	marks := marksOf(sessions)
	path, restricted, err := l.restrictedNote(vaultID, noteID)
	frames := [][]byte{EncodeNoteSync(noteID, wsync.EncodeSyncUpdate(update))}
	for i, s := range sessions {
		if s.originKind() == originKind {
			continue // don't echo an update back to its source link
		}
		if err != nil && s.role == "home" {
			if !errors.Is(err, domain.ErrNotFound) {
				// Whether the peer may have it is unknown, and an update
				// left out would leave its copy behind: the next opening
				// tells it what it may have.
				s.drop(noteID, "note not readable", err)
			}
			continue
		}
		if restricted && !s.carries(path) {
			continue // the link's peer may not read it (§14.5)
		}
		if !s.sendsContent() {
			// A mirror never authors content: anything persisted here
			// that did not come from home is a bug or tampering.
			metrics.MirrorLocalWriteBlocked.Inc()
			if l.deps.LocalWriteBlocked != nil {
				l.deps.LocalWriteBlocked(vaultID, noteID, originKind)
			}
			continue
		}
		if s.publish != nil && !s.isPublished(noteID) {
			continue // out of a publish mirror's scope: never leaves home
		}
		if !s.commit(noteID, marks[i], func() [][]byte { return frames }) {
			s.offer(noteID, func() ([][]byte, error) {
				if ok, err := s.mayHave(noteID); err != nil || !ok {
					return nil, err
				}
				return frames, nil
			})
		}
	}
}

// marksOf takes the mark of every session, before a fan-out reads anything.
func marksOf(sessions []*Session) []uint64 {
	out := make([]uint64, len(sessions))
	for i, s := range sessions {
		out[i] = s.reach.mark()
	}
	return out
}

// contentSessionsFor lists the vault's sessions that may carry content
// outward (all but the mirror side of a mirror link).
func (l *Links) contentSessionsFor(vaultID uuid.UUID) []*Session {
	all := l.sessionsFor(vaultID)
	out := all[:0]
	for _, s := range all {
		if s.sendsContent() {
			out = append(out, s)
		}
	}
	return out
}

// NoteCreated is the notes.Service notifier: announce a brand-new note and
// push its full initial state to every link on the vault. (Note creation
// seeds the CRDT via InitFromText, which bypasses PersistChange — hence a
// dedicated hook.)
func (l *Links) NoteCreated(vaultID uuid.UUID, noteID, path, title string) {
	sessions := l.contentSessionsFor(vaultID)
	if len(sessions) == 0 {
		return
	}
	marks := map[*Session]uint64{}
	for i, m := range marksOf(sessions) {
		marks[sessions[i]] = m
	}
	if l.restrictedPath(vaultID, path) {
		kept := sessions[:0]
		for _, s := range sessions {
			if s.carries(path) {
				kept = append(kept, s)
			} else {
				// A push that is about to give the peer this folder may have
				// listed the notes before this one: it looks again.
				s.touch(noteID)
			}
		}
		if sessions = kept; len(sessions) == 0 {
			return
		}
	}
	var state []byte
	var err error
	if l.deps.Rooms != nil {
		err = l.deps.Rooms.View(l.rootCtx, vaultID, noteID, func(doc *crdt.Doc) error {
			var err error
			state, err = doc.EncodeStateAsUpdate()
			return err
		})
	} else {
		var doc *crdt.Doc
		if doc, err = l.deps.Registry.LoadDoc(l.rootCtx, vaultID, noteID); err == nil {
			state, err = doc.EncodeStateAsUpdate()
			doc.Close()
		}
	}
	if err != nil {
		l.deps.Log.Warn().Err(err).Str("note", noteID).Msg("federation: note-created load")
		return
	}
	// The announce carries our epoch so the peer's row names the same
	// CRDT history as the state that follows (protocol §12).
	meta := NoteMeta{ID: noteID, Path: path, Title: title}
	n, rowErr := l.deps.Notes.Get(l.rootCtx, vaultID, noteID)
	if errors.Is(rowErr, domain.ErrNotFound) {
		return // deleted since, and that is told by itself
	}
	meta.Epoch = n.CRDTEpoch
	announce := EncodeNoteAnnounce(meta)
	update := EncodeNoteSync(noteID, wsync.EncodeSyncUpdate(state))
	meta2 := l.meta2Frame(vaultID, meta)
	for _, s := range sessions {
		if s.publish != nil {
			s.publishSync(noteID, false)
			continue
		}
		if rowErr != nil {
			// Without our epoch the peer would give its row one of its own,
			// and the two would never be known for one history.
			s.drop(noteID, "note not readable", rowErr)
			continue
		}
		if ok, err := s.mayHaveAt(noteID, path); err != nil {
			s.drop(noteID, "note not readable", err)
			continue
		} else if !ok {
			s.touch(noteID) // as above
			continue
		}
		frames := [][]byte{announce, update}
		if meta2 != nil && s.speaksV2() {
			frames = [][]byte{announce, meta2, update}
		}
		if !s.commit(noteID, marks[s], func() [][]byte { return frames }) {
			s.sendWhole(noteID)
		}
	}
}

// NoteMetaChanged is the notes.Service notifier for frontmatter changes
// (tags, created_at, unknown keys): push the note's frontmatter to every
// v2 link on the vault (G1).
func (l *Links) NoteMetaChanged(vaultID uuid.UUID, noteID string) {
	l.fanMeta2(vaultID, noteID, nil)
}

func (l *Links) fanMeta2(vaultID uuid.UUID, noteID string, except *Session) {
	for _, s := range l.contentSessionsFor(vaultID) {
		if s == except {
			continue
		}
		if s.publish != nil {
			// The frontmatter may have flipped publish: re-evaluate.
			s.publishSync(noteID, false)
			continue
		}
		if s.speaksV2() {
			s.offer(noteID, func() ([][]byte, error) { return s.meta2Now(noteID) })
		}
	}
}

// meta2Now is the note's frontmatter for the peer, nothing when it may not
// have the note.
func (s *Session) meta2Now(noteID string) ([][]byte, error) {
	n, err := s.deps.Notes.Get(s.ctx, s.vaultID, noteID)
	if err != nil {
		return nil, unlessGone(err)
	}
	frame := s.links.meta2Frame(s.vaultID, NoteMeta{ID: n.ID, Path: n.Path, Title: n.Title})
	if frame == nil {
		return nil, nil
	}
	if ok, err := s.mayHaveAt(noteID, n.Path); err != nil || !ok {
		return nil, err
	}
	return [][]byte{frame}, nil
}

// meta2Frame builds the noteMeta2 frame for a note, nil when there is
// nothing to replicate.
func (l *Links) meta2Frame(vaultID uuid.UUID, m NoteMeta) []byte {
	if l.deps.Frontmatter == nil {
		return nil
	}
	fm, err := l.deps.Frontmatter(l.rootCtx, vaultID, m.ID)
	if err != nil {
		l.deps.Log.Debug().Err(err).Str("note", m.ID).Msg("federation: read frontmatter")
		return nil
	}
	if fm == nil || len(fm) > maxFrontmatterBytes {
		return nil
	}
	return EncodeNoteMeta2(NoteMeta{ID: m.ID, Path: m.Path, Title: m.Title}, fm)
}

// NoteDeleted is the notes.Service notifier for local deletions: propagate
// to every link on the vault.
func (l *Links) NoteDeleted(vaultID uuid.UUID, noteID string) {
	l.fanDelete(vaultID, noteID, nil)
}

// NoteMoved is the notes.Service notifier for local renames/moves.
func (l *Links) NoteMoved(vaultID uuid.UUID, noteID, newPath, newTitle string) {
	l.fanMove(vaultID, NoteMeta{ID: noteID, Path: newPath, Title: newTitle}, nil)
}

func (l *Links) fanMove(vaultID uuid.UUID, m NoteMeta, except *Session) {
	// With restricted folders a move can take a note into or out of a
	// link's reach; the old path is gone, so the receiving side is made
	// whole: announce + state + move where the link reaches the new path
	// (idempotent for a note it holds), hide where it does not (§14.5).
	for _, s := range l.contentSessionsFor(vaultID) {
		if s == except {
			continue
		}
		if s.publish != nil {
			s.publishSync(m.ID, true)
			continue
		}
		mark := s.reach.mark()
		if len(l.rules(vaultID)) == 0 && s.commit(m.ID, mark, func() [][]byte { return [][]byte{EncodeNoteMove(m)} }) {
			continue
		}
		// What was prepared from the old path looks again, and a control
		// push that listed it leaves it to this.
		s.touch(m.ID)
		if s.role == "home" && !s.loseUnlessCarried(m.ID) {
			if s.fs != nil {
				// The attachments only this note referenced leave with it,
				// now: an access loss never waits for the coalescing
				// delay or a reference flush (§14.8.5).
				go s.fs.homeRecompute(true)
			}
			continue
		}
		s.offer(m.ID, func() ([][]byte, error) {
			// The move names the path of the row that was checked, not the
			// event's: the note may have moved on through a folder the
			// peer does not read.
			now, frames, err := s.whole(m.ID, true)
			if err != nil || now.ID == "" {
				return nil, err
			}
			return append(frames, EncodeNoteMove(NoteMeta{ID: now.ID, Path: now.Path, Title: now.Title})), nil
		})
	}
}

// PushControl fans a fresh signed control document to every home-role link
// on the vault (only home authors control state).
func (l *Links) PushControl(vaultID uuid.UUID, state, sig []byte) {
	frame := EncodeControlState(state, sig)
	for _, s := range l.sessionsFor(vaultID) {
		if s.role == "home" {
			if s.publish != nil {
				s.setCaps(PeerCeiling(state, s.peerURL))
				// A note under a new rule is taken down below only if the
				// mirror has it: an opening or a note on its way in, decided
				// under the old rules, looks again.
				s.touch("")
				if st, sg, ok := s.controlFor(); ok {
					s.send(EncodeControlState(st, sg))
				}
				s.unpublishRestricted()
				continue
			}
			if l.deps.ControlLink == nil {
				s.setCaps(PeerCeiling(state, s.peerURL))
				s.send(frame)
				continue
			}
			// The new document may grant or take away capabilities and
			// folders of the link's users: refresh the ceiling, hide what
			// the peer lost, send its document, then what it gained.
			s.pushControl()
		}
	}
}

// fanDelete tells the links that a note is gone. With restricted folders,
// only those that had it: a link is asked by what it was last told, not by
// the rules of now, which may have come with the delete (a rule re-keys the
// notes under it, §8.7).
func (l *Links) fanDelete(vaultID uuid.UUID, noteID string, except *Session) {
	sessions := l.contentSessionsFor(vaultID)
	if len(sessions) == 0 {
		return
	}
	live, liveErr := l.isLive(vaultID, noteID) // a new note took the id (takeback.go)
	restricted, known, open := false, false, false
	var path, newID string
	if len(l.rules(vaultID)) > 0 {
		restricted = true
		if l.deps.TombstonePath != nil {
			path, known = l.deps.TombstonePath(l.rootCtx, vaultID, noteID)
		}
	}
	if l.deps.TombstoneRekeyed != nil {
		newID, _ = l.deps.TombstoneRekeyed(l.rootCtx, vaultID, noteID)
		open = newID != "" && onlyEverOpen(noteID)
	}
	for _, s := range sessions {
		if s == except {
			continue
		}
		if s.role == "home" && liveErr != nil {
			s.drop(noteID, "note not readable", liveErr)
			continue
		}
		if s.publish != nil {
			s.publishDelete(noteID) // only what the mirror holds
			s.restoreLive(noteID)
			continue
		}
		if s.role != "home" {
			s.lose(noteID, EncodeNoteDelete(noteID))
			continue
		}
		if restricted && !s.hadNote(path, known, open) {
			s.touch(noteID)
			s.settleNewID(newID)
			continue
		}
		s.takeBack(noteID, live || newID != "")
		if newID != "" {
			// The push may have come before this delete, when the peer had
			// no room yet for the note at the same path.
			s.sendWhole(newID)
		}
		s.settleNewID(newID)
	}
}

// onlyEverOpen reports an id that named a note only outside every restricted
// folder. Not a canvas: it can be in one under an id made of its title (a rule
// was made over it, or it came there before such ids were opaque), so its last
// path decides who had it.
func onlyEverOpen(noteID string) bool {
	return !folders.IsOpaqueID(noteID) && !domain.IsCanvasPath(noteID)
}

// wasOpen reports a note that was re-keyed away from a title-derived id:
// such an id only ever named a note outside every restricted folder, so each
// reader of the book had it and may be told of its end (§8.7).
func (l *Links) wasOpen(ctx context.Context, vaultID uuid.UUID, noteID string) bool {
	if !onlyEverOpen(noteID) || l.deps.TombstoneRekeyed == nil {
		return false
	}
	_, ok := l.deps.TombstoneRekeyed(ctx, vaultID, noteID)
	return ok
}

// hadNote reports whether the peer may have held a note that is gone. known
// is false when its last path could not be read: only an id that was open
// is told then (a missed delete is made good when the link reopens; a
// leaked id is not recoverable).
func (s *Session) hadNote(path string, known, open bool) bool {
	told := s.folderSnap()
	if !told.set {
		return false // nothing told on this link yet; the opening will
	}
	return open || known && s.levelWith(told.local, told.sent, told.caps, path) >= folders.Read
}

// RefreshCaps re-reads the ceiling of every home-side session to peerURL
// on the vault (an org trust changed, §14.2).
func (l *Links) RefreshCaps(vaultID uuid.UUID, peerURL string) {
	for _, s := range l.sessionsFor(vaultID) {
		if s.role == "home" && s.peerURL == peerURL {
			// At once, whatever a push is waiting for: from the touch on,
			// nothing decided by the old ceiling is queued.
			s.loadCaps()
			s.touch("")
		}
	}
}

// ClosePeer drops every session to peerURL for the vault (federation revoke).
func (l *Links) ClosePeer(vaultID uuid.UUID, peerURL string) {
	for _, s := range l.sessionsFor(vaultID) {
		if s.peerURL == peerURL {
			s.close()
		}
	}
}

// ---- Session ---------------------------------------------------------------------

// Session is one live relay link. Symmetric after the handshake; role only
// decides who sends the opening manifest.
type Session struct {
	health *linkHealth
	// homeHeld (follower): notes home listed or sent on this link.
	homeHeld map[string]bool
	// opened (follower): home's full listing arrived on this link, so
	// homeHeld names every note home lets it hold. Until then folders
	// that left home's document stay held (enforced) instead of hiding
	// notes home is about to list (§14.5).
	opened atomic.Bool
	// parkWait (follower): re-listed notes whose parked delta waits for
	// home's state (park.go), by id → epoch. Guarded by folderMu.
	parkWait map[string]string
	// home (follower): home's known state per note (park.go).
	home homeState

	conn    wsConn
	vaultID uuid.UUID
	peerURL string
	role    string // "home" | "follower"
	mode    string // "replica" | "mirror"
	// peerProto is the peer's relay protocol version: from the WS query
	// (home side) or the manifest (follower side). v2 frames go only to
	// v2 peers.
	peerProto atomic.Int32

	links  *Links
	deps   RelayDeps
	ctx    context.Context
	sendCh chan []byte
	done   chan struct{}
	once   sync.Once

	// step1Sent dedupes proactive Step1s per note per connection.
	step1Mu   sync.Mutex
	step1Sent map[string]bool

	// Home side (G3): the link's capability ceiling, refreshed on every
	// control-state push. nil until loaded = no capability.
	caps atomic.Pointer[domain.CapabilitySet]
	// guardMu guards the per-connection authorization bookkeeping.
	guardMu sync.Mutex
	// denied dedupes "peer_denied" audit entries per (frame kind, note).
	denied map[string]bool
	// createdHere lists notes this link created (announce with
	// note.create): their first content may land without note.edit.
	createdHere map[string]bool

	// Mirror side: windowed backfill state (relay_mirror.go).
	bf backfill

	// Incremental resume (§A7.2). Home: expectResume makes the opening
	// wait for the mirror's frameResumeFrom (delivered on resumeCh).
	// Mirror: resumeFrom is the home seq it asks to resume after.
	expectResume bool
	resumeCh     chan int64
	sendResume   bool
	resumeFrom   int64
	// lastIntegrity (mirror) is when the last integrity pass finished.
	lastIntegrity time.Time
	// divergentSeen dedupes divergence reports per note per connection.
	divergentSeen map[string]bool

	// publish (home side of a publish mirror link, M3) filters every
	// outbound frame to in-scope notes; published tracks the ids the
	// mirror currently holds. nil for every other link.
	publish   *PublishPolicy
	pubMu     sync.Mutex
	published map[string]bool

	// Home side (E6, §14.5): what the peer was last told about
	// restricted folders (relay.go folderState).
	folderMu sync.Mutex
	folders  folderState
	// pushing is what the peer is about to be told, during a control push.
	pushing *folderState
	// pushMu makes control pushes and the opening's document one at a time.
	pushMu sync.Mutex
	// capsMu makes readings of the link's ceiling one at a time (loadCaps).
	capsMu sync.Mutex
	// reach orders sent notes against hides and deletes (reach.go).
	reach reach

	// Attachments (relay protocol 4, files_*.go). fedID is the link row;
	// filesOn its `files` switch; fs nil when files are not wired.
	fedID      uuid.UUID
	filesOn    atomic.Bool
	fs         *fileSession
	fileBucket *tokenBucket
	// bulkCh is the low-priority lane of blobChunk frames: the writer
	// drains sendCh first (§14.8.2).
	bulkCh chan []byte
	// room wakes an opening that waits for space in sendCh.
	room chan struct{}
	// wrote counts the frames written; the writer offers idle when it has
	// written all of sendCh (flush). pumped closes when the writer ends;
	// unwritten: it ended with a frame in hand.
	wrote     atomic.Int64
	idle      chan struct{}
	pumped    chan struct{}
	unwritten bool
	// admit (SessionOptions.Admit).
	admit func() bool
}

// sendsContent reports whether this side may send content frames on the
// link: everything but the mirror side of a mirror link.
func (s *Session) sendsContent() bool {
	return !(s.mode == ModeMirror && s.role == "follower")
}

// SessionOptions carries what the link row and handshake say about a link.
type SessionOptions struct {
	// Mode is the link mode: ModeReplica (default) or ModeMirror.
	Mode string
	// PeerProto is the peer's advertised relay protocol (home side, from
	// the WS query); a follower learns home's from the manifest.
	PeerProto int
	// ExpectResume (home side of a mirror link): the mirror advertised
	// that its first frame is a frameResumeFrom; the opening waits for it.
	ExpectResume bool
	// SendResume / ResumeFrom (mirror side): open with
	// frameResumeFrom(ResumeFrom).
	SendResume bool
	ResumeFrom int64
	// LastIntegrity (mirror side) schedules the next integrity pass.
	LastIntegrity time.Time
	// Publish (home side of a publish mirror link) is the link's scope.
	Publish *PublishPolicy
	// FederationID is the link row (attachments keep their state per
	// link); without it the link carries no files.
	FederationID uuid.UUID
	// FilesOff is the link's `files` switch turned off (default on,
	// §14.8.9 D3).
	FilesOff bool
	// Admit repeats the checks of the handshake once the session can be
	// found by a revoke; false ends it before the first frame.
	Admit func() bool
}

// Link modes (vault_federations.mode).
const (
	ModeReplica = "replica"
	ModeMirror  = "mirror"
)

// NewSession builds a replica relay session; call Run to drive it.
func (l *Links) NewSession(ctx context.Context, conn wsConn, vaultID uuid.UUID, peerURL, role string) *Session {
	return l.NewSessionWith(ctx, conn, vaultID, peerURL, role, SessionOptions{})
}

// NewSessionWith builds a relay session with explicit link options.
func (l *Links) NewSessionWith(ctx context.Context, conn wsConn, vaultID uuid.UUID, peerURL, role string, o SessionOptions) *Session {
	if ctx == nil {
		ctx = l.rootCtx
	}
	// Bound every inbound WS message regardless of which side created the
	// connection (home handler or follower dialer).
	if rl, ok := conn.(interface{ SetReadLimit(int64) }); ok {
		rl.SetReadLimit(maxRelayMessageBytes)
	}
	if o.Mode == "" {
		o.Mode = ModeReplica
	}
	sess := &Session{
		conn:        conn,
		vaultID:     vaultID,
		peerURL:     peerURL,
		role:        role,
		mode:        o.Mode,
		links:       l,
		deps:        l.deps,
		ctx:         ctx,
		sendCh:      make(chan []byte, sendBuffer),
		done:        make(chan struct{}),
		room:        make(chan struct{}, 1),
		idle:        make(chan struct{}),
		pumped:      make(chan struct{}),
		admit:       o.Admit,
		step1Sent:   map[string]bool{},
		denied:      map[string]bool{},
		createdHere: map[string]bool{},

		expectResume:  o.ExpectResume && o.Mode == ModeMirror && role == "home",
		resumeCh:      make(chan int64, 1),
		sendResume:    o.SendResume && o.Mode == ModeMirror && role == "follower",
		resumeFrom:    o.ResumeFrom,
		lastIntegrity: o.LastIntegrity,
		divergentSeen: map[string]bool{},
		fedID:         o.FederationID,
		bulkCh:        make(chan []byte),
	}
	sess.filesOn.Store(!o.FilesOff)
	if o.Publish != nil && o.Mode == ModeMirror && role == "home" {
		sess.publish = o.Publish
		sess.published = map[string]bool{}
	}
	sess.peerProto.Store(int32(o.PeerProto))
	sess.health = l.healthFor(vaultID, peerURL)
	sess.initFiles()
	return sess
}

// speaksV2 reports whether the peer advertised relay protocol v2.
func (s *Session) speaksV2() bool { return s.peerProto.Load() >= 2 }

func (s *Session) originKind() string { return OriginFederationPrefix + s.peerURL }

// send queues a frame; a full queue closes the session (slow peer).
func (s *Session) send(frame []byte) {
	select {
	case s.sendCh <- frame:
	case <-s.done:
	default:
		s.dropFull()
	}
}

func (s *Session) dropFull() {
	select {
	case <-s.done:
		return
	default:
	}
	s.deps.Log.Warn().Str("peer", s.peerURL).Msg("federation: send buffer full, dropping link")
	s.close()
}

// drop closes the link over one note, and says why: it redials, and the
// opening tells the peer what it may have. No title or path in the log.
func (s *Session) drop(noteID, reason string, err error) {
	if s.ended() {
		return
	}
	s.deps.Log.Warn().Err(err).Str("peer", s.peerURL).Str("vault", s.vaultID.String()).Str("note", noteID).
		Str("reason", reason).Msg("federation: closing link")
	s.close()
}

func (s *Session) ended() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

// flush queues frames and waits until they are written, as long as the writer
// gets on: it gives up when nothing was written for stall, or after most.
// Returns how many were not written.
func (s *Session) flush(frames [][]byte, stall, most time.Duration) int {
	start := time.Now()
	wrote, last := s.wrote.Load(), start
	t := time.NewTicker(roomPoll)
	defer t.Stop()
	next, idles := 0, 0
	left := func() int { return len(frames) - next + min(next, len(s.sendCh)) }
	for {
		var out chan<- []byte
		var frame []byte
		var idle <-chan struct{}
		if next == len(frames) {
			idle = s.idle
		} else if len(s.sendCh) < cap(s.sendCh)/2 { // the rest is for live edits
			out, frame = s.sendCh, frames[next]
		}
		select {
		case out <- frame:
			next++
		case <-idle:
			// The first one may have been on offer since before the last
			// frame was queued.
			if idles++; idles == 2 {
				return 0
			}
		case <-s.done:
			// The writer may have written the last one: wait for it, no more.
			// The connection is Run's, which ends what the writer waits for;
			// here it may be back in the pool already.
			select {
			case <-s.pumped:
			case <-time.After(time.Until(start.Add(most))):
				return max(1, left()) // it goes on: unwritten is not to be read
			}
			n := left()
			if s.unwritten && n < len(frames) {
				n++
			}
			return n
		case now := <-t.C:
			if n := s.wrote.Load(); n != wrote {
				wrote, last = n, now
			}
			if now.Sub(last) > stall || now.Sub(start) > most {
				return max(1, left()) // the writer still has one in hand
			}
		}
	}
}

func (s *Session) close() {
	s.once.Do(func() {
		close(s.done)
		s.expire()
		_ = s.conn.Close()
	})
}

// expire ends what the reader and the writer wait for on the connection:
// Close does nothing on one that fiber handed over. It goes to the connection
// under the WebSocket, whose deadlines any goroutine may set.
func (s *Session) expire() {
	if c, ok := s.conn.(interface{ NetConn() net.Conn }); ok {
		_ = c.NetConn().SetDeadline(time.Now())
	}
}

// waitPump (after close) waits for the writer. One that was about to write
// sets its own deadline over the one close set, so it is set again.
func (s *Session) waitPump() {
	t := time.NewTicker(20 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-s.pumped:
			return
		case <-t.C:
			s.expire()
		}
	}
}

// writeTime is how long one frame may take. A peer that is busy reads nothing
// for a while and is still there: it takes in a manifest, or sends its own
// opening, inside its read loop, minutes for a book of thousands of notes. Only
// one that is gone loses its link here; close does not wait for this.
func writeTime(size int) time.Duration {
	return writeTimeout + time.Duration(size/(32<<10))*time.Second
}

// writeTimeout is a variable for the tests.
var writeTimeout = 10 * time.Minute

// Run drives the session until the connection drops or ctx is cancelled.
// Blocking; the caller owns reconnection policy.
func (s *Session) Run() error {
	s.links.add(s)
	// A revoke or a pause from here on finds the session. One that came
	// between the handshake and now did not: look once more, before anything
	// is sent.
	if s.admit != nil && !s.admit() {
		s.links.remove(s)
		s.close()
		close(s.pumped) // there is no writer
		return errLinkChanged
	}
	// Last: the handler gives the connection back when Run returns, and the
	// pump must not touch it then.
	defer s.waitPump()
	defer s.links.remove(s)
	defer s.close()

	go func() {
		defer close(s.pumped)
		s.writePump()
	}()
	go func() {
		select {
		case <-s.ctx.Done():
			s.close()
		case <-s.done:
		}
	}()

	switch {
	case s.role == "home" && s.expectResume:
		// The mirror's first frame says where to resume from; the read
		// loop hands it over. A mirror that never sends it gets the full
		// manifest after resumeWait.
		s.loadCaps()
		go func() {
			var seq int64
			select {
			case seq = <-s.resumeCh:
			case <-time.After(resumeWait):
			case <-s.done:
				return
			}
			if err := s.sendOpeningFrom(seq); err != nil {
				s.deps.Log.Warn().Err(err).Str("peer", s.peerURL).Msg("federation: mirror opening")
				s.close()
				return
			}
			s.headLoop()
		}()
	case s.role == "home":
		s.loadCaps()
		if err := s.sendOpening(); err != nil {
			return err
		}
		if s.mode == ModeMirror {
			go s.headLoop()
		}
	case s.mode == ModeMirror:
		if s.sendResume {
			s.bf.mu.Lock()
			s.bf.resuming = s.resumeFrom > 0
			s.bf.mu.Unlock()
			s.send(EncodeResumeFrom(s.resumeFrom))
		}
		go s.integrityLoop()
	}
	return s.readLoop()
}

// writePump writes queued frames. Note, control, hide and delete frames
// (sendCh) always go before the next file chunk (bulkCh): a live
// keystroke waits behind at most one 64 KiB chunk (§14.8.2).
func (s *Session) writePump() {
	for {
		var frame []byte
		select {
		case frame = <-s.sendCh:
		default:
			select {
			case frame = <-s.sendCh:
			case frame = <-s.bulkCh:
			case s.idle <- struct{}{}:
				continue
			case <-s.done:
				return
			}
		}
		if s.ended() {
			s.unwritten = true
			return // nothing goes out after a revoke or a pause
		}
		select {
		case s.room <- struct{}{}:
		default:
		}
		if d, ok := s.conn.(interface{ SetWriteDeadline(time.Time) error }); ok {
			_ = d.SetWriteDeadline(time.Now().Add(writeTime(len(frame))))
		}
		if err := s.conn.WriteMessage(binaryMessage, frame); err != nil {
			s.unwritten = true
			s.close()
			return
		}
		s.wrote.Add(1)
		countFrame("out", frame)
		s.health.frame("out")
	}
}

// sendOpening (home): manifest of every note, a Step1 per note so the
// follower can send us what we're missing while we send Step2s with what
// they're missing, then the current signed control state (F3).
func (s *Session) sendOpening() error { return s.sendOpeningFrom(0) }

// sendOpeningFrom is the opening; a mirror that resumes from a home seq
// gets the change log after it instead of the manifest when possible.
// Opening frames are queued blocking (the writer drains them), so a large
// vault cannot overflow the send buffer before the link even starts.
func (s *Session) sendOpeningFrom(resumeFrom int64) error {
	rules, err := s.links.openingRules(s.vaultID)
	if err != nil {
		return err
	}
	controlSent := s.primeFoldersWith(rules)
	sendControl := func() {
		if !controlSent {
			s.sendControl()
		}
	}
	if s.mode == ModeMirror && resumeFrom > 0 && s.publish == nil {
		ok, err := s.sendResumeChanges(resumeFrom)
		if err != nil {
			return err
		}
		if ok {
			s.deps.Log.Info().Str("peer", s.peerURL).Str("vault", s.vaultID.String()).Int64("from", resumeFrom).
				Msg("federation: mirror resumed from its home seq")
			sendControl()
			s.sendHead(true)
			// The files have no resume point: a resumed mirror gets the
			// file manifest too (§14.8.3).
			s.startFileOpening()
			return nil
		}
	}
	// Every listing reads the rules, and none is made without them.
	list := func() ([]NoteMeta, error) {
		rules, err := s.links.openingRules(s.vaultID)
		if err != nil {
			return nil, err
		}
		metas, err := s.listNotes(rules)
		if err == nil && s.publish != nil {
			metas, err = s.publishScope(rules, metas)
		}
		if err == nil {
			err = s.rulesHeld(rules)
		}
		return metas, err
	}
	mark := s.reach.mark()
	metas, err := list()
	if err != nil {
		return err
	}
	if metas, err = s.queueManifest(mark, metas, list); err != nil {
		return err
	}
	if s.speaksV2() {
		for _, m := range metas {
			if s.ended() {
				return nil
			}
			s.offerWait(m.ID, func() ([][]byte, error) { return s.meta2Now(m.ID) })
		}
	}
	// A mirror never authors content: nothing to ask it for (§A4.3).
	if s.mode != ModeMirror {
		for _, m := range metas {
			if !s.waitRoom() {
				return nil
			}
			s.sendStep1(m.ID)
		}
	}
	sendControl()
	if s.mode == ModeMirror {
		s.sendHead(true)
	}
	s.startFileOpening()
	return nil
}

// sendControl queues home's current signed control document.
func (s *Session) sendControl() {
	if s.deps.ControlCurrent == nil {
		return
	}
	s.queueControl(func() []byte {
		if state, sig, ok := s.controlFor(); ok {
			return EncodeControlState(state, sig)
		}
		return nil
	})
}

// queueControl queues a control document built under pushMu, so that it is
// never an older one than a push already queued, and waits for room without
// the lock.
func (s *Session) queueControl(build func() []byte) (sent bool) {
	for {
		if !s.waitRoom() { // building signs: not for nothing
			return false
		}
		s.pushMu.Lock()
		doc := build()
		sent = doc != nil && s.tryQueue(doc)
		s.pushMu.Unlock()
		if sent || doc == nil {
			return sent
		}
	}
}

func (s *Session) listAllNotes() ([]NoteMeta, error) {
	return s.listNotes(s.links.rules(s.vaultID))
}

// listNotes lists what the peer may have under the given rules, in one
// statement: pages of a list ordered by the last edit skip a note that is
// edited in between, and a mirror deletes what is not listed. During a push
// the document on its way counts too, as for one note (level).
func (s *Session) listNotes(rules []*folders.Rule) ([]NoteMeta, error) {
	notes, err := s.deps.Notes.ListForVault(s.ctx, s.vaultID, 0, 0)
	if err != nil {
		return nil, err
	}
	out := make([]NoteMeta, 0, len(notes))
	for _, n := range notes {
		if s.level(rules, n.Path) < folders.Read {
			continue // restricted: only to a peer that may read it (§14.5)
		}
		out = append(out, NoteMeta{ID: n.ID, Path: n.Path, Title: n.Title, Epoch: n.CRDTEpoch})
	}
	return out, nil
}

func (s *Session) readLoop() error {
	for {
		_, data, err := s.conn.ReadMessage()
		if err != nil {
			select {
			case <-s.done:
				return nil // deliberate close
			default:
				return err
			}
		}
		select {
		case <-s.done:
			return nil // a frame of before a revoke or a pause is not applied after it
		default:
		}
		countFrame("in", data)
		s.health.frame("in")
		frame, err := DecodeFrame(data)
		if err != nil {
			return fmt.Errorf("federation: bad frame from %s: %w", s.peerURL, err)
		}
		if err := s.handleFrame(frame); err != nil {
			s.deps.Log.Warn().Err(err).Str("peer", s.peerURL).Msg("federation: frame handling")
		}
	}
}

func (s *Session) handleFrame(f Frame) error {
	if isFileFrame(f.Type) {
		return s.handleFileFrame(f)
	}
	if s.role == "home" && f.Type == frameManifest {
		f.Manifest = s.dropRestrictedManifest(f)
	}
	if s.role == "home" && s.touchesRestricted(f) {
		// Home drops every follower frame that creates, edits, moves or
		// deletes a note under a restricted folder the link's peer may
		// not write, or that takes a note out of a rule (§14.5).
		id := f.NoteID
		if id == "" {
			id = f.Note.ID
		}
		s.deny(f, id, "folder")
		return nil
	}
	if f.Type == frameNoteHide {
		return s.handleHide(f)
	}
	if s.mode == ModeMirror {
		var handled bool
		var err error
		if s.role == "home" {
			handled, err = s.homeMirrorFrame(f)
		} else {
			handled, err = s.mirrorFrame(f)
		}
		if handled {
			return err
		}
	}
	switch f.Type {
	case frameManifest:
		// Only home sends a manifest. A follower that sends one would
		// otherwise make home create every listed note (G3).
		if s.role != "follower" {
			s.deny(f, "", "manifest_from_follower")
			return nil
		}
		// Follower side: make sure every home note exists locally, then
		// Step1 each so home sends us what we lack. Then advertise the
		// notes home doesn't know about.
		s.peerProto.Store(int32(f.Proto))
		known := map[string]bool{}
		for _, m := range f.Manifest {
			known[m.ID] = true
			s.markHomeHeld(m.ID)
		}
		s.opened.Store(true)
		s.flushHeld()
		for _, m := range f.Manifest {
			gone, err := s.deletedOffline(m)
			if err != nil {
				s.drop(m.ID, "tombstone not readable", err)
				return err
			}
			if gone {
				// G2: deleted here while the link was down. Tell home
				// (it authorizes, G3) instead of recreating it locally.
				s.send(EncodeNoteDelete(m.ID))
				continue
			}
			if err := s.ensureNote(m); err != nil {
				s.deps.Log.Warn().Err(err).Str("note", m.ID).Msg("federation: manifest ensure")
				continue
			}
			s.sendStep1(m.ID)
		}
		locals, err := s.listAllNotes()
		if err != nil {
			return err
		}
		for _, m := range locals {
			if known[m.ID] {
				continue
			}
			s.send(EncodeNoteAnnounce(m))
			if s.speaksV2() {
				if frame := s.links.meta2Frame(s.vaultID, m); frame != nil {
					s.send(frame)
				}
			}
			s.sendStep1(m.ID)
		}
		return nil

	case frameNoteMeta2:
		return s.handleMeta2(f)

	case frameNoteAnnounce:
		if s.role == "home" {
			// Before any lookup: an id the store cannot take is one bad
			// frame, not a failed read that ends the link each time.
			if err := validateNoteID(f.Note.ID); err != nil {
				return err
			}
			if _, err := s.deps.Notes.Get(s.ctx, s.vaultID, f.Note.ID); err != nil {
				if !errors.Is(err, domain.ErrNotFound) {
					s.drop(f.Note.ID, "note not readable", err)
					return err
				}
				// G2: a follower that was offline while home deleted the
				// note re-announces it. Same history as the one home
				// ended: answer with the delete instead of recreating it.
				gone, newID, err := s.deletedHere(f.Note)
				if err != nil {
					// An error alone is only logged: the link has to end, and
					// the next one asks again.
					s.drop(f.Note.ID, "tombstone not readable", err)
					return err
				}
				if gone && newID != "" {
					s.deps.Log.Warn().Str("peer", s.peerURL).Str("vault", s.vaultID.String()).Str("note", f.Note.ID).
						Msg("federation: refused an old copy of a note that is in a restricted folder or was in one")
					s.sendGone(f.Note.ID, newID)
					return nil
				}
				if gone {
					s.deps.Log.Info().Str("peer", s.peerURL).Str("note", f.Note.ID).
						Msg("federation: refused to resurrect a deleted note")
					s.sendGone(f.Note.ID, newID)
					return nil
				}
				if !s.authorize(domain.CapNoteCreate, f, f.Note.ID) {
					return nil
				}
				s.noteRetiredID(f.Note.ID)
				s.markCreatedHere(f.Note.ID)
			}
		} else {
			s.markHomeHeld(f.Note.ID)
		}
		if err := s.ensureNote(f.Note); err != nil {
			return err
		}
		s.sendStep1(f.Note.ID)
		return nil

	case frameNoteDelete:
		if err := validateNoteID(f.NoteID); err != nil {
			return err
		}
		if s.role == "home" && !s.authorize(domain.CapNoteDelete, f, f.NoteID) {
			// Home is authoritative: give the peer its copy back.
			s.reannounce(f.NoteID)
			return nil
		}
		if s.role == "follower" && s.deps.DropParked != nil {
			// Home's erasure reaches a history parked here too (LGPD).
			if err := s.deps.DropParked(s.ctx, s.vaultID, f.NoteID); err != nil {
				return err
			}
		}
		if s.deps.Delete == nil {
			return nil
		}
		if err := s.deps.Delete(s.ctx, s.vaultID, f.NoteID); err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return nil // idempotent: already gone locally
			}
			return err
		}
		// Relay onward to the vault's other links, skipping the source.
		s.links.fanDelete(s.vaultID, f.NoteID, s)
		return nil

	case frameNoteMove:
		if err := validateNoteID(f.Note.ID); err != nil {
			return err
		}
		if err := validateRelPath(f.Note.Path); err != nil {
			return err
		}
		if s.role == "home" {
			cur, err := s.deps.Notes.Get(s.ctx, s.vaultID, f.Note.ID)
			if err != nil {
				if errors.Is(err, domain.ErrNotFound) {
					return nil
				}
				return err
			}
			// A path change is a move; a title-only change is an edit
			// (the REST surface draws the same line).
			need := domain.CapNoteEdit
			if cur.Path != f.Note.Path {
				need = domain.CapNoteMove
			}
			if !s.authorize(need, f, f.Note.ID) {
				s.offer(cur.ID, func() ([][]byte, error) {
					cur, err := s.deps.Notes.Get(s.ctx, s.vaultID, f.Note.ID)
					if err != nil {
						return nil, unlessGone(err)
					}
					if ok, err := s.mayHaveAt(cur.ID, cur.Path); err != nil || !ok {
						return nil, err
					}
					return [][]byte{EncodeNoteMove(NoteMeta{ID: cur.ID, Path: cur.Path, Title: cur.Title})}, nil
				})
				return nil
			}
		}
		if s.deps.Move == nil {
			return nil
		}
		if err := s.deps.Move(s.ctx, s.vaultID, f.Note.ID, f.Note.Path, f.Note.Title); err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return nil // note never landed here; announce will bring it
			}
			return err
		}
		s.links.fanMove(s.vaultID, f.Note, s)
		return nil

	case frameControlState:
		// Only followers accept control state, and only from their home.
		if s.role != "follower" || s.deps.ControlApply == nil {
			return nil
		}
		seq, err := s.deps.ControlApply(s.ctx, s.vaultID, s.peerURL, f.Payload, f.Sig)
		if err != nil {
			// Verification failure means a hostile or misconfigured
			// peer: drop the link rather than run on unverified state.
			return fmt.Errorf("federation: control state rejected: %w", err)
		}
		// A folder that left the document stays held (enforced) until
		// home's listing on this link says which notes under it stay:
		// in the opening the document comes before the manifest.
		s.flushHeld()
		s.send(EncodeControlAck(seq))
		return nil

	case frameControlAck:
		if s.role == "home" && s.deps.ControlAcked != nil {
			s.deps.ControlAcked(s.vaultID, s.peerURL, f.Seq)
		}
		return nil

	case frameNoteSync:
		if err := validateNoteID(f.NoteID); err != nil {
			return err
		}
		msg, err := wsync.DecodeMessage(f.Payload)
		if err != nil {
			return err
		}
		if msg.Type != wsync.MessageSync {
			return nil // awareness etc. not relayed in F2
		}
		switch msg.SyncSub {
		case wsync.SyncStep1:
			return s.handleStep1(f.NoteID, msg.Body)
		case wsync.SyncStep2, wsync.SyncUpdate:
			if s.role == "home" && !s.authorizeContent(f, msg.Body) {
				return nil
			}
			if err := s.applyRemote(f.NoteID, msg.Body); err != nil {
				return err
			}
			if s.role == "follower" {
				s.noteHomeUpdate(f.NoteID, msg.Body)
				s.restoreParked(f.NoteID)
			}
			return nil
		}
		return nil

	default:
		return nil
	}
}

// handleMeta2 applies replicated frontmatter (G1) and relays it onward.
func (s *Session) handleMeta2(f Frame) error {
	if err := validateNoteID(f.Note.ID); err != nil {
		return err
	}
	if s.role == "home" && !s.authorize(domain.CapNoteEdit, f, f.Note.ID) {
		return nil
	}
	if s.deps.ApplyFrontmatter == nil {
		return nil
	}
	if err := s.deps.ApplyFrontmatter(s.ctx, s.vaultID, f.Note.ID, f.Payload); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil
		}
		return err
	}
	s.links.fanMeta2(s.vaultID, f.Note.ID, s)
	return nil
}

// ---- tombstone-aware reconciliation (G2) ------------------------------------------

// lastTombstone wraps deps.Tombstone (nil-safe). A failed read is an error,
// never "no tombstone": the note would come back open.
func (s *Session) lastTombstone(noteID string) (epoch string, found bool, err error) {
	if s.deps.Tombstone == nil {
		return "", false, nil
	}
	if epoch, found, err = s.deps.Tombstone(s.ctx, s.vaultID, noteID); err != nil {
		return "", false, fmt.Errorf("federation: tombstone of %q: %w", noteID, err)
	}
	return epoch, found, nil
}

// deletedHere (home side) reports whether an announced note is one this
// server ended: a tombstone of the same history, or that history in a live
// note whose text the announced one would open (livesOn, newID): the tombstone
// of a re-key is pruned, the history stays. A tombstone or an announce without
// an epoch (written before epochs were tracked) counts as the same history:
// refusing a resurrection beats losing an erasure.
func (s *Session) deletedHere(m NoteMeta) (gone bool, newID string, err error) {
	epoch, found, err := s.lastTombstone(m.ID)
	if err != nil {
		return false, "", err
	}
	if found && (epoch == "" || m.Epoch == "" || epoch == m.Epoch) {
		return true, "", nil
	}
	newID, err = s.livesOn(m)
	return newID != "", newID, err
}

// livesOn is the other id under which home has the history a peer names, when
// taking the peer's note would open that text: the live note is under a rule
// that does not cover the peer's path, or it took an opaque id and the peer
// has it under a title-derived one. The other way round, the peer moved the
// note into a folder while the link was down, and its edits come with it: ""
// then, and home takes the note.
//
// A limit: a note that was moved from one restricted folder to another on the
// follower, while the link was down, is refused as well when the second one
// has other readers by a rule of its own. Home's place for it stands, and what
// was written on the follower meanwhile is lost.
func (s *Session) livesOn(m NoteMeta) (string, error) {
	if s.deps.NotesByEpoch == nil || m.Epoch == "" {
		return "", nil
	}
	live, err := s.deps.NotesByEpoch(s.ctx, s.vaultID, m.Epoch)
	if err != nil {
		return "", fmt.Errorf("federation: notes by epoch: %w", err)
	}
	if len(live) == 0 {
		return "", nil
	}
	// Not s.links.rules: its answer to a failed read, one rule over
	// everything, covers the peer's path too, and the text would open.
	rules, err := s.links.openingRules(s.vaultID)
	if err != nil {
		return "", fmt.Errorf("federation: folder rules: %w", err)
	}
	for _, n := range live {
		if n.ID == m.ID {
			continue
		}
		if folders.IsOpaqueID(n.ID) && !folders.IsOpaqueID(m.ID) || slices.ContainsFunc(rules, func(r *folders.Rule) bool {
			return r.Matches(n.Path) && !r.Matches(m.Path)
		}) {
			return n.ID, nil
		}
	}
	return "", nil
}

// deletedOffline (follower side) reports whether a note home still lists
// was deleted here, in the very history home holds. Only an exact epoch
// match counts: home may have recreated the id since.
func (s *Session) deletedOffline(m NoteMeta) (bool, error) {
	if s.role != "follower" || m.Epoch == "" || validateNoteID(m.ID) != nil {
		return false, nil // ensureNote refuses the id
	}
	if _, err := s.deps.Notes.Get(s.ctx, s.vaultID, m.ID); err == nil {
		return false, nil
	} else if !errors.Is(err, domain.ErrNotFound) {
		return false, err
	}
	epoch, found, err := s.lastTombstone(m.ID)
	if err != nil || !found || epoch != m.Epoch {
		return false, err
	}
	if s.deps.TombstoneReason != nil {
		// A note home hid from this link (§14.5) was not deleted here:
		// never send that back as an erasure.
		r, err := s.deps.TombstoneReason(s.ctx, s.vaultID, m.ID)
		if err != nil {
			return false, fmt.Errorf("federation: tombstone reason of %q: %w", m.ID, err)
		}
		return r == "" || r == "deleted", nil
	}
	return true, nil
}

// reannounce sends the peer home's copy of a note (metadata + full state)
// after refusing its delete.
func (s *Session) reannounce(noteID string) {
	s.sendContent(noteID, false)
}

// ---- home-side authorization of follower frames (G3) ----------------------------

// loadCaps reads the link's ceiling from home's control state.
func (s *Session) loadCaps() {
	// One at a time: a push that read the old ceiling does not put it back
	// over the one a refresh read after it.
	s.capsMu.Lock()
	defer s.capsMu.Unlock()
	var caps domain.CapabilitySet
	if s.deps.PeerCaps != nil {
		caps = s.deps.PeerCaps(s.ctx, s.vaultID, s.peerURL)
	}
	s.setCaps(caps)
}

func (s *Session) setCaps(caps domain.CapabilitySet) {
	if caps == nil {
		caps = domain.CapabilitySet{}
	}
	s.caps.Store(&caps)
}

func (s *Session) peerHas(c domain.Capability) bool {
	caps := s.caps.Load()
	return caps != nil && caps.Has(c)
}

func (s *Session) markCreatedHere(noteID string) {
	s.guardMu.Lock()
	s.createdHere[noteID] = true
	s.guardMu.Unlock()
}

func (s *Session) wasCreatedHere(noteID string) bool {
	s.guardMu.Lock()
	defer s.guardMu.Unlock()
	return s.createdHere[noteID]
}

// authorize reports whether the follower link may do what f asks on home.
// A refusal drops the frame (the link stays up: an offline edit made
// before a role change would otherwise make the link flap forever) and is
// audited once per (frame kind, note) per connection.
func (s *Session) authorize(c domain.Capability, f Frame, noteID string) bool {
	if s.peerHas(c) {
		return true
	}
	s.deny(f, noteID, "capability_missing:"+string(c))
	return false
}

// authorizeContent gates a Step2/Update from a follower: note.edit, or
// note.create for the first content of a note this link just created. A
// no-op update (the [0,0] Step2 of an up-to-date peer, or data home
// already holds) passes silently: it changes nothing.
func (s *Session) authorizeContent(f Frame, update []byte) bool {
	if s.peerHas(domain.CapNoteEdit) {
		return true
	}
	if s.wasCreatedHere(f.NoteID) && s.peerHas(domain.CapNoteCreate) {
		return true
	}
	if s.isNoop(f.NoteID, update) {
		return false
	}
	s.deny(f, f.NoteID, "capability_missing:"+string(domain.CapNoteEdit))
	return false
}

// isNoop reports whether update would change nothing in the note's
// current state. Evaluated on a throwaway copy, never on the live doc.
func (s *Session) isNoop(noteID string, update []byte) bool {
	if len(update) == 0 || (len(update) == 2 && update[0] == 0 && update[1] == 0) {
		return true
	}
	state, err := s.withDoc(noteID, func(doc *crdt.Doc) ([]byte, error) {
		return doc.EncodeStateAsUpdate()
	})
	if err != nil {
		return false
	}
	probe, err := crdt.LoadDoc(state)
	if err != nil {
		return false
	}
	defer probe.Close()
	changed, err := probe.ApplyUpdateChanged(update)
	return err == nil && !changed
}

func frameKind(t uint64) string {
	switch t {
	case frameManifest:
		return "manifest"
	case frameNoteSync:
		return "note_sync"
	case frameNoteAnnounce:
		return "announce"
	case frameNoteDelete:
		return "delete"
	case frameNoteMove:
		return "move"
	case frameNoteMeta2:
		return "note_meta2"
	case frameNoteHide:
		return "hide"
	case frameControlState:
		return "control_state"
	case frameControlAck:
		return "control_ack"
	case frameMirrorAck:
		return "mirror_ack"
	case frameResumeFrom:
		return "resume_from"
	case frameChangesEnd:
		return "changes_end"
	case frameFileManifest, frameFileAnnounce, frameFileRemove, frameBlobWant, frameBlobChunk, frameBlobNack, frameFileAck:
		return fileFrameNames[t]
	default:
		return fmt.Sprintf("frame_%d", t)
	}
}

// deny logs and audits (deduplicated) a refused follower frame.
func (s *Session) deny(f Frame, noteID, reason string) {
	kind := frameKind(f.Type)
	s.health.deny(denyCause(reason))
	key := kind + "|" + noteID + "|" + reason
	s.guardMu.Lock()
	first := !s.denied[key]
	s.denied[key] = true
	s.guardMu.Unlock()
	if !first {
		return
	}
	s.deps.Log.Warn().Str("peer", s.peerURL).Str("vault", s.vaultID.String()).
		Str("frame", kind).Str("note", noteID).Str("reason", reason).
		Msg("federation: follower frame denied")
	if s.deps.Audit != nil {
		s.deps.Audit(s.ctx, s.vaultID, domain.ActionFederationPeerDenied, map[string]any{
			"peer_url": s.peerURL,
			"frame":    kind,
			"note_id":  noteID,
			"reason":   reason,
		})
	}
}

// sendStep1 advertises our state vector for a note, once per connection.
func (s *Session) sendStep1(noteID string) {
	s.step1Mu.Lock()
	already := s.step1Sent[noteID]
	s.step1Sent[noteID] = true
	s.step1Mu.Unlock()
	if already {
		return
	}
	sv, err := s.withDoc(noteID, func(doc *crdt.Doc) ([]byte, error) {
		return doc.StateVectorV1()
	})
	if err != nil {
		s.deps.Log.Warn().Err(err).Str("note", noteID).Msg("federation: step1 state vector")
		return
	}
	s.offer(noteID, func() ([][]byte, error) {
		if ok, err := s.mayHave(noteID); err != nil || !ok {
			return nil, err
		}
		return [][]byte{EncodeNoteSync(noteID, wsync.EncodeSyncStep1(sv))}, nil
	})
}

// handleStep1 answers the peer's state vector with the diff they lack.
func (s *Session) handleStep1(noteID string, sv []byte) error {
	if s.role == "follower" && validateNoteID(noteID) == nil {
		// Home asks only about notes it holds and this link carries
		// (its opening, or a create of ours it accepted).
		s.markHomeHeld(noteID)
		s.noteHomeSV(noteID, sv)
	}
	// Never answer for a note this side does not hold: loading it would
	// hand out an empty (or lazily seeded) doc for an id the peer made up.
	if n, err := s.deps.Notes.Get(s.ctx, s.vaultID, noteID); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil
		}
		return err
	} else if !s.carries(n.Path) {
		return nil // answered like a note this side does not hold
	}
	if s.mode == ModeMirror && s.role == "home" {
		return s.answerMirrorStep1(noteID, sv)
	}
	var err error
	s.offer(noteID, func() ([][]byte, error) {
		var diff []byte
		diff, err = s.withDoc(noteID, func(doc *crdt.Doc) ([]byte, error) {
			return doc.EncodeDiffSince(sv)
		})
		if err != nil || len(diff) == 0 {
			return nil, nil
		}
		if ok, err := s.mayHave(noteID); err != nil || !ok {
			return nil, err
		}
		return [][]byte{EncodeNoteSync(noteID, wsync.EncodeSyncStep2(diff))}, nil
	})
	return err
}

// applyRemote merges a remote update into local state: live room when one
// exists (persists, broadcasts to local clients, schedules mirror), cold
// path otherwise (persist + immediate mirror). Both persist via
// PersistChange, so Links.OnPersist relays it onward to other links.
func (s *Session) applyRemote(noteID string, update []byte) error {
	if len(update) == 0 {
		return nil
	}
	if _, err := s.deps.Notes.Get(s.ctx, s.vaultID, noteID); err != nil {
		return fmt.Errorf("federation: update for unknown note %q: %w", noteID, err)
	}
	origin := s.originKind()
	if s.deps.Rooms != nil {
		_, err := s.deps.Rooms.ApplyUpdate(s.ctx, s.vaultID, noteID, update, wsync.ApplyOptions{
			Origin: origin, Mirror: wsync.MirrorDebounced,
		})
		return err
	}
	doc, err := s.deps.Registry.LoadDoc(s.ctx, s.vaultID, noteID)
	if err != nil {
		return err
	}
	defer doc.Close()
	if err := doc.CheckClientAlias(update); err != nil {
		return err
	}
	if err := doc.ApplyUpdate(update); err != nil {
		return err
	}
	if err := s.deps.Registry.PersistChange(s.ctx, s.vaultID, noteID, update, uuid.Nil, origin, doc); err != nil {
		return err
	}
	text, err := doc.Text()
	if err != nil {
		return err
	}
	return s.deps.Mirror(s.ctx, s.vaultID, noteID, text)
}

// withDoc runs fn against the note's doc — the live room's shared doc when
// one exists, else a freshly-loaded (and closed) one.
func (s *Session) withDoc(noteID string, fn func(*crdt.Doc) ([]byte, error)) ([]byte, error) {
	if s.deps.Rooms != nil {
		var out []byte
		err := s.deps.Rooms.View(s.ctx, s.vaultID, noteID, func(doc *crdt.Doc) error {
			var err error
			out, err = fn(doc)
			return err
		})
		return out, err
	}
	doc, err := s.deps.Registry.LoadDoc(s.ctx, s.vaultID, noteID)
	if err != nil {
		return nil, err
	}
	defer doc.Close()
	return fn(doc)
}

// ensureNote creates the local metadata row for a remote-announced note.
// The file lands on first mirrored update.
func (s *Session) ensureNote(m NoteMeta) error {
	if err := validateNoteID(m.ID); err != nil {
		return err
	}
	if err := validateRelPath(m.Path); err != nil {
		return err
	}
	if _, err := s.deps.Notes.Get(s.ctx, s.vaultID, m.ID); err == nil {
		return nil
	} else if !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	now := time.Now().UTC()
	// Adopt the sender's epoch (when it sent one): the doc this row will
	// hold is the sender's history, relayed. Existing rows keep theirs.
	if err := s.deps.Notes.Upsert(s.ctx, domain.Note{
		ID:        m.ID,
		VaultID:   s.vaultID,
		Path:      m.Path,
		Title:     m.Title,
		CreatedAt: now,
		UpdatedAt: now,
		CRDTEpoch: m.Epoch,
	}); err != nil {
		return err
	}
	// A note hidden here earlier comes back with what was written here,
	// once home's state for it has arrived.
	s.awaitParked(m)
	return nil
}

func validateNoteID(id string) error {
	if id == "" || len(id) > 256 || strings.ContainsAny(id, "/\\\x00") || strings.HasPrefix(id, ".") || !utf8.ValidString(id) {
		return fmt.Errorf("%w: invalid note id %q", domain.ErrValidation, id)
	}
	return nil
}

// validateRelPath gates peer-supplied note paths with the shared canonical
// note-path policy (.md only, no dot/hidden segments — a peer must not be
// able to target .lumi/vault.yaml or similar). Peers send canonical paths,
// so no normalisation is attempted. fs.SafeJoin remains the authoritative
// containment check on every disk access.
func validateRelPath(p string) error {
	return domain.ValidateNotePath(p)
}

// countFrame feeds the relay counters (lumi_relay_frames_total /
// lumi_relay_bytes_total). Unknown types are bucketed as "other".
func countFrame(dir string, frame []byte) {
	kind := "other"
	if t, _, err := readVarUint(frame); err == nil && t >= frameManifest && t <= frameFileAck {
		kind = frameKind(t)
	}
	metrics.RelayFrames.With(dir, kind).Inc()
	metrics.RelayBytes.With(dir).Add(int64(len(frame)))
}

// ---- restricted folders (docs/SPEC-ENTERPRISE.md §8, §14.5) ----------------------

// rules returns the book's restricted folders (nil without any). A
// lookup failure answers a catch-all rule: nothing leaves (fail closed).
func (l *Links) rules(vaultID uuid.UUID) []*folders.Rule {
	if l.deps.FolderRules == nil {
		return nil
	}
	rs, err := l.deps.FolderRules(l.rootCtx, vaultID)
	if err != nil {
		return []*folders.Rule{{PrefixFold: ""}}
	}
	return rs
}

// noteRetiredID records that a peer makes a note under an id another note
// left. Home cannot tell a new note from an old copy that got a new history
// on a server older than this rule: it takes the note, and says so.
func (s *Session) noteRetiredID(noteID string) {
	if s.deps.TombstoneRekeyed == nil {
		return
	}
	if _, ok := s.deps.TombstoneRekeyed(s.ctx, s.vaultID, noteID); !ok {
		return
	}
	s.deps.Log.Warn().Str("peer", s.peerURL).Str("vault", s.vaultID.String()).Str("note", noteID).
		Msg("federation: a peer made a note under a retired id")
	if s.deps.Audit != nil {
		s.deps.Audit(s.ctx, s.vaultID, domain.ActionFederationRetiredID, map[string]any{
			"peer_url": s.peerURL, "note_id": noteID,
		})
	}
}

// restrictedPath reports a path under any rule of the book.
func (l *Links) restrictedPath(vaultID uuid.UUID, path string) bool {
	return folders.UnderAny(l.rules(vaultID), path)
}

// restrictedNote reports a stored note under any rule of the book, with
// its path. err: the note could not be read, so no peer may be told.
func (l *Links) restrictedNote(vaultID uuid.UUID, noteID string) (string, bool, error) {
	rs := l.rules(vaultID)
	if len(rs) == 0 {
		return "", false, nil
	}
	n, err := l.deps.Notes.Get(l.rootCtx, vaultID, noteID)
	if err != nil {
		return "", false, err
	}
	// Read again: a rule may have moved with the note since.
	return n.Path, folders.UnderAny(l.rules(vaultID), n.Path), nil
}

// folderState is what a home-side session last told its peer about
// restricted folders: the folders of the control document it sent (only
// the rows naming its peer), the local rules and the ceiling they were
// evaluated with. Reach changes are diffed against it.
type folderState struct {
	set   bool // something was told on this link
	sent  []*folders.Rule
	local []*folders.Rule
	caps  domain.CapabilitySet
}

// sentFolders returns the folders last sent to the peer.
func (s *Session) folderSnap() folderState {
	s.folderMu.Lock()
	defer s.folderMu.Unlock()
	return s.folders
}

func (s *Session) setFolderSnap(f folderState) {
	f.set = true
	s.folderMu.Lock()
	s.folders = f
	s.folderMu.Unlock()
}

func (s *Session) currentCaps() domain.CapabilitySet {
	if c := s.caps.Load(); c != nil {
		return *c
	}
	return nil
}

// levelWith is the peer's level on path given the book's local rules, the
// folders it was sent and the link ceiling. A path under a local rule
// that the peer was not sent is none: the follower would not enforce it.
func (s *Session) levelWith(local, sent []*folders.Rule, caps domain.CapabilitySet, path string) folders.Level {
	var matching []*folders.Rule
	for _, r := range local {
		if r.Matches(path) {
			matching = append(matching, r)
		}
	}
	if len(matching) == 0 {
		return folders.Write // no rule: the book level decides elsewhere
	}
	if s.publish != nil || s.role != "home" {
		if s.role != "home" {
			return folders.Write // follower → home: home decides
		}
		return folders.None // publish links never carry restricted folders
	}
	if s.peerProto.Load() < 3 {
		// A pre-E6 peer neither reads the folders of a control document
		// nor enforces them on its own readers: a restricted note never
		// crosses to it (E5 behaviour), whatever its ACL rows say.
		return folders.None
	}
	for _, r := range matching {
		found := false
		for _, sr := range sent {
			if sr.PrefixFold == r.PrefixFold {
				found = true
				break
			}
		}
		if !found {
			return folders.None
		}
	}
	// The document the peer holds bounds what it enforces; the book's
	// current rules bound what it may have now. A row removed locally
	// takes effect at once, before (or without) a re-signed document.
	return min(remoteLevel(sent, s.peerURL, path, caps), remoteLevel(local, s.peerURL, path, caps))
}

// carries reports whether this session may send a note at path to its
// peer (§14.5): always on a follower's side (home decides), never for a
// restricted note on a publish link, else only if some subject of the
// peer may read the path.
func (s *Session) carries(path string) bool {
	local := s.links.rules(s.vaultID)
	if !folders.UnderAny(local, path) {
		return true
	}
	return s.level(local, path) >= folders.Read
}

// peerWrites reports whether the peer may write at path (§14.5).
func (s *Session) peerWrites(path string) bool {
	local := s.links.rules(s.vaultID)
	if !folders.UnderAny(local, path) {
		return true
	}
	return s.level(local, path) >= folders.Write
}

// hideFrame tells the peer it lost a note: a hide frame to v3 peers, a
// delete to older ones (their only way to drop it).
func (s *Session) hideFrame(noteID string) []byte {
	if s.peerProto.Load() >= 3 {
		return EncodeNoteHide(noteID)
	}
	return EncodeNoteDelete(noteID)
}

// sendWhole sends the peer a note in full (announce, frontmatter, state);
// idempotent for a note it already holds.
func (s *Session) sendWhole(noteID string) {
	s.sendContent(noteID, true)
}

func (s *Session) sendContent(noteID string, frontmatter bool) {
	s.offer(noteID, func() ([][]byte, error) {
		_, frames, err := s.whole(noteID, frontmatter)
		return frames, err
	})
}

// whole is a note in full, with the row it was read from. The row is empty
// when the peer may not have it, the frames when its document cannot be
// loaded.
func (s *Session) whole(noteID string, frontmatter bool) (m NoteMeta, frames [][]byte, err error) {
	n, err := s.deps.Notes.Get(s.ctx, s.vaultID, noteID)
	if err != nil {
		return NoteMeta{}, nil, unlessGone(err)
	}
	if !s.carries(n.Path) {
		return NoteMeta{}, nil, nil
	}
	state, docErr := s.withDoc(noteID, func(doc *crdt.Doc) ([]byte, error) { return doc.EncodeStateAsUpdate() })
	m = NoteMeta{ID: n.ID, Path: n.Path, Title: n.Title, Epoch: n.CRDTEpoch}
	if docErr == nil {
		frames = [][]byte{EncodeNoteAnnounce(m)}
		if frontmatter && s.speaksV2() {
			if frame := s.links.meta2Frame(s.vaultID, m); frame != nil {
				frames = append(frames, frame)
			}
		}
		frames = append(frames, EncodeNoteSync(noteID, wsync.EncodeSyncUpdate(state)))
	}
	if ok, err := s.mayHaveAt(noteID, n.Path); err != nil || !ok {
		return NoteMeta{}, nil, err // lost while the content was read
	}
	return m, frames, nil
}

// handleHide (follower) drops a note home says this link lost.
func (s *Session) handleHide(f Frame) error {
	if s.role != "follower" {
		s.deny(f, f.NoteID, "hide_from_follower")
		return nil
	}
	if err := validateNoteID(f.NoteID); err != nil {
		return err
	}
	hide := s.deps.Hide
	if hide == nil {
		hide = s.deps.Delete
	}
	if hide == nil {
		return nil
	}
	if err := s.hideKeeping(hide, f.NoteID, false); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil
		}
		return err
	}
	s.links.fanHide(s.vaultID, f.NoteID, s)
	return nil
}

// compileSent reads the folders of a control document a link was sent.
func compileSent(vaultID uuid.UUID, state []byte) []*folders.Rule {
	if len(state) == 0 {
		return nil
	}
	var doc ControlState
	if json.Unmarshal(state, &doc) != nil {
		return nil
	}
	return compileFolders(vaultID, &doc)
}

// primeFolders (home, opening) records the folders the link is about to
// be sent. When there are any, the control document goes out first so
// the follower enforces them before it learns a single restricted note.
func (s *Session) primeFolders() (controlSent bool) {
	return s.primeFoldersWith(s.links.rules(s.vaultID))
}

func (s *Session) primeFoldersWith(local []*folders.Rule) (controlSent bool) {
	if s.role != "home" {
		return false
	}
	if s.deps.ControlCurrent == nil {
		s.setFolderSnap(folderState{local: local, caps: s.currentCaps()})
		return false
	}
	if len(local) == 0 {
		s.setFolderSnap(folderState{caps: s.currentCaps()})
		return false
	}
	return s.queueControl(func() []byte {
		local := s.links.rules(s.vaultID)
		state, sig, ok := s.controlFor()
		if !ok {
			s.setFolderSnap(folderState{local: local, caps: s.currentCaps()})
			return nil
		}
		sent := compileSent(s.vaultID, state)
		s.setFolderSnap(folderState{sent: sent, local: local, caps: s.currentCaps()})
		if len(sent) == 0 {
			return nil
		}
		return EncodeControlState(state, sig)
	})
}

// pushControl (home) delivers a new control document to the link and
// reconciles the notes whose reach changed (§14.5): notes the peer lost
// are hidden BEFORE the new document (so the follower never holds a note
// outside the rules it enforces), notes it gained are sent after.
func (s *Session) pushControl() {
	// Outside pushMu: a push that takes something back does not wait until
	// all that this one gave is read and sent. Each note is looked at again
	// when it is queued (reach.go).
	for _, id := range s.pushRights() {
		if s.ended() {
			return
		}
		s.sendWhole(id)
	}
}

// pushRights is the push up to its document, and returns the notes to send
// after it.
func (s *Session) pushRights() []string {
	s.pushMu.Lock()
	defer s.pushMu.Unlock()
	state, sig, ok := s.controlFor()
	old := s.folderSnap()
	s.loadCaps()
	local := s.links.rules(s.vaultID)
	next := folderState{local: local, caps: s.currentCaps()}
	if ok {
		next.sent = compileSent(s.vaultID, state)
	}
	mark := s.beginPush(next)
	var gained []string
	var keep []NoteMeta
	stillSent := map[string]bool{}
	for _, r := range next.sent {
		stillSent[r.PrefixFold] = true
	}
	var vanished []*folders.Rule
	for _, r := range old.sent {
		if !stillSent[r.PrefixFold] {
			vanished = append(vanished, r)
		}
	}
	if len(old.local) > 0 || len(local) > 0 {
		all := append(append(append(append([]*folders.Rule{}, old.local...), local...), old.sent...), next.sent...)
		notes, err := s.notesUnder(all)
		if err != nil {
			// Without the list we cannot hide what the peer lost before
			// the new document lands: drop the link (it redials and the
			// opening sends only what it may hold) rather than fail open.
			s.deps.Log.Warn().Err(err).Str("peer", s.peerURL).Str("vault", s.vaultID.String()).
				Msg("federation: control push could not list restricted notes; closing link")
			s.close()
			return nil
		}
		{
			for _, n := range notes {
				before := s.levelWith(old.local, old.sent, old.caps, n.Path) >= folders.Read
				after := s.levelWith(next.local, next.sent, next.caps, n.Path) >= folders.Read
				switch {
				case before && !after && s.neverSent(n.ID):
					// Re-keyed since the peer was told of the note, under an
					// id the peer never learns (§14.5).
				case before && !after:
					// The note moved or was deleted since the listing: by
					// where it is now.
					if !s.commit(n.ID, mark, func() [][]byte { return [][]byte{s.hideFrame(n.ID)} }) {
						s.loseUnlessCarried(n.ID)
					}
				case !before && after:
					gained = append(gained, n.ID)
				case before && after && folders.UnderAny(local, n.Path) && !folders.UnderAny(old.local, n.Path):
					// New to a rule the peer may read: the note may have
					// its new id since, and the old one was taken back.
					gained = append(gained, n.ID)
				case before && after && folders.UnderAny(vanished, n.Path):
					// The peer stops enforcing this folder and drops what
					// it holds under it unless home names it: name the
					// notes it keeps (declassified, §14.5) first.
					keep = append(keep, NoteMeta{ID: n.ID, Path: n.Path, Title: n.Title, Epoch: n.CRDTEpoch})
				}
			}
		}
	}
	// Attachments the link loses go before the document too, in the same
	// order as note hides; gained ones after it (§14.8.5).
	var fileGains []FileMeta
	releaseFiles := func() {}
	if s.fs != nil {
		g, fok, rel := s.fs.controlFiles(next)
		releaseFiles = rel
		if !fok {
			rel()
			s.deps.Log.Warn().Str("peer", s.peerURL).Str("vault", s.vaultID.String()).
				Msg("federation: control push could not compute the link's attachments; closing link")
			s.close()
			return nil
		}
		fileGains = g
	}
	var doc []byte
	if ok {
		doc = EncodeControlState(state, sig)
	}
	s.endPush(next, mark, keep, doc)
	if s.fs != nil {
		// Before a recompute may run: the removal of a file lost by then
		// would go first, and this announce of it after.
		s.fs.announce(fileGains)
	}
	releaseFiles()
	// Notes that moved during the push were judged by the narrower of the
	// two documents.
	return append(gained, s.reach.touched(mark)...)
}

// notesUnder lists the book's notes under any of rules.
func (s *Session) notesUnder(rules []*folders.Rule) ([]domain.Note, error) {
	notes, err := s.deps.Notes.ListForVault(s.ctx, s.vaultID, 0, 0)
	if err != nil {
		return nil, err
	}
	var out []domain.Note
	for _, n := range notes {
		if folders.UnderAny(rules, n.Path) {
			out = append(out, n)
		}
	}
	return out, nil
}

// touchesRestricted reports a follower frame home must drop (§14.5): one
// that writes under a restricted folder its peer may not write, reads
// (Step1) one it may not read, or takes a note out of a rule.
func (s *Session) touchesRestricted(f Frame) bool {
	rs := s.links.rules(s.vaultID)
	if len(rs) == 0 {
		return false
	}
	var target, id string
	switch f.Type {
	case frameNoteAnnounce, frameNoteMove, frameNoteMeta2:
		target, id = f.Note.Path, f.Note.ID
	case frameNoteDelete, frameNoteSync:
		id = f.NoteID
	default:
		return false
	}
	if target != "" && !s.peerWrites(target) {
		s.hideStale(f.Note)
		return true
	}
	if id == "" {
		return false
	}
	n, err := s.deps.Notes.Get(s.ctx, s.vaultID, id)
	if err != nil || !folders.UnderAny(rs, n.Path) {
		return false
	}
	if f.Type == frameNoteSync {
		msg, err := wsync.DecodeMessage(f.Payload)
		if err == nil && msg.Type == wsync.MessageSync && msg.SyncSub == wsync.SyncStep1 {
			return !s.carries(n.Path)
		}
		if err == nil && msg.Type == wsync.MessageSync && s.carries(n.Path) && s.isNoop(id, msg.Body) {
			return false // the empty answer of a read-only peer
		}
	}
	if f.Type == frameNoteAnnounce {
		// An announce of a note home holds changes nothing; a peer that
		// may not read it learns it lost it.
		if !s.carries(n.Path) {
			s.loseUnlessCarried(id)
			return true
		}
		return false
	}
	if !s.peerWrites(n.Path) {
		if !s.carries(n.Path) && f.Type != frameNoteDelete {
			s.loseUnlessCarried(id) // a stale copy the peer must drop
		}
		return true
	}
	if f.Type == frameNoteMove && target != "" {
		// Leaving a rule (declassify) needs folder.manage (§8.5).
		for _, r := range rs {
			if r.Matches(n.Path) && !r.Matches(target) && !s.peerHas(domain.CapFolderManage) {
				return true
			}
		}
	}
	return false
}

// dropRestrictedManifest removes the follower's manifest entries that
// name a restricted path or note the peer may not write (each audited).
func (s *Session) dropRestrictedManifest(f Frame) []NoteMeta {
	rs := s.links.rules(s.vaultID)
	if len(rs) == 0 {
		return f.Manifest
	}
	out := make([]NoteMeta, 0, len(f.Manifest))
	for _, m := range f.Manifest {
		hidden := !s.peerWrites(m.Path)
		if !hidden {
			if n, err := s.deps.Notes.Get(s.ctx, s.vaultID, m.ID); err == nil && !s.peerWrites(n.Path) {
				hidden = true
			}
		}
		if hidden {
			s.deny(f, m.ID, "folder")
			s.hideStale(m)
			continue
		}
		out = append(out, m)
	}
	return out
}

// hideStale (home) tells the peer to drop its copy of a note under a folder
// the link no longer carries (§14.5): a follower that was away while it lost
// access names it on reconnect (manifest, announce).
func (s *Session) hideStale(m NoteMeta) {
	if m.ID == "" || validateNoteID(m.ID) != nil {
		return
	}
	n, err := s.deps.Notes.Get(s.ctx, s.vaultID, m.ID)
	if errors.Is(err, domain.ErrNotFound) {
		// Gone here: re-keyed by the rule, or deleted since. The peer is
		// told only what it shows it had, the same history, or an id
		// every reader of the book had; any other name gets no answer.
		epoch, found, err := s.lastTombstone(m.ID)
		if err != nil {
			s.drop(m.ID, "tombstone not readable", err)
			return
		}
		same := epoch != "" && epoch == m.Epoch
		if found && (same || (epoch == "" || m.Epoch == "") && s.links.wasOpen(s.ctx, s.vaultID, m.ID)) {
			s.sendGone(m.ID, "")
			return
		}
		newID, err := s.livesOn(m)
		if err != nil {
			s.drop(m.ID, "note not readable", err)
			return
		}
		if newID != "" {
			s.sendGone(m.ID, newID)
		}
		return
	}
	if err != nil {
		s.drop(m.ID, "note not readable", err) // it would keep its copy
		return
	}
	if folders.UnderAny(s.links.rules(s.vaultID), n.Path) {
		s.loseUnlessCarried(m.ID)
	}
}

// sendGone answers a peer that still names a note home ended with the
// delete, and with the note under its new id when it was re-keyed and the
// peer may read it: the peer had no room for it at the same path before.
// newID "": its tombstone says.
func (s *Session) sendGone(id, newID string) {
	if s.publish != nil {
		// What a public mirror may have is decided by its scope, and the new
		// id is told by publishSync alone.
		s.setPublished(id, false)
		s.lose(id, EncodeNoteDelete(id))
		s.restoreLive(id)
		return
	}
	if newID == "" && s.deps.TombstoneRekeyed != nil {
		newID, _ = s.deps.TombstoneRekeyed(s.ctx, s.vaultID, id)
	}
	s.takeBack(id, newID != "")
	if newID != "" {
		s.sendWhole(newID)
	}
}

// markHomeHeld (follower) records a note home sent on this link: home
// sends only what the link may hold.
func (s *Session) markHomeHeld(id string) {
	s.folderMu.Lock()
	if s.homeHeld == nil {
		s.homeHeld = map[string]bool{}
	}
	s.homeHeld[id] = true
	s.folderMu.Unlock()
}

// flushHeld (follower, after the opening listing) settles the folders
// that left home's document: notes under them that home did not name on
// this link are hidden, then the folders stop being enforced. A hide
// that fails keeps the folder held (still enforced) for the next link.
func (s *Session) flushHeld() {
	if !s.opened.Load() || s.deps.HeldFolders == nil || !s.filesSettled() {
		return
	}
	held := s.deps.HeldFolders(s.links.rootCtx, s.vaultID)
	if len(held) == 0 {
		return
	}
	if !s.hideVanished(held, nil) {
		return
	}
	if s.fs != nil && !s.fs.purgeHeld(held) {
		return
	}
	if s.deps.ReleaseHeld != nil {
		folds := make([]string, 0, len(held))
		for _, r := range held {
			folds = append(folds, r.PrefixFold)
		}
		s.deps.ReleaseHeld(s.links.rootCtx, s.vaultID, folds)
	}
	if s.fs != nil {
		// Files that waited for the folder may be fetched now.
		go s.fs.retryHeld()
	}
}

// hideVanished (follower) drops held notes under a folder that left
// home's document (§14.5): this server stopped enforcing it, so a copy
// kept from before would open to every member. A note home listed or
// sent on this link is readable here and stays. It reports whether
// every such note is now hidden.
func (s *Session) hideVanished(before, after []*folders.Rule) bool {
	if len(before) == 0 {
		return true
	}
	still := map[string]bool{}
	for _, r := range after {
		still[r.PrefixFold] = true
	}
	var gone []*folders.Rule
	for _, r := range before {
		if !still[r.PrefixFold] {
			gone = append(gone, r)
		}
	}
	if len(gone) == 0 {
		return true
	}
	notes, err := s.notesUnder(gone)
	if err != nil {
		return false
	}
	hide := s.deps.Hide
	if hide == nil {
		hide = s.deps.Delete
	}
	if hide == nil {
		return false
	}
	hid, failed := 0, 0
	for _, n := range notes {
		s.folderMu.Lock()
		held := s.homeHeld[n.ID]
		s.folderMu.Unlock()
		if held {
			continue
		}
		if err := s.hideKeeping(hide, n.ID, true); err != nil && !errors.Is(err, domain.ErrNotFound) {
			s.deps.Log.Warn().Err(err).Str("note", n.ID).Msg("federation: hide under a vanished folder")
			failed++
			continue
		}
		hid++
	}
	if hid > 0 {
		// Hiding is the safe default; a note home could not name in time
		// comes back with a full opening: drop the link, and on a mirror
		// forget the resume point so the reconnect lists everything.
		if s.mode == ModeMirror && s.deps.HomeSeqApplied != nil {
			s.deps.HomeSeqApplied(s.vaultID, s.peerURL, 0)
		}
		s.deps.Log.Info().Str("vault", s.vaultID.String()).Int("hidden", hid).
			Msg("federation: folder left home's document; held notes hidden, reopening the link")
		s.close()
	}
	return failed == 0
}
