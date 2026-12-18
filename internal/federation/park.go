package federation

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

// Parked edits (§14.5). A follower that hides a note on a live link keeps
// aside only what home does not have: the delta of the note's history
// since the state home is known to hold on this link. Known means home's
// Step1 for the note arrived in this session, merged with every update
// home sent in it. Home's content is never kept; a delete set may name
// home's items by id. The delta is on no surface. When home lists the
// note again under the same crdt_epoch and its state has arrived, the
// delta is applied over it and sent home. A different epoch never merges
// (CRDT-CLIENT-PROTOCOL lineage). Nothing is parked when the delta
// carries no item, or when home's state is not known in this session.
// A delete from home, a sever, and ParkedRetention erase parked deltas.

// ParkedRetention bounds how long a parked delta is kept.
const ParkedRetention = 30 * 24 * time.Hour

// ParkStore persists parked deltas (*pg.ParkedNoteStore).
type ParkStore interface {
	Park(ctx context.Context, vaultID uuid.UUID, noteID, epoch string, state []byte) error
	// Unpark returns and removes the delta parked for noteID under
	// epoch; nil when none (a delta under another epoch stays).
	Unpark(ctx context.Context, vaultID uuid.UUID, noteID, epoch string) ([]byte, error)
	// DropParked erases whatever is parked for noteID.
	DropParked(ctx context.Context, vaultID uuid.UUID, noteID string) error
	// DropParkedVault erases every delta parked for a book (a sever).
	DropParkedVault(ctx context.Context, vaultID uuid.UUID) error
	// PurgeParked erases deltas parked before cutoff.
	PurgeParked(ctx context.Context, cutoff time.Time) (int64, error)
}

// SetParkStore enables parking (and its retention purge). nil disables.
func (s *Service) SetParkStore(p ParkStore) { s.parked = p }

// purgeParked drops deltas older than ParkedRetention.
func (s *Service) purgeParked(ctx context.Context) {
	if s.parked == nil {
		return
	}
	if n, err := s.parked.PurgeParked(ctx, s.now().Add(-ParkedRetention)); err == nil && n > 0 {
		if s.links != nil {
			s.links.deps.Log.Info().Int64("purged", n).Msg("federation: parked edits past retention erased")
		}
	}
}

// homeState (follower, per session) is what home is known to hold for
// each note on this link: every update home sent and its Step1 vectors.
// A note's vector counts as known only once home's Step1 for it arrived
// in this session (home relays live updates before its opening's Step1s,
// so before that the vector may name only part of home's state). It is
// reset with every new session.
type homeState struct {
	mu    sync.Mutex
	sv    map[string]crdt.StateVector
	step1 map[string]bool
}

func (h *homeState) merge(noteID string, sv crdt.StateVector, step1 bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sv == nil {
		h.sv, h.step1 = map[string]crdt.StateVector{}, map[string]bool{}
	}
	cur := h.sv[noteID]
	if cur == nil {
		cur = crdt.StateVector{}
		h.sv[noteID] = cur
	}
	cur.Merge(sv)
	if step1 {
		h.step1[noteID] = true
	}
}

// noteHomeSV records home's Step1 vector for a note.
func (s *Session) noteHomeSV(noteID string, raw []byte) {
	sv, err := crdt.DecodeStateVector(raw)
	if err != nil {
		return
	}
	s.home.merge(noteID, sv, true)
}

// noteHomeUpdate records an update home sent (home holds what it sends).
func (s *Session) noteHomeUpdate(noteID string, update []byte) {
	sv, err := crdt.UpdateStateVector(update)
	if err != nil {
		return
	}
	s.home.merge(noteID, sv, false)
}

// knownHomeSV is the encoded state home holds for a note; nil unless
// home's Step1 for it arrived in this session.
func (s *Session) knownHomeSV(noteID string) []byte {
	s.home.mu.Lock()
	defer s.home.mu.Unlock()
	if !s.home.step1[noteID] {
		return nil
	}
	return s.home.sv[noteID].Encode()
}

func (s *Session) forgetHomeSV(noteID string) {
	s.home.mu.Lock()
	delete(s.home.sv, noteID)
	delete(s.home.step1, noteID)
	s.home.mu.Unlock()
}

// withNoteDoc runs fn on a note's doc (live room, else a loaded one).
func (l *Links) withNoteDoc(ctx context.Context, vaultID uuid.UUID, noteID string, fn func(*crdt.Doc) ([]byte, error)) ([]byte, error) {
	if l.deps.Rooms != nil {
		var out []byte
		err := l.deps.Rooms.View(ctx, vaultID, noteID, func(doc *crdt.Doc) error {
			var err error
			out, err = fn(doc)
			return err
		})
		return out, err
	}
	if l.deps.Registry == nil {
		return nil, errors.New("federation: no doc registry")
	}
	doc, err := l.deps.Registry.LoadDoc(ctx, vaultID, noteID)
	if err != nil {
		return nil, err
	}
	defer doc.Close()
	return fn(doc)
}

// localDelta is what the note holds beyond homeSV (home's known state);
// nil when that state is unknown or the delta carries no item.
func (l *Links) localDelta(ctx context.Context, vaultID uuid.UUID, noteID string, sv []byte) ([]byte, error) {
	if sv == nil {
		return nil, nil
	}
	delta, err := l.withNoteDoc(ctx, vaultID, noteID, func(doc *crdt.Doc) ([]byte, error) {
		return doc.EncodeDiffSince(sv)
	})
	if err != nil {
		return nil, err
	}
	items, err := crdt.UpdateStateVector(delta)
	if err != nil || len(items) == 0 {
		return nil, err
	}
	return delta, nil
}

// parkNote keeps a note's unsent delta aside before it is hidden.
func (l *Links) parkNote(ctx context.Context, vaultID uuid.UUID, noteID string, homeSV []byte) error {
	if l.deps.Park == nil || l.deps.Notes == nil {
		return nil
	}
	n, err := l.deps.Notes.Get(ctx, vaultID, noteID)
	if err != nil {
		return err
	}
	delta, err := l.localDelta(ctx, vaultID, noteID, homeSV)
	if err != nil || delta == nil {
		return err
	}
	return l.deps.Park(ctx, vaultID, noteID, n.CRDTEpoch, delta)
}

// hideKeeping parks a note's unsent delta, then hides it. strict: a
// delta that cannot be parked leaves the note in place (the caller keeps
// the folder enforced and retries); otherwise the hide wins (access
// control first) and the failure is logged.
func (l *Links) hideKeeping(ctx context.Context, hide DeleteFunc, vaultID uuid.UUID, noteID string, strict bool, homeSV []byte) error {
	if err := l.parkNote(ctx, vaultID, noteID, homeSV); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return err
		}
		if strict {
			return err
		}
		l.deps.Log.Warn().Err(err).Str("note", noteID).Msg("federation: hidden note's edits could not be parked")
	}
	return hide(ctx, vaultID, noteID)
}

// hideKeeping (session) parks on replicas only: a mirror writes nothing
// of its own.
func (s *Session) hideKeeping(hide DeleteFunc, noteID string, strict bool) error {
	if s.mode == ModeMirror {
		return hide(s.ctx, s.vaultID, noteID)
	}
	if err := s.links.hideKeeping(s.ctx, hide, s.vaultID, noteID, strict, s.knownHomeSV(noteID)); err != nil {
		return err
	}
	s.forgetHomeSV(noteID)
	return nil
}

// awaitParked (follower) notes that a re-listed note may have a parked
// delta; it is applied once home's state for the note has arrived.
func (s *Session) awaitParked(m NoteMeta) {
	if s.role != "follower" || s.mode == ModeMirror || s.deps.Unpark == nil || m.Epoch == "" {
		return
	}
	s.folderMu.Lock()
	if s.parkWait == nil {
		s.parkWait = map[string]string{}
	}
	s.parkWait[m.ID] = m.Epoch
	s.folderMu.Unlock()
}

// restoreParked (follower, after home's state for a note was applied)
// applies the note's parked delta over it and sends home the edits.
func (s *Session) restoreParked(noteID string) {
	s.folderMu.Lock()
	epoch, ok := s.parkWait[noteID]
	delete(s.parkWait, noteID)
	s.folderMu.Unlock()
	if !ok {
		return
	}
	// Same lineage only: the row's epoch is home's (ensureNote adopted it).
	if n, err := s.deps.Notes.Get(s.ctx, s.vaultID, noteID); err != nil || n.CRDTEpoch != epoch {
		return
	}
	delta, err := s.deps.Unpark(s.ctx, s.vaultID, noteID, epoch)
	if err != nil || len(delta) == 0 {
		return
	}
	if err := s.applyRemote(noteID, delta); err != nil {
		s.deps.Log.Warn().Err(err).Str("note", noteID).Msg("federation: parked edits could not be restored")
		if s.deps.Park != nil {
			_ = s.deps.Park(s.ctx, s.vaultID, noteID, epoch, delta)
		}
		return
	}
	s.send(EncodeNoteSync(noteID, wsync.EncodeSyncUpdate(delta)))
}
