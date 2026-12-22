package federation

import (
	"errors"
	"sync"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// reach orders what a session queues for its peer against what it takes
// back (§14.5). A sender decides from the database whether the peer may have
// a note, and queues it a moment later; in between, a hide or a delete of the
// note may have been queued by somebody else, and the note, sent after it,
// would stay with the peer.
//
// So a sender takes a mark BEFORE it reads anything, reads the content, then
// checks the peer's right, and queues with the mark: nothing is queued when
// something was taken back since, and the sender starts again. A frame is
// thus either queued before the hide, which then removes it, or decided on
// what was true after it.
//
// It is a counter and not a lock around the check because the check and the
// content need the database and the note's room: held over those, the lock
// would make a slow query of one link stop the editing of the book, and could
// deadlock with a room that is persisting (OnPersist). mu covers memory only:
// never a database call, a room or a network write.
//
// Lock order: Session.pushMu, fileSession.calcMu, reach.mu, then folderMu or
// pubMu.
type reach struct {
	mu  sync.Mutex
	seq uint64
	// all is the last change of the peer's rights as a whole (a control
	// push), note the last time one note was taken back or moved.
	all  uint64
	note map[string]uint64
	// unsent has the new ids of re-keyed notes the peer was not told: a push
	// must not name them in a hide.
	unsent map[string]bool
	// gap runs in tests between a decision and the lock it is queued under.
	gap func()
}

func (r *reach) lockToQueue() {
	if r.gap != nil {
		r.gap()
	}
	r.mu.Lock()
}

func (r *reach) mark() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seq
}

// bumpLocked records that id was taken back or moved ("" = the whole link).
func (r *reach) bumpLocked(id string) {
	r.seq++
	if id == "" {
		r.all = r.seq
		return
	}
	if r.note == nil {
		r.note = map[string]uint64{}
	}
	r.note[id] = r.seq
}

func (r *reach) staleLocked(id string, mark uint64) bool {
	return r.all > mark || r.note[id] > mark
}

// touched lists the notes taken back or moved since mark.
func (r *reach) touched(mark uint64) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for id, at := range r.note {
		if at > mark {
			out = append(out, id)
		}
	}
	return out
}

// offerTries bounds how often a sender starts again. Each time means the note
// was taken back or moved meanwhile; past it the link is dropped, and the
// next opening sends what the peer may have.
const offerTries = 16

const keptChanging = "kept changing while it was sent"

// tryQueue queues without waiting and reports whether there was room.
func (s *Session) tryQueue(frame []byte) bool {
	select {
	case s.sendCh <- frame:
		return true
	default:
		return false
	}
}

// commit runs under reach.mu when nothing about id changed since mark, and
// queues the frames it returns; ok=false when something did. A full queue
// drops the link, after the lock.
func (s *Session) commit(id string, mark uint64, fn func() [][]byte) (ok bool) {
	full := false
	s.reach.lockToQueue()
	if ok = !s.reach.staleLocked(id, mark); ok {
		for _, f := range fn() {
			if !s.tryQueue(f) {
				full = true
				break
			}
		}
	}
	s.reach.mu.Unlock()
	if full {
		s.dropFull()
	}
	return ok
}

// offer queues what build returns for a note (nothing: the peer may not have
// it). build reads the content first and the peer's right last; it runs
// again, from a new mark, while the note is being taken back or moved. An
// error is a failed read, not a note that is gone (unlessGone): sending
// nothing would leave the peer without it for good, so the link closes.
func (s *Session) offer(id string, build func() ([][]byte, error)) {
	for range offerTries {
		mark := s.reach.mark()
		frames, err := build()
		if err != nil {
			s.drop(id, "note not readable", err)
			return
		}
		if len(frames) == 0 || s.commit(id, mark, func() [][]byte { return frames }) {
			return
		}
	}
	s.drop(id, keptChanging, nil)
}

// offerWait is offer for the opening: it waits for room in the queue, without
// any lock, instead of dropping the link.
func (s *Session) offerWait(id string, build func() ([][]byte, error)) {
	for range offerTries {
		mark := s.reach.mark()
		frames, err := build()
		if err != nil {
			s.drop(id, "note not readable", err)
			return
		}
		if s.queueWait(id, mark, frames) {
			return
		}
	}
	s.drop(id, keptChanging, nil)
}

// unlessGone is nil for a note that does not exist.
func unlessGone(err error) error {
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	return err
}

func (s *Session) queueWait(id string, mark uint64, frames [][]byte) (ok bool) {
	for len(frames) > 0 {
		if !s.waitRoom() {
			return true // the link ended
		}
		s.reach.lockToQueue()
		stale := s.reach.staleLocked(id, mark)
		sent := !stale && s.tryQueue(frames[0])
		s.reach.mu.Unlock()
		switch {
		case stale:
			return false
		case sent:
			frames = frames[1:]
		}
	}
	return true
}

// lose tells the peer a note is gone; whatever a sender prepared before it
// is not queued after it.
func (s *Session) lose(id string, frame []byte) {
	s.reach.mu.Lock()
	s.reach.bumpLocked(id)
	sent := s.tryQueue(frame)
	s.reach.mu.Unlock()
	if !sent {
		s.dropFull()
	}
}

// touch makes senders of the note look again, with nothing to tell the peer.
func (s *Session) touch(id string) {
	s.reach.mu.Lock()
	s.reach.bumpLocked(id)
	s.reach.mu.Unlock()
}

// settleNewID (home) notes that the peer does not know the id a note was just
// re-keyed to, unless it may read it: then it is being sent.
func (s *Session) settleNewID(id string) {
	if id == "" {
		return
	}
	if ok, err := s.mayHave(id); ok || err != nil {
		return // unknown: a hide too many beats one too few
	}
	s.reach.mu.Lock()
	defer s.reach.mu.Unlock()
	if s.reach.unsent == nil {
		s.reach.unsent = map[string]bool{}
	}
	s.reach.unsent[id] = true
}

func (s *Session) neverSent(id string) bool {
	s.reach.mu.Lock()
	defer s.reach.mu.Unlock()
	return s.reach.unsent[id]
}

// loseUnlessCarried (home) takes a note back from the peer when it may not
// have it now, and reports whether it may. For a note the peer may have held:
// one that is gone meanwhile is deleted there, since its own delete is told
// only to those who could read where it was last.
func (s *Session) loseUnlessCarried(id string) (carried bool) {
	for range offerTries {
		mark := s.reach.mark()
		n, err := s.deps.Notes.Get(s.ctx, s.vaultID, id)
		frame := s.hideFrame(id)
		switch {
		case errors.Is(err, domain.ErrNotFound):
			frame = EncodeNoteDelete(id)
		case err != nil:
			s.drop(id, "note not readable", err)
			return false
		case s.carries(n.Path):
			return true
		}
		if s.commit(id, mark, func() [][]byte {
			s.reach.bumpLocked(id)
			return [][]byte{frame}
		}) {
			if err != nil {
				s.restoreLive(id) // a new note may have taken the id
			}
			return false
		}
	}
	s.drop(id, keptChanging, nil)
	return false
}

// loseWait is loseUnlessCarried for the opening of a mirror, whose copy may be
// older than hides: a delete, waiting for room.
func (s *Session) loseWait(id string) (carried bool) {
	s.offerWait(id, func() ([][]byte, error) {
		n, err := s.deps.Notes.Get(s.ctx, s.vaultID, id)
		if carried = err == nil && s.carries(n.Path); carried || unlessGone(err) != nil {
			return nil, unlessGone(err)
		}
		return [][]byte{EncodeNoteDelete(id)}, nil
	})
	return carried
}

// listed is a changed note as a resumed mirror is told of it: announce and
// frontmatter, nothing when it may not have the note.
func (s *Session) listed(id string) ([][]byte, error) {
	n, err := s.deps.Notes.Get(s.ctx, s.vaultID, id)
	if err != nil {
		return nil, unlessGone(err)
	}
	m := NoteMeta{ID: n.ID, Path: n.Path, Title: n.Title, Epoch: n.CRDTEpoch}
	frames := [][]byte{EncodeNoteAnnounce(m)}
	if s.speaksV2() {
		if frame := s.links.meta2Frame(s.vaultID, m); frame != nil {
			frames = append(frames, frame)
		}
	}
	if ok, err := s.mayHaveAt(id, n.Path); err != nil || !ok {
		return nil, err
	}
	return frames, nil
}

// mayHave reports whether the peer may have the stored note now. Senders ask
// it after they read the content: what was written after a loss is never sent.
// err is a failed read, not a note that is gone.
func (s *Session) mayHave(id string) (bool, error) {
	ok, err := s.mayHaveNow(id)
	if ok {
		s.reach.mu.Lock()
		delete(s.reach.unsent, id)
		s.reach.mu.Unlock()
	}
	return ok, err
}

func (s *Session) mayHaveNow(id string) (bool, error) {
	if s.role != "home" {
		return true, nil // home decides
	}
	if s.publish != nil {
		_, in, err := s.noteInScope(id)
		return in && s.isPublished(id), err
	}
	if len(s.links.rules(s.vaultID)) == 0 {
		return true, nil
	}
	n, err := s.deps.Notes.Get(s.ctx, s.vaultID, id)
	if err != nil {
		return false, unlessGone(err)
	}
	return s.carries(n.Path), nil
}

// mayHaveAt is mayHave for frames that name a path: the peer may read that
// one too, wherever the note is by now.
func (s *Session) mayHaveAt(id, path string) (bool, error) {
	if s.role == "home" && !s.carries(path) {
		return false, nil
	}
	return s.mayHave(id)
}

// queueManifest queues the opening's listing, taken after mark. Notes taken
// back or moved since are looked at again, and the whole list when the peer's
// rights changed.
func (s *Session) queueManifest(mark uint64, metas []NoteMeta, list func() ([]NoteMeta, error)) ([]NoteMeta, error) {
	for range offerTries {
		next := s.reach.mark()
		s.reach.mu.Lock()
		all := s.reach.all > mark
		s.reach.mu.Unlock()
		if all {
			var err error
			if metas, err = list(); err != nil {
				return nil, err
			}
		} else if ids := s.reach.touched(mark); len(ids) > 0 {
			var err error
			if metas, err = s.relist(metas, ids); err != nil {
				return nil, err
			}
		}
		mark = next
		frame := EncodeManifest(metas)
		for {
			s.reach.lockToQueue()
			stale := s.reach.all > mark
			for _, at := range s.reach.note {
				if stale = stale || at > mark; stale {
					break
				}
			}
			sent := !stale && s.tryQueue(frame)
			if sent && s.publish != nil {
				s.setPublishedList(metas)
			}
			s.reach.mu.Unlock()
			if sent {
				return metas, nil
			}
			if stale {
				break
			}
			if !s.waitRoom() {
				return metas, nil
			}
		}
	}
	return nil, errors.New("federation: the book kept changing during the opening")
}

// relist brings the entries of ids up to date in an opening's listing.
func (s *Session) relist(metas []NoteMeta, ids []string) ([]NoteMeta, error) {
	changed := make(map[string]bool, len(ids))
	for _, id := range ids {
		changed[id] = true
	}
	out := make([]NoteMeta, 0, len(metas))
	for _, m := range metas {
		if !changed[m.ID] {
			out = append(out, m)
		}
	}
	for _, id := range ids {
		if s.publish != nil {
			m, in, err := s.noteInScope(id)
			if err != nil {
				return nil, err
			}
			if in {
				out = append(out, m)
			}
			continue
		}
		n, err := s.deps.Notes.Get(s.ctx, s.vaultID, id)
		if unlessGone(err) != nil {
			return nil, err // left out, a mirror would delete it
		}
		if err == nil && s.carries(n.Path) {
			out = append(out, NoteMeta{ID: n.ID, Path: n.Path, Title: n.Title, Epoch: n.CRDTEpoch})
		}
	}
	return out, nil
}

// beginPush (home) makes the rights of next count at once, beside those the
// peer was last told: from here on nothing the peer is about to lose is
// queued. It returns the mark of the push.
func (s *Session) beginPush(next folderState) uint64 {
	s.reach.mu.Lock()
	defer s.reach.mu.Unlock()
	s.folderMu.Lock()
	s.pushing = &next
	s.folderMu.Unlock()
	s.reach.bumpLocked("")
	return s.reach.seq
}

// endPush queues the document, after the notes the peer keeps, and makes next
// what the peer was told.
func (s *Session) endPush(next folderState, mark uint64, keep []NoteMeta, doc []byte) {
	full := false
	s.reach.lockToQueue()
	for _, m := range keep {
		if s.reach.note[m.ID] <= mark { // else its move told the peer
			full = full || !s.tryQueue(EncodeNoteAnnounce(m))
		}
	}
	if doc != nil {
		full = full || !s.tryQueue(doc)
	}
	s.folderMu.Lock()
	next.set = true
	s.folders, s.pushing = next, nil
	s.folderMu.Unlock()
	s.reach.bumpLocked("") // an opening listed by the narrower document lists again
	s.reach.mu.Unlock()
	if full {
		s.dropFull()
	}
}

// level is the peer's level on a path under one of the local rules: what it
// was told, and during a push also what it is about to be told.
func (s *Session) level(local []*folders.Rule, path string) folders.Level {
	s.folderMu.Lock()
	told, pushing := s.folders, s.pushing
	s.folderMu.Unlock()
	l := s.levelWith(local, told.sent, s.currentCaps(), path)
	if pushing != nil {
		l = min(l, s.levelWith(local, pushing.sent, pushing.caps, path))
	}
	return l
}
