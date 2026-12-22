package federation

import (
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// A delete names an id, and an id is not a history: once a note is re-keyed,
// a new note with the same title takes the old id. The frame carries no epoch
// and a peer cannot refuse it, so home keeps the two apart:
//
//   - an id that was re-keyed, or that a live note has again, is taken back
//     with a hide and then a delete. The hide leaves a "hidden" mark at the
//     peer, which it never sends home as an erasure (deletedOffline); the
//     delete erases the edits the peer had set aside;
//   - after it was queued, home looks at the id again and sends the live note
//     whole when there is one: what was queued before the delete is made good;
//   - a read that fails closes the link. The next opening lists what is live.

var errRulesChanged = errors.New("federation: the folder rules changed during the opening")

// roomPoll is how often an opening looks at the queue when the writer did not
// wake it.
const roomPoll = 20 * time.Millisecond

// waitRoom (opening) waits until the send queue is under half full, or the
// link ended: the other half is for what may not wait (live edits, hides, the
// answers to a mirror, the head).
func (s *Session) waitRoom() {
	if len(s.sendCh) < cap(s.sendCh)/2 {
		return
	}
	t := time.NewTicker(roomPoll)
	defer t.Stop()
	for len(s.sendCh) >= cap(s.sendCh)/2 {
		select {
		case <-s.done:
			return
		case <-s.room:
		case <-t.C:
		}
	}
}

// takeBack queues the end of a note at the peer.
func (s *Session) takeBack(id string, reused bool) {
	if reused && s.peerProto.Load() >= 3 {
		s.send(EncodeNoteHide(id))
	}
	s.send(EncodeNoteDelete(id))
	s.restoreLive(id)
}

// fanHide passes on that home took a note from this server, to the servers
// that have the book from here. As a hide and not a delete: they would send a
// deletion back up once the note is given again.
func (l *Links) fanHide(vaultID uuid.UUID, noteID string, except *Session) {
	path, known := "", false
	if l.deps.TombstonePath != nil {
		path, known = l.deps.TombstonePath(l.rootCtx, vaultID, noteID)
	}
	restricted := len(l.rules(vaultID)) > 0
	open := !folders.IsOpaqueID(noteID) // it was outside every rule once
	for _, s := range l.contentSessionsFor(vaultID) {
		switch {
		case s == except || s.role != "home":
		case s.publish != nil:
			s.publishDelete(noteID)
		case restricted && !s.hadNote(path, known, open):
		default:
			s.sendHide(noteID)
		}
	}
}

// restoreLive sends the note that has the id now, if any.
func (s *Session) restoreLive(id string) {
	if s.role != "home" {
		return
	}
	live, err := s.links.isLive(s.vaultID, id)
	switch {
	case err != nil:
		s.closeUnread(id, err)
	case live && s.publish != nil:
		s.publishSync(id, false)
	case live:
		s.sendWhole(id)
	}
}

func (s *Session) closeUnread(id string, err error) {
	s.deps.Log.Warn().Err(err).Str("peer", s.peerURL).Str("vault", s.vaultID.String()).Str("note", id).
		Msg("federation: note not readable, closing link")
	s.close()
}

func (l *Links) isLive(vaultID uuid.UUID, id string) (bool, error) {
	_, err := l.deps.Notes.Get(l.rootCtx, vaultID, id)
	if errors.Is(err, domain.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// openingRules reads the book's rules for an opening. Unlike rules, a failed
// lookup is an error: a list made without them would leave notes out, and a
// mirror deletes what is not listed.
func (l *Links) openingRules(vaultID uuid.UUID) ([]*folders.Rule, error) {
	if l.deps.FolderRules == nil {
		return nil, nil
	}
	return l.deps.FolderRules(l.rootCtx, vaultID)
}

// rulesHeld (opening) reports that the book's rules are still those a list was
// made with. A rule that came in between re-keyed notes on both sides of the
// reading, and told only what the link was known to hold by then.
func (s *Session) rulesHeld(was []*folders.Rule) error {
	now, err := s.links.openingRules(s.vaultID)
	if err != nil {
		return err
	}
	prefixes := make(map[string]bool, len(was))
	for _, r := range was {
		prefixes[r.PrefixFold] = true
	}
	same := len(now) == len(was)
	for _, r := range now {
		same = same && prefixes[r.PrefixFold]
	}
	if !same {
		return errRulesChanged
	}
	return nil
}
