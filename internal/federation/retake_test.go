package federation

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/folders"
)

// retake is home's end of links whose queues the test reads, over a book
// whose notes are re-keyed as a new rule does (§8.7).
type retake struct {
	t     *testing.T
	home  *relaySide
	vault uuid.UUID
	rules []*folders.Rule
	newID map[string]string
}

func newRetake(t *testing.T) *retake {
	r := &retake{t: t, home: newRelaySide(t), vault: uuid.New(), newID: map[string]string{}}
	r.home.links.deps.FolderRules = func(context.Context, uuid.UUID) ([]*folders.Rule, error) { return r.rules, nil }
	r.home.links.deps.TombstoneRekeyed = func(_ context.Context, _ uuid.UUID, id string) (string, bool) {
		n, ok := r.newID[id]
		return n, ok
	}
	r.home.links.deps.ControlLink = func(context.Context, uuid.UUID, string, int) ([]byte, []byte, bool) { return nil, nil, false }
	return r
}

func (r *retake) link(peer string, o SessionOptions, told bool) *Session {
	conn, _ := newPipePair()
	o.PeerProto = RelayProtoVersion
	s := r.home.links.NewSessionWith(context.Background(), conn, r.vault, peer, "home", o)
	r.home.links.add(s)
	r.t.Cleanup(func() { r.home.links.remove(s) })
	if told {
		s.primeFolders()
	}
	return s
}

func (r *retake) rule(prefix string) {
	r.rules = append(r.rules, &folders.Rule{ID: uuid.New(), VaultID: r.vault, Prefix: prefix, PrefixFold: folders.Fold(prefix)})
}

func (r *retake) delete(id string) {
	r.t.Helper()
	if err := r.home.links.deps.Delete(context.Background(), r.vault, id); err != nil {
		r.t.Fatal(err)
	}
}

// rekey is the store's part of a rule over the note, without the relay's.
func (r *retake) rekey(id string) (newID string) {
	n, err := r.home.notes.Get(context.Background(), r.vault, id)
	if err != nil {
		r.t.Fatal(err)
	}
	r.delete(id)
	newID = folders.OpaqueID()
	r.home.seedNote(r.t, r.vault, newID, n.Path, n.Title, "text")
	r.newID[id] = newID
	return newID
}

// named are the ids the link was told are gone, and all it was told of.
func named(t *testing.T, s *Session) (gone, all map[string]bool) {
	t.Helper()
	gone, all = map[string]bool{}, map[string]bool{}
	for {
		select {
		case b := <-s.sendCh:
			f, err := DecodeFrame(b)
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{f.NoteID, f.Note.ID} {
				if id != "" {
					all[id] = true
				}
			}
			if f.Type == frameNoteDelete || f.Type == frameNoteHide {
				gone[f.NoteID] = true
			}
		default:
			return gone, all
		}
	}
}

// A rule over a note takes its old id back from every link that had it, also
// when a control push told the link of the rule before the delete came.
func TestFed_RekeyedNoteIsTakenBack(t *testing.T) {
	for name, pushFirst := range map[string]bool{"delete first": false, "a push between": true} {
		t.Run(name, func(t *testing.T) {
			r := newRetake(t)
			r.home.seedNote(t, r.vault, "salaries", "RH/Salaries.md", "Salaries", "text")
			replica, mirror := r.link(peerA, SessionOptions{}, true), r.link(peerB, SessionOptions{Mode: ModeMirror}, true)
			r.rule("RH/")
			newID := r.rekey("salaries")
			if pushFirst {
				replica.pushControl()
				mirror.pushControl()
			}
			r.home.links.NoteDeleted(r.vault, "salaries")
			for _, s := range []*Session{replica, mirror} {
				// A push may hide the new id (it cannot tell a note that got
				// one from a note that kept it), never send it.
				if gone, all := named(t, s); !gone["salaries"] || all[newID] && !gone[newID] {
					t.Errorf("%s: gone %v, named %v", s.peerURL, gone, all)
				}
			}
		})
	}
}

// A note that keeps its id under the new rule (a canvas) and is deleted
// before the links hear of the rule: they had it, so they are told.
func TestFed_DeletedBeforeThePushIsTakenBack(t *testing.T) {
	r := newRetake(t)
	r.home.seedNote(t, r.vault, "board.canvas", "RH/Board.canvas", "Board", "{}")
	s := r.link(peerA, SessionOptions{}, true)
	r.rule("RH/")
	r.delete("board.canvas")
	r.home.links.NoteDeleted(r.vault, "board.canvas")
	s.pushControl()
	if gone, _ := named(t, s); !gone["board.canvas"] {
		t.Fatal("the peer keeps it")
	}
}

// A canvas from before ids in a folder were opaque: its id is its title, and
// it went on under another one. Who never had it hears neither.
func TestFed_OldCanvasIDInAFolderIsNotTold(t *testing.T) {
	r := newRetake(t)
	r.rule("RH/")
	r.home.seedNote(t, r.vault, "demissao.canvas", "RH/Demissao.canvas", "Demissao", "{}")
	s := r.link(peerA, SessionOptions{}, true)
	newID := folders.OpaqueID() + ".canvas"
	r.home.seedNote(t, r.vault, newID, "RH/deep/Demissao.canvas", "Demissao", "{}")
	r.newID["demissao.canvas"] = newID
	r.delete("demissao.canvas")
	r.home.links.NoteDeleted(r.vault, "demissao.canvas")
	if _, all := named(t, s); len(all) != 0 {
		t.Errorf("the peer was told of %v", all)
	}
}

// Nobody hears the id of a note they never had: one of a restricted folder
// the link does not read, or any note on a link that was told nothing yet.
func TestFed_DeleteNeverNamesANoteThePeerNeverHad(t *testing.T) {
	r := newRetake(t)
	r.rule("RH/")
	a, b := folders.OpaqueID(), folders.OpaqueID()
	r.home.seedNote(t, r.vault, a, "RH/deep/Plan.md", "Plan", "text")
	r.home.seedNote(t, r.vault, b, "RH/Other.md", "Other", "text")
	told, fresh := r.link(peerA, SessionOptions{}, true), r.link(peerB, SessionOptions{}, false)
	r.rule("RH/deep/")
	r.newID[a] = b // its old id was opaque: no outsider ever saw it
	for _, id := range []string{a, b} {
		r.delete(id)
		r.home.links.NoteDeleted(r.vault, id)
	}
	for _, s := range []*Session{told, fresh} {
		if _, all := named(t, s); len(all) != 0 {
			t.Errorf("%s was told of %v", s.peerURL, all)
		}
	}
}

// When its last path cannot be read, a note's end is told only where it is
// known to have been: a public mirror is asked by its own list.
func TestFed_DeleteWithoutAPath(t *testing.T) {
	r := newRetake(t)
	r.home.seedNote(t, r.vault, "post", "blog/post.md", "Post", "text")
	replica := r.link(peerA, SessionOptions{}, true)
	pub := r.link(peerB, SessionOptions{Mode: ModeMirror, Publish: &PublishPolicy{Allowed: true, Scope: PublishScopeAll}}, true)
	pub.setPublished("post", true)
	r.rule("RH/")
	r.home.links.deps.TombstonePath = func(context.Context, uuid.UUID, string) (string, bool) { return "", false }
	r.delete("post")
	r.home.links.NoteDeleted(r.vault, "post")
	if gone, _ := named(t, pub); !gone["post"] {
		t.Error("the public mirror keeps the page")
	}
	if _, all := named(t, replica); all["post"] {
		t.Error("an id of unknown reach was sent")
	}
}

// A peer that comes back with a note home re-keyed or deleted under a folder
// loses it; a guessed name gets no answer.
func TestFed_StaleCopyNamedOnReturn(t *testing.T) {
	r := newRetake(t)
	secret := folders.OpaqueID()
	r.home.seedEpoch(t, r.vault, "salaries", "text", "e-1")
	r.home.seedEpoch(t, r.vault, secret, "text", "e-2")
	r.rekey("salaries")
	r.delete(secret)
	r.rule("RH/")
	s := r.link(peerA, SessionOptions{}, true)
	for _, c := range []struct {
		name string
		m    NoteMeta
		gone bool
	}{
		{"re-keyed", NoteMeta{ID: "salaries", Epoch: "e-1"}, true},
		{"re-keyed, from a peer without epochs", NoteMeta{ID: "salaries"}, true},
		{"re-keyed, another history", NoteMeta{ID: "salaries", Epoch: "e-9"}, false},
		{"deleted", NoteMeta{ID: secret, Epoch: "e-2"}, true},
		{"deleted, guessed", NoteMeta{ID: secret}, false},
		{"deleted, another history", NoteMeta{ID: secret, Epoch: "e-9"}, false},
		{"never here", NoteMeta{ID: "payroll", Epoch: "e-1"}, false},
	} {
		c.m.Path = "RH/x.md"
		if err := s.handleFrame(Frame{Type: frameNoteAnnounce, Note: c.m}); err != nil {
			t.Fatal(err)
		}
		gone, all := named(t, s)
		if gone[c.m.ID] != c.gone || !c.gone && len(all) != 0 {
			t.Errorf("%s: gone %v, named %v", c.name, gone, all)
		}
	}
}

// With a rule in the book a mirror gets the full list, not what changed since:
// it may be past the change that restricted a note.
func TestFed_MirrorResumeWithRulesIsAFullList(t *testing.T) {
	r := newRetake(t)
	log := newChangeLog(r.home.notes)
	r.home.links.deps.Changes = log.changes
	r.home.seedNote(t, r.vault, "open", "open.md", "Open", "text")
	log.touch("open")
	s := r.link(peerA, SessionOptions{Mode: ModeMirror}, true)
	if ok, err := s.sendResumeChanges(1); err != nil || !ok {
		t.Fatalf("without rules: %v %v", ok, err)
	}
	r.rule("RH/")
	if ok, err := s.sendResumeChanges(1); err != nil || ok {
		t.Fatalf("with rules: %v %v", ok, err)
	}
}
