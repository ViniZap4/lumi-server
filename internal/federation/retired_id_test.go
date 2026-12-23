package federation

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// notesByEpoch plays pg.NoteStore.NotesByEpoch.
func (m *memNoteRepo) notesByEpoch(_ context.Context, vaultID uuid.UUID, epoch string) (out []domain.Note, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, n := range m.rows {
		if n.VaultID == vaultID && n.CRDTEpoch == epoch {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// A follower that was away while a note was re-keyed comes back after the
// tombstone was pruned. The history is the live note's: home does not take
// the old copy as a new open note.
func TestFed_OldCopyOfRekeyedNoteAfterPruning(t *testing.T) {
	const newID = "n01jf8x3zzzzzzzzzzzzzzzzzzz"
	for _, restricted := range []bool{false, true} {
		name := "open now"
		if restricted {
			name = "restricted"
		}
		t.Run(name, func(t *testing.T) {
			ctx, vaultID := context.Background(), uuid.New()
			home, follower := newRelaySide(t), newRelaySide(t)
			home.links.deps.NotesByEpoch = home.notes.notesByEpoch
			home.seedEpoch(t, vaultID, "alpha", "words", "e-alpha-1")
			stop := link(t, home, follower, vaultID)
			waitFor(t, "alpha on follower", func() bool {
				text, ok := follower.mirror.get(vaultID, "alpha")
				return ok && text == "words"
			})
			stop()

			if err := home.notes.delete(vaultID, "alpha"); err != nil {
				t.Fatal(err)
			}
			home.notes.mu.Lock()
			clear(home.notes.tombs) // pruned
			clear(home.notes.paths)
			home.notes.mu.Unlock()
			if err := home.notes.Upsert(ctx, domain.Note{ID: newID, VaultID: vaultID, Path: "alpha.md", Title: "alpha",
				CreatedAt: time.Now(), UpdatedAt: time.Now(), CRDTEpoch: "e-alpha-1"}); err != nil {
				t.Fatal(err)
			}
			if err := home.registry.InitFromText(ctx, vaultID, newID, "words", uuid.Nil, "seed"); err != nil {
				t.Fatal(err)
			}
			if restricted {
				rules := []*folders.Rule{{ID: uuid.New(), VaultID: vaultID, Prefix: "alpha", PrefixFold: folders.Fold("alpha")}}
				home.links.deps.FolderRules = func(context.Context, uuid.UUID) ([]*folders.Rule, error) { return rules, nil }
			}

			link(t, home, follower, vaultID)
			waitFor(t, "the old copy goes", func() bool { return !hasNote(follower, vaultID, "alpha") })
			time.Sleep(100 * time.Millisecond)
			if hasNote(home, vaultID, "alpha") {
				t.Fatal("home took the old copy as a new note")
			}
			if restricted {
				if hasNote(follower, vaultID, newID) {
					t.Fatal("the follower has the restricted note")
				}
				return
			}
			waitFor(t, "the note under its new id", func() bool { return hasNote(follower, vaultID, newID) })
		})
	}
}

// The other way round: the note goes into the folder on the follower, while the
// link is down, and is edited there. Home still has it open under the old id;
// the moved note has the same history, and is not an old copy.
func TestFed_NoteMovedIntoFolderOnFollowerKeepsItsEdits(t *testing.T) {
	const newID = "n01jf8x3yyyyyyyyyyyyyyyyyyy"
	ctx, vaultID := context.Background(), uuid.New()
	home, a := newRelaySide(t), newRelaySide(t)
	twoFolderHome(home)
	home.links.deps.NotesByEpoch = home.notes.notesByEpoch
	(&rulesBox{}).install(a, vaultID)
	a.links.deps.TombstoneReason = func(context.Context, uuid.UUID, string) (string, error) { return "hidden", nil }
	home.seedEpoch(t, vaultID, "pub", "BASE", "e-pub-1")
	_, stop := liveLinkTo(t, home, a, vaultID, peerA)
	waitFor(t, "pub on A", func() bool { return hasNote(a, vaultID, "pub") && a.text(t, vaultID, "pub") == "BASE" })
	stop()

	// The store's part of a move into a rule: a new id, the same history.
	if err := a.notes.delete(vaultID, "pub"); err != nil {
		t.Fatal(err)
	}
	if err := a.notes.Upsert(ctx, domain.Note{ID: newID, VaultID: vaultID, Path: "RH/pub.md", Title: "pub",
		CreatedAt: time.Now(), UpdatedAt: time.Now(), CRDTEpoch: "e-pub-1"}); err != nil {
		t.Fatal(err)
	}
	a.repo.mu.Lock()
	was, is := snKey(vaultID, "pub"), snKey(vaultID, newID)
	if s, ok := a.repo.snaps[was]; ok {
		a.repo.snaps[is] = s
	}
	a.repo.updates[is] = a.repo.updates[was]
	delete(a.repo.snaps, was)
	delete(a.repo.updates, was)
	a.repo.mu.Unlock()
	a.localEdit(t, vaultID, newID, "BASE OFFLINE-EDIT")

	_, stop = liveLinkTo(t, home, a, vaultID, peerA)
	defer stop()
	waitFor(t, "the moved note at home, with its edit", func() bool {
		return hasNote(home, vaultID, newID) && home.text(t, vaultID, newID) == "BASE OFFLINE-EDIT"
	})
	time.Sleep(100 * time.Millisecond)
	if !hasNote(a, vaultID, newID) || a.text(t, vaultID, newID) != "BASE OFFLINE-EDIT" {
		t.Fatal("the follower lost the moved note or its edit")
	}
}

// Which way opens text.
func TestFed_LivesOnOnlyWhereItWouldOpen(t *testing.T) {
	const x, y = "n01jf8x3zzzzzzzzzzzzzzzzzzz", "n01jf8x3yyyyyyyyyyyyyyyyyyy"
	home, vaultID := newRelaySide(t), uuid.New()
	home.links.deps.NotesByEpoch = home.notes.notesByEpoch
	rule := func(p string) *folders.Rule {
		return &folders.Rule{ID: uuid.New(), VaultID: vaultID, Prefix: p, PrefixFold: folders.Fold(p)}
	}
	rules := []*folders.Rule{rule("RH/"), rule("RH/Alto/"), rule("Fin/")}
	home.links.deps.FolderRules = func(context.Context, uuid.UUID) ([]*folders.Rule, error) { return rules, nil }
	conn, _ := newPipePair()
	s := home.links.NewSession(context.Background(), conn, vaultID, "https://follower.example", "home")
	for i, c := range []struct {
		liveID, live, id, path string
		refused                bool
	}{
		{x, "RH/a.md", "a", "a.md", true},
		{x, "a.md", "a", "a.md", true}, // moved out again: its id stays opaque
		{x, "RH/a.md", y, "a.md", true},
		{x, "RH/a.md", y, "Fin/a.md", true},
		{x, "RH/Alto/a.md", y, "RH/a.md", true},
		{"a", "a.md", y, "RH/a.md", false}, // moved in on the follower
		{x, "RH/a.md", y, "RH/a.md", false},
		{x, "RH/a.md", y, "RH/Alto/a.md", false},
		{"a", "a.md", "b", "b.md", false},
	} {
		epoch := fmt.Sprint("e", i)
		if err := home.notes.delete(vaultID, "a"); err != nil && !errors.Is(err, domain.ErrNotFound) {
			t.Fatal(err)
		}
		if err := home.notes.Upsert(context.Background(), domain.Note{ID: c.liveID, VaultID: vaultID, Path: c.live, CRDTEpoch: epoch}); err != nil {
			t.Fatal(err)
		}
		got, err := s.livesOn(NoteMeta{ID: c.id, Path: c.path, Epoch: epoch})
		if err != nil || (got != "") != c.refused {
			t.Errorf("home has %s at %s, the peer %s at %s: %q %v", c.liveID, c.live, c.id, c.path, got, err)
		}
	}

	// Two notes of one history (re-keyed on both servers): every one counts,
	// not only the first.
	for _, n := range []domain.Note{{ID: "a", Path: "a.md"}, {ID: x, Path: "RH/a.md"}} {
		n.VaultID, n.CRDTEpoch = vaultID, "two"
		if err := home.notes.Upsert(context.Background(), n); err != nil {
			t.Fatal(err)
		}
	}
	if live, _ := home.notes.notesByEpoch(context.Background(), vaultID, "two"); len(live) != 2 || live[0].ID != "a" {
		t.Fatalf("the harmless note is not first: %+v", live)
	}
	if got, err := s.livesOn(NoteMeta{ID: y, Path: "b.md", Epoch: "two"}); err != nil || got != x {
		t.Errorf("two live notes: %q %v", got, err)
	}
}

// Rules that cannot be read are no reason to take the note, nor to refuse it:
// the link ends, and the next one asks again. Each read may be the one that
// fails.
func TestFed_UnreadableRulesOpenNoOldCopy(t *testing.T) {
	const x, y = "n01jf8x3zzzzzzzzzzzzzzzzzzz", "n01jf8x3yyyyyyyyyyyyyyyyyyy"
	boom := errors.New("connection reset")
	run := func(fails func(call int) bool) (made, ended bool) {
		home, vaultID := newRelaySide(t), uuid.New()
		home.links.deps.NotesByEpoch = home.notes.notesByEpoch
		if err := home.notes.Upsert(context.Background(), domain.Note{ID: x, VaultID: vaultID, Path: "RH/a.md", CRDTEpoch: "e1"}); err != nil {
			t.Fatal(err)
		}
		conn, _ := newPipePair()
		s := home.links.NewSession(context.Background(), conn, vaultID, "https://follower.example", "home")
		s.setCaps(domain.CapabilitySet{domain.CapAll})
		calls := 0
		s.links.deps.FolderRules = func(context.Context, uuid.UUID) ([]*folders.Rule, error) {
			if calls++; fails(calls) {
				return nil, boom
			}
			return []*folders.Rule{{ID: uuid.New(), VaultID: vaultID, Prefix: "RH/", PrefixFold: "rh/"}}, nil
		}
		_ = s.handleFrame(Frame{Type: frameNoteAnnounce, Note: NoteMeta{ID: y, Path: "a.md", Epoch: "e1"}})
		return hasNote(home, vaultID, y), s.ended()
	}
	if made, ended := run(func(int) bool { return false }); made || ended {
		t.Fatalf("rules read: made %v, link ended %v", made, ended)
	}
	stopped := false
	for k := 1; k <= 6; k++ {
		made, ended := run(func(call int) bool { return call == k })
		if made {
			t.Errorf("read %d fails: home made the note", k)
		}
		stopped = stopped || ended
	}
	if !stopped {
		t.Error("no failed read ended the link")
	}
	if made, ended := run(func(call int) bool { return call >= 2 }); made || !ended {
		t.Errorf("every read from the second on fails: made %v, link ended %v", made, ended)
	}
}

// An epoch or an id the store cannot take is one bad value, not a link that
// ends each time the peer names the note.
func TestFed_BadEpochOrIDDoesNotEndTheLink(t *testing.T) {
	for _, bad := range []string{"e\x00", "e\xff"} {
		f, err := DecodeFrame(EncodeNoteAnnounce(NoteMeta{ID: "alpha", Path: "alpha.md", Epoch: bad}))
		if err != nil || f.Note.Epoch != "" || f.Note.ID != "alpha" {
			t.Errorf("announce, epoch %q: %+v %v", bad, f.Note, err)
		}
		f, err = DecodeFrame(EncodeManifest([]NoteMeta{{ID: "a", Path: "a.md", Epoch: bad}, {ID: "b", Path: "b.md", Epoch: "e-b"}}))
		if err != nil || len(f.Manifest) != 2 || f.Manifest[0].Epoch != "" || f.Manifest[1].Epoch != "e-b" {
			t.Errorf("manifest, epoch %q: %+v %v", bad, f.Manifest, err)
		}
		home, vaultID := newRelaySide(t), uuid.New()
		home.links.deps.Tombstone = func(context.Context, uuid.UUID, string) (string, bool, error) {
			t.Error("the store was asked for it")
			return "", false, nil
		}
		conn, _ := newPipePair()
		s := home.links.NewSession(context.Background(), conn, vaultID, "https://follower.example", "home")
		s.setCaps(domain.CapabilitySet{domain.CapAll})
		if err := s.handleFrame(Frame{Type: frameNoteAnnounce, Note: NoteMeta{ID: bad, Path: "alpha.md"}}); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("id %q: %v", bad, err)
		}
		if s.ended() {
			t.Errorf("id %q ended the link", bad)
		}
	}
}

// A tombstone that cannot be read is not "no tombstone": the note is not made
// again, nothing is erased, and the link ends.
func TestFed_UnreadableTombstoneEndsTheLink(t *testing.T) {
	boom := errors.New("connection reset")
	vaultID := uuid.New()
	old := NoteMeta{ID: "alpha", Path: "alpha.md", Title: "alpha", Epoch: "e-alpha-1"}
	fails := map[string]func(*RelayDeps){
		"tombstone": func(d *RelayDeps) {
			d.Tombstone = func(context.Context, uuid.UUID, string) (string, bool, error) { return "", false, boom }
		},
		"notes by epoch": func(d *RelayDeps) {
			d.NotesByEpoch = func(context.Context, uuid.UUID, string) ([]domain.Note, error) { return nil, boom }
		},
	}
	for name, fail := range fails {
		t.Run("home, "+name, func(t *testing.T) {
			home := newRelaySide(t)
			fail(&home.links.deps)
			conn, _ := newPipePair()
			s := home.links.NewSession(context.Background(), conn, vaultID, "https://follower.example", "home")
			s.setCaps(domain.CapabilitySet{domain.CapAll})
			if err := s.handleFrame(Frame{Type: frameNoteAnnounce, Note: old}); !errors.Is(err, boom) {
				t.Errorf("announce: %v", err)
			}
			if !s.ended() {
				t.Error("an announce: the link stays open")
			}
			if hasNote(home, vaultID, "alpha") {
				t.Error("home made the note again")
			}
			conn, _ = newPipePair()
			s = home.links.NewSession(context.Background(), conn, vaultID, "https://follower.example", "home")
			s.hideStale(old)
			if !s.ended() {
				t.Error("a stale copy: the link stays open")
			}
		})
	}
	reason := func(d *RelayDeps) {
		d.Tombstone = func(context.Context, uuid.UUID, string) (string, bool, error) { return old.Epoch, true, nil }
		d.TombstoneReason = func(context.Context, uuid.UUID, string) (string, error) { return "", boom }
	}
	for name, fail := range map[string]func(*RelayDeps){"tombstone": fails["tombstone"], "reason": reason} {
		t.Run("follower, "+name, func(t *testing.T) {
			follower := newRelaySide(t)
			fail(&follower.links.deps)
			conn, _ := newPipePair()
			s := follower.links.NewSession(context.Background(), conn, vaultID, "https://home.example", "follower")
			if gone, err := s.deletedOffline(old); gone || !errors.Is(err, boom) {
				t.Errorf("deleted offline: %v %v", gone, err)
			}
			if err := s.handleFrame(Frame{Type: frameManifest, Manifest: []NoteMeta{old}}); !errors.Is(err, boom) {
				t.Errorf("manifest: %v", err)
			}
			if !s.ended() {
				t.Error("a manifest: the link stays open")
			}
		})
	}
}

// Home cannot tell a new note from an old copy with a new history: it takes
// the note and leaves a line in the audit log. The known limit of §8.7.
func TestFed_RetiredIDTakenIsAudited(t *testing.T) {
	home, vaultID := newRelaySide(t), uuid.New()
	home.links.deps.TombstoneRekeyed = func(_ context.Context, _ uuid.UUID, id string) (string, bool) {
		return "n01jf8x3zzzzzzzzzzzzzzzzzzz", id == "alpha"
	}
	conn, _ := newPipePair()
	s := home.links.NewSession(context.Background(), conn, vaultID, "https://follower.example", "home")
	s.setCaps(domain.CapabilitySet{domain.CapAll})
	for _, id := range []string{"alpha", "beta"} {
		if err := s.handleFrame(Frame{Type: frameNoteAnnounce, Note: NoteMeta{ID: id, Path: id + ".md", Epoch: "e-" + id}}); err != nil {
			t.Fatal(err)
		}
		if !hasNote(home, vaultID, id) {
			t.Fatalf("%s not taken", id)
		}
	}
	home.capsMu.Lock()
	defer home.capsMu.Unlock()
	n := 0
	for _, a := range home.audits {
		if a.action == domain.ActionFederationRetiredID {
			n++
			if a.payload["note_id"] != "alpha" {
				t.Errorf("audit of %v", a.payload["note_id"])
			}
		}
	}
	if n != 1 {
		t.Errorf("%d audit lines", n)
	}
}
