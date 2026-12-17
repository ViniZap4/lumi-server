package federation

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/folders"
)

// Wave E5 until E6 (docs/SPEC-ENTERPRISE.md §14.5): no note under a
// restricted folder crosses any link, and home drops follower frames
// that touch one.

func withRules(rs *relaySide, prefixes ...string) {
	var rules []*folders.Rule
	for _, p := range prefixes {
		rules = append(rules, &folders.Rule{Prefix: p, PrefixFold: folders.Fold(p)})
	}
	rs.links.deps.FolderRules = func(context.Context, uuid.UUID) ([]*folders.Rule, error) { return rules, nil }
}

func liveLink(t *testing.T, home, follower *relaySide, vaultID uuid.UUID) (*spyConn, func()) {
	t.Helper()
	homeConn, followerConn := newPipePair()
	spy := &spyConn{pipeConn: homeConn}
	ctx, cancel := context.WithCancel(context.Background())
	hs := home.links.NewSession(ctx, spy, vaultID, "https://follower.example", "home")
	fs := follower.links.NewSession(ctx, followerConn, vaultID, "https://home.example", "follower")
	go func() { _ = hs.Run() }()
	go func() { _ = fs.Run() }()
	return spy, cancel
}

func TestFed_E5NoRestrictedOnAnyLink(t *testing.T) {
	vaultID := uuid.New()
	home, follower := newRelaySide(t), newRelaySide(t)
	withRules(home, "RH/")
	home.seedNote(t, vaultID, "pub", "pub.md", "Pub", "PUBLIC-BODY")
	home.seedNote(t, vaultID, "nsec", "RH/Sec.md", "Sec", "SECRET-BODY")
	spy, stop := liveLink(t, home, follower, vaultID)
	defer stop()
	waitFor(t, "public note on the follower", func() bool {
		text, ok := follower.mirror.get(vaultID, "pub")
		return ok && text == "PUBLIC-BODY"
	})
	// Everything that can happen to the restricted note at home.
	home.localEdit(t, vaultID, "nsec", "SECRET-BODY edited")
	home.links.NoteMetaChanged(vaultID, "nsec")
	home.seedNote(t, vaultID, "nsec2", "RH/Novo.md", "Novo", "NEW-SECRET")
	home.links.NoteCreated(vaultID, "nsec2", "RH/Novo.md", "Novo")
	// A public note moved into the folder leaves the follower.
	n, _ := home.notes.Get(context.Background(), vaultID, "pub")
	n.Path = "RH/pub.md"
	_ = home.notes.Upsert(context.Background(), n)
	home.links.NoteMoved(vaultID, "pub", "RH/pub.md", "Pub")
	waitFor(t, "moved-in note deleted on the follower", func() bool { return !hasNote(follower, vaultID, "pub") })
	time.Sleep(150 * time.Millisecond)
	for _, needle := range []string{"nsec", "SECRET", "RH/", "Novo"} {
		if spy.contains(needle) {
			t.Fatalf("%q crossed the link", needle)
		}
	}
	if hasNote(follower, vaultID, "nsec") || hasNote(follower, vaultID, "nsec2") {
		t.Fatal("restricted note reached the follower")
	}
}

func TestFed_FollowerWriteIntoRestrictedDropped(t *testing.T) {
	vaultID := uuid.New()
	home, follower := newRelaySide(t), newRelaySide(t)
	withRules(home, "RH/")
	home.seedNote(t, vaultID, "pub", "pub.md", "Pub", "PUBLIC-BODY")
	home.seedNote(t, vaultID, "nsec", "RH/Sec.md", "Sec", "SECRET-BODY")
	// The follower holds a note inside the folder and guesses the id.
	follower.seedNote(t, vaultID, "evil", "RH/evil.md", "Evil", "EVIL-BODY")
	follower.seedNote(t, vaultID, "nsec", "RH/Sec.md", "Sec", "OVERWRITE")
	_, stop := liveLink(t, home, follower, vaultID)
	defer stop()
	waitFor(t, "public note on the follower", func() bool { return hasNote(follower, vaultID, "pub") })
	follower.localEdit(t, vaultID, "nsec", "OVERWRITE again")
	// A follower move of a public note into the folder is dropped too.
	follower.links.NoteMoved(vaultID, "pub", "RH/pub.md", "Pub")
	// ...and a move of the restricted note out of it (declassify).
	follower.links.NoteMoved(vaultID, "nsec", "out.md", "Sec")
	follower.links.NoteDeleted(vaultID, "nsec")
	time.Sleep(300 * time.Millisecond)
	if hasNote(home, vaultID, "evil") {
		t.Fatal("follower created a note under RH/")
	}
	if got := home.text(t, vaultID, "nsec"); got != "SECRET-BODY" {
		t.Fatalf("follower wrote the restricted note: %q", got)
	}
	if n, err := home.notes.Get(context.Background(), vaultID, "nsec"); err != nil || n.Path != "RH/Sec.md" {
		t.Fatalf("follower moved the restricted note out: %+v %v", n, err)
	}
	if n, err := home.notes.Get(context.Background(), vaultID, "pub"); err != nil || n.Path != "pub.md" {
		t.Fatalf("follower moved a note into RH/: %+v %v", n, err)
	}
	denied := 0
	for _, a := range home.auditActions() {
		if a.payload["reason"] == "folder" {
			denied++
		}
	}
	if denied == 0 {
		t.Fatal("no peer_denied audit with reason folder")
	}
}

// §14.5: a publish link never carries a restricted note, even flagged
// publish: true and in scope.
func TestPublish_RestrictedNeverPublished(t *testing.T) {
	vaultID := uuid.New()
	home, mirror := newRelaySide(t), newRelaySide(t)
	(&mirrorHooks{}).install(home, mirror)
	withRules(home, "blog/rh/")
	home.seedNote(t, vaultID, "in", "blog/in.md", "in", "IN-BODY")
	home.seedNote(t, vaultID, "nsec", "blog/rh/sec.md", "sec", "SECRET-BODY")
	policy := &PublishPolicy{Allowed: true, Scope: "folder:blog"}
	_, spy, _, _ := resumeLink(t, home, mirror, vaultID, 0, policy)
	waitFor(t, "public note published", func() bool { return mirror.text(t, vaultID, "in") == "IN-BODY" })
	home.localEdit(t, vaultID, "nsec", "SECRET-BODY 2")
	home.links.NoteMetaChanged(vaultID, "nsec")
	n, _ := home.notes.Get(context.Background(), vaultID, "in")
	n.Path = "blog/rh/in.md"
	_ = home.notes.Upsert(context.Background(), n)
	home.links.NoteMoved(vaultID, "in", "blog/rh/in.md", "in")
	waitFor(t, "moved-in note unpublished", func() bool { return !hasNote(mirror, vaultID, "in") })
	time.Sleep(150 * time.Millisecond)
	if spy.contains("SECRET") || spy.contains("nsec") || spy.contains("blog/rh") || hasNote(mirror, vaultID, "nsec") {
		t.Fatal("restricted note crossed a publish link")
	}
}

// §14.5 / T23: a mirror resuming from its home seq (§A7.2) gets the
// change log, not the manifest. A restricted note changed while the
// mirror was away must not reach it there either: no announce, no
// frontmatter, no path or title; at most a delete of a copy it may hold.
func TestFed_MirrorResumeNeverAnnouncesRestricted(t *testing.T) {
	vaultID := uuid.New()
	home, mirror := newRelaySide(t), newRelaySide(t)
	hooks := &mirrorHooks{}
	hooks.install(home, mirror)
	withRules(home, "RH/")
	log := newChangeLog(home.notes)
	home.links.deps.Changes = log.changes
	home.links.deps.Head = func(context.Context, uuid.UUID) (int64, error) { return log.headSeq(), nil }
	home.seedEpoch(t, vaultID, "pub", "PUBLIC-BODY", "e-pub")
	log.touch("pub")
	stop, _, _ := mirrorLink(t, home, mirror, vaultID)
	waitFor(t, "initial backfill", func() bool { acked, _, _, _ := hooks.snapshot(); return acked == 1 })
	stop()

	// While the mirror is away: a restricted note is created, and a
	// public one is moved into the folder.
	home.seedNote(t, vaultID, "nsec", "RH/Salarios.md", "Salarios", "SECRET-BODY")
	log.touch("nsec")
	n, _ := home.notes.Get(context.Background(), vaultID, "pub")
	n.Path, n.Title = "RH/Demitidos.md", "Demitidos"
	_ = home.notes.Upsert(context.Background(), n)
	log.touch("pub")

	_, spy, _, _ := resumeLink(t, home, mirror, vaultID, 1, nil)
	waitFor(t, "resume delivered", func() bool { return spy.count(frameChangesEnd) >= 1 })
	time.Sleep(150 * time.Millisecond)
	for _, needle := range []string{"SECRET", "RH/", "Salarios", "Demitidos"} {
		if spy.contains(needle) {
			t.Fatalf("%q crossed the mirror link on resume", needle)
		}
	}
	// Only a delete may name a restricted note's (opaque) id.
	for _, f := range spy.decoded(t) {
		if f.Type != frameNoteDelete && (f.NoteID == "nsec" || f.Note.ID == "nsec") {
			t.Fatalf("restricted note in a %s frame", frameKind(f.Type))
		}
	}
	if hasNote(mirror, vaultID, "nsec") {
		t.Fatal("restricted note reached the mirror")
	}
	waitFor(t, "moved-in copy deleted on the mirror", func() bool { return !hasNote(mirror, vaultID, "pub") })
}

// §8.6/§8.7: deleting a restricted note at home tells no peer its id
// (none ever held it); a public note's delete still travels.
func TestFed_E5RestrictedDeleteNeverOnAnyLink(t *testing.T) {
	ctx := context.Background()
	vaultID := uuid.New()
	home, follower := newRelaySide(t), newRelaySide(t)
	withRules(home, "RH/")
	home.seedNote(t, vaultID, "pub", "pub.md", "Pub", "PUBLIC-BODY")
	home.seedNote(t, vaultID, "nsec", "RH/Sec.md", "Sec", "SECRET-BODY")
	spy, stop := liveLink(t, home, follower, vaultID)
	defer stop()
	waitFor(t, "public note on the follower", func() bool { return hasNote(follower, vaultID, "pub") })
	if err := home.links.deps.Delete(ctx, vaultID, "nsec"); err != nil {
		t.Fatal(err)
	}
	home.links.NoteDeleted(vaultID, "nsec")
	if err := home.links.deps.Delete(ctx, vaultID, "pub"); err != nil {
		t.Fatal(err)
	}
	home.links.NoteDeleted(vaultID, "pub")
	waitFor(t, "public delete on the follower", func() bool { return !hasNote(follower, vaultID, "pub") })
	if spy.contains("nsec") {
		t.Fatal("a restricted note's id crossed the link in a delete")
	}
}
