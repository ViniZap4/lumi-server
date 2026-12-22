package federation

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/folders"
)

// A new rule over a published note that keeps its id (a canvas, a note with
// an opaque id) takes it off the public page at once: no re-key deletes it.
func TestPublish_NewRuleTakesTheNoteDown(t *testing.T) {
	home, vault := newRelaySide(t), uuid.New()
	var rules []*folders.Rule
	home.links.deps.FolderRules = func(context.Context, uuid.UUID) ([]*folders.Rule, error) { return rules, nil }
	home.seedNote(t, vault, "board", "site/Board.canvas", "Board", "{}")
	home.seedNote(t, vault, "open", "site/open.md", "Open", "text")
	conn, _ := newPipePair()
	s := home.links.NewSessionWith(context.Background(), conn, vault, peerA, "home",
		SessionOptions{PeerProto: RelayProtoVersion, Mode: ModeMirror, Publish: &PublishPolicy{Allowed: true, Scope: PublishScopeAll}})
	home.links.add(s)
	defer home.links.remove(s)
	if err := s.sendOpening(); err != nil {
		t.Fatal(err)
	}
	gone := func() map[string]bool {
		out := map[string]bool{}
		for {
			select {
			case b := <-s.sendCh:
				if f, err := DecodeFrame(b); err == nil && f.Type == frameNoteDelete {
					out[f.NoteID] = true
				}
			default:
				return out
			}
		}
	}
	if len(gone()) != 0 || !s.isPublished("board") || !s.isPublished("open") {
		t.Fatal("not published to begin with")
	}
	rules = []*folders.Rule{{ID: uuid.New(), VaultID: vault, Prefix: "site/Board", PrefixFold: folders.Fold("site/Board")}}
	home.links.PushControl(vault, nil, nil)
	if g := gone(); !g["board"] || g["open"] || s.isPublished("board") || !s.isPublished("open") {
		t.Fatalf("taken down: %v", g)
	}
}
