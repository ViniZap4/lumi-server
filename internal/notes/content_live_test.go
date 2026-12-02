package notes

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/wsync"
)

// GET /content serves the live doc's text while a room holds the note:
// the feed moves at commit and the disk mirror trails by its debounce,
// so a reader refetching on vault.head must not get the previous body.
func TestGetContentPrefersLiveDoc(t *testing.T) {
	f := newCRDTFixture(t)
	ctx := context.Background()
	// A mirror that never fires within the test: disk stays behind.
	hub := wsync.NewHub(f.reg, wsync.WithFSMirror(f.svc.WriteBodyFromCRDT), wsync.WithMirrorDebounce(time.Hour))
	t.Cleanup(hub.Close)
	f.svc.SetLiveDocs(hub)

	n, err := f.svc.Create(ctx, f.vault.ID, CreateInput{Title: "Note", Body: "one"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, body, err := f.svc.GetContent(ctx, f.vault.ID, n.ID); err != nil || string(body) != "one" {
		t.Fatalf("no room: body=%q err=%v, want the file", body, err)
	}

	web := hub.NewSubscriber(uuid.New())
	room, err := hub.Join(ctx, f.vault.ID, n.ID, web)
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Leave(room, web)
	liveEdit(t, room, hub.NewSubscriber(uuid.New()), "one two")

	if got := f.diskBody(t, n); got != "one" {
		t.Fatalf("disk = %q: the mirror already ran, test proves nothing", got)
	}
	_, front, body, err := f.svc.GetContent(ctx, f.vault.ID, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "one two" {
		t.Fatalf("/content body = %q, want the live text", body)
	}
	if front["title"] != "Note" {
		t.Fatalf("frontmatter lost: %v", front)
	}
}
