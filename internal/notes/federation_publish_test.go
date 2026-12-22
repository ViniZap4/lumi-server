package notes

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/federation"
)

// publishPeer is the mirror's end: it reads what home sends.
type publishPeer struct{ sent, closed chan []byte }

func (p publishPeer) ReadMessage() (int, []byte, error) {
	<-p.closed
	return 0, nil, io.EOF
}
func (p publishPeer) WriteMessage(_ int, b []byte) error { p.sent <- b; return nil }
func (p publishPeer) Close() error                       { close(p.closed); return nil }

type publishRows struct{ *fakeNoteRepo }

// ListForVault answers a limit of 0 with every row, as the store does.
func (r publishRows) ListForVault(context.Context, uuid.UUID, int, int) (all []domain.Note, _ error) {
	for _, rows := range r.byVault {
		all = append(all, rows...)
	}
	return all, nil
}
func (r publishRows) Upsert(context.Context, domain.Note) error { return nil }

// A public mirror of the flagged notes opens though the book has notes whose
// frontmatter can never be sent: a value JSON has no form for, a file that
// links out of the book. They are left out.
func TestPublish_OpensWithFrontmatterNobodyCanRead(t *testing.T) {
	f := newMetaFixture(t)
	for _, id := range []string{"good", "nan", "out"} {
		f.row(t, id, id+".md")
	}
	book := filepath.Join(f.mgr.Root, "book")
	outside := filepath.Join(t.TempDir(), "x.md")
	for path, text := range map[string]string{
		filepath.Join(book, "good.md"): "---\npublish: true\n---\n\nx\n",
		filepath.Join(book, "nan.md"):  "---\npublish: true\nscore: .nan\n---\n\nx\n",
		outside:                        "---\npublish: true\n---\n\nx\n",
	} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(book, "out.md")); err != nil {
		t.Fatal(err)
	}
	links := federation.NewLinks(context.Background(), federation.RelayDeps{
		Registry: crdt.NewRegistry(struct{ crdt.SnapshotRepo }{}),
		Mirror:   func(context.Context, uuid.UUID, string, string) error { return nil },
		Notes:    publishRows{f.repo}, Frontmatter: f.svc.FrontmatterForFederation, Log: zerolog.Nop(),
		PeerCaps: func(context.Context, uuid.UUID, string) domain.CapabilitySet { return nil },
	})
	peer := publishPeer{make(chan []byte, 16), make(chan []byte)}
	s := links.NewSessionWith(context.Background(), peer, f.vault, "https://pub.example", "home", federation.SessionOptions{
		PeerProto: federation.RelayProtoVersion, Mode: federation.ModeMirror,
		Publish: &federation.PublishPolicy{Allowed: true, Scope: federation.PublishScopeFlagged},
	})
	done := make(chan error, 1)
	go func() { done <- s.Run() }()
	defer links.ClosePeer(f.vault, "https://pub.example")
	for {
		select {
		case b := <-peer.sent:
			m, err := federation.DecodeFrame(b)
			if err != nil {
				t.Fatal(err)
			}
			if m.Manifest == nil {
				continue
			}
			if len(m.Manifest) != 1 || m.Manifest[0].ID != "good" {
				t.Fatalf("the mirror is told of %v", m.Manifest)
			}
			return
		case err := <-done:
			t.Fatalf("the opening ended: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatal("no opening")
		}
	}
}
