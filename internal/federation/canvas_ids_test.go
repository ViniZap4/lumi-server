package federation

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/notes"
)

// sideCanvases is the store of notes.RepairCanvasIDs over a relaySide.
type sideCanvases struct {
	t     *testing.T
	rs    *relaySide
	vault uuid.UUID
}

func (s sideCanvases) CanvasesWithPathID(ctx context.Context) (out []domain.Note, _ error) {
	all, err := s.rs.notes.ListForVault(ctx, s.vault, 0, 0)
	for _, n := range all {
		if n.ID == n.Path {
			out = append(out, n)
		}
	}
	return out, err
}

func (s sideCanvases) RekeyCanvas(ctx context.Context, vaultID uuid.UUID, oldID, newID string) error {
	n, err := s.rs.notes.Get(ctx, vaultID, oldID)
	if err != nil {
		return err
	}
	text := s.rs.text(s.t, vaultID, oldID)
	if err := s.rs.notes.delete(vaultID, oldID); err != nil {
		return err
	}
	n.ID = newID
	if err := s.rs.notes.Upsert(ctx, n); err != nil {
		return err
	}
	return s.rs.registry.InitFromText(ctx, vaultID, newID, text, uuid.Nil, "seed")
}

// Two linked servers, each with an x.canvas of its own in another folder, both
// with the path as id. After both repairs they are two canvases on both.
func TestFed_RepairedCanvasesOfOneNameStayTwo(t *testing.T) {
	ctx := context.Background()
	vaultID := uuid.New()
	home, follower := newRelaySide(t), newRelaySide(t)
	texts := map[string]string{"casa/x.canvas": `{"nodes":[],"edges":[],"of":"home"}`, "rua/x.canvas": `{"nodes":[],"edges":[],"of":"follower"}`}
	for path, rs := range map[string]*relaySide{"casa/x.canvas": home, "rua/x.canvas": follower} {
		if err := rs.notes.Upsert(ctx, domain.Note{ID: path, VaultID: vaultID, Path: path, Title: "x", CreatedAt: time.Now(), UpdatedAt: time.Now(), CRDTEpoch: "e-" + path}); err != nil {
			t.Fatal(err)
		}
		if err := rs.registry.InitFromText(ctx, vaultID, path, texts[path], uuid.Nil, "seed"); err != nil {
			t.Fatal(err)
		}
		if n, err := notes.RepairCanvasIDs(ctx, sideCanvases{t, rs, vaultID}); n != 1 || err != nil {
			t.Fatal(n, err)
		}
	}
	stop := link(t, home, follower, vaultID)
	defer stop()
	for _, rs := range []*relaySide{home, follower} {
		waitFor(t, "both canvases with their own text", func() bool {
			list, err := rs.notes.ListForVault(ctx, vaultID, 0, 0)
			if err != nil || len(list) != 2 {
				return false
			}
			for _, n := range list {
				if rs.text(t, vaultID, n.ID) != texts[n.Path] {
					return false
				}
			}
			return true
		})
	}
}
