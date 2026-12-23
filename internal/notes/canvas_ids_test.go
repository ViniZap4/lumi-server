package notes

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

type fakeCanvasIDs struct {
	ids  map[string]string // path -> id
	fail map[string]error
}

func (f *fakeCanvasIDs) CanvasesWithPathID(context.Context) (out []domain.Note, _ error) {
	for p, id := range f.ids {
		if strings.Contains(id, "/") {
			out = append(out, domain.Note{ID: id, Path: p})
		}
	}
	return out, nil
}

func (f *fakeCanvasIDs) RekeyCanvas(_ context.Context, _ uuid.UUID, oldID, newID string) error {
	if err := f.fail[oldID]; err != nil {
		return err
	}
	f.ids[oldID] = newID
	return nil
}

// One that fails does not stop the others, its title is not in the error, and
// the next start does it. One that is gone meanwhile is no failure.
func TestRepairCanvasIDs_FinishedAtTheNextStart(t *testing.T) {
	f := &fakeCanvasIDs{
		ids:  map[string]string{"a/x.canvas": "a/x.canvas", "b/x.canvas": "b/x.canvas", "c/x.canvas": "c/x.canvas"},
		fail: map[string]error{"b/x.canvas": errors.New("no connection"), "c/x.canvas": domain.ErrNotFound},
	}
	n, err := RepairCanvasIDs(context.Background(), f)
	if n != 1 || err == nil || strings.Contains(err.Error(), "x.canvas") || errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("%d %v", n, err)
	}
	f.fail = nil
	delete(f.ids, "c/x.canvas")
	if n, err = RepairCanvasIDs(context.Background(), f); n != 1 || err != nil {
		t.Fatalf("again: %d %v", n, err)
	}
	for p, id := range f.ids {
		if !folders.IsOpaqueID(id) || !strings.HasSuffix(id, ".canvas") {
			t.Errorf("%s has the id %q", p, id)
		}
	}
}
