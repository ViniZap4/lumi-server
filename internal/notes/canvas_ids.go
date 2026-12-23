package notes

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// CanvasIDStore is the store side of RepairCanvasIDs (*pg.FolderStore).
type CanvasIDStore interface {
	CanvasesWithPathID(ctx context.Context) ([]domain.Note, error)
	RekeyCanvas(ctx context.Context, vaultID uuid.UUID, oldID, newID string) error
}

// RepairCanvasIDs gives a new id to each canvas that an earlier server imported
// into a folder: its path was its id, and no route of a note accepts a "/", so
// it could be listed and never opened. The re-key is the one of a restricted
// folder (docs/SPEC-ENTERPRISE.md §8.7): the text and its history stay, readers
// of the path hear of the new id in GET /changes, and the old id is retired.
//
// The new id is opaque in every folder. One made of the name could be the one
// that another server of the book gives to a canvas of its own, and the two
// would be taken for one note.
//
// It runs at each start, before the server listens or links to another: nobody
// has such a canvas open, and the first listing has the new ids. (Servers
// refused the old ones.) Nothing is left to do the next time, and what fails is
// tried again then.
func RepairCanvasIDs(ctx context.Context, store CanvasIDStore) (done int, err error) {
	list, err := store.CanvasesWithPathID(ctx)
	if err != nil {
		return 0, err
	}
	var errs []error
	for _, n := range list {
		switch err := store.RekeyCanvas(ctx, n.VaultID, n.ID, opaqueIDAt(n.Path)); {
		case errors.Is(err, domain.ErrNotFound): // deleted, or repaired by another start
		case err != nil:
			// Without the path and the id: they are the title.
			errs = append(errs, fmt.Errorf("a canvas of book %s: %w", n.VaultID, err))
		default:
			done++
		}
	}
	return done, errors.Join(errs...)
}
