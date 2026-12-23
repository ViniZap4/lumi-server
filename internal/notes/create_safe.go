package notes

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// createWait is the longest a create waits for the others of its book.
const createWait = 10 * time.Second

// errCreateBusy: the wait for the book's other creates was given up (503,
// nothing written).
var errCreateBusy = errors.New("notes: other creates of the book are still running")

// lockCreate holds a book's creates (POST, /ops and each entry of an import)
// while one picks a free id and path and writes the file, the row and the
// first text. Without it two of them pick the same name, and the one whose row
// is refused has already written over the other's file. It gives up when ctx
// ends, or after createWait: a request's context has no deadline of its own.
//
// Moves and notes that come from another server do not take it.
func (s *Service) lockCreate(ctx context.Context, vaultID uuid.UUID) (unlock func(), err error) {
	c, _ := s.creates.LoadOrStore(vaultID, make(chan struct{}, 1))
	held := c.(chan struct{})
	if ctx.Err() != nil {
		return nil, errCreateBusy
	}
	timer := time.NewTimer(s.createWait)
	defer timer.Stop()
	select {
	case held <- struct{}{}:
		return sync.OnceFunc(func() { <-held }), nil
	case <-ctx.Done():
	case <-timer.C:
	}
	return nil, errCreateBusy
}

// dropCreatedFile takes back the file of a create that failed. Never the file
// of a path that has a row: a move or another server brought a note there
// meanwhile, and the file is that note's. When the row cannot be read the file
// stays too. The caller's context may have ended, which is no reason to leave
// things half done.
func (s *Service) dropCreatedFile(ctx context.Context, v domain.Vault, path string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := s.rawNotes.GetByPath(ctx, v.ID, path); !errors.Is(err, domain.ErrNotFound) {
		return
	}
	s.suppressFSEvent(v.Slug, path)
	_ = s.fs.DeleteNote(v.Slug, path)
}

// opaqueIDAt is an opaque id for a note at path (docs/SPEC-ENTERPRISE.md
// §8.7). A canvas keeps the extension, which tells the kinds apart.
func opaqueIDAt(path string) string {
	if domain.IsCanvasPath(path) {
		return folders.OpaqueID() + domain.NoteExtCanvas
	}
	return folders.OpaqueID()
}

// newNoteID is the id of a new note at path: opaque in a restricted folder,
// so that ids made of titles never collide with hidden notes, else the first
// free one of the file name that no other note left (retiredID), and after
// fifty of them opaque again.
//
// A canvas has its file name as id, or an opaque one. Terminals take the path
// of a canvas file for its id, as the file names none: a new mapa.canvas at the
// root of a local copy would be sent as an edit of the canvas that has this id
// here. So a canvas gets that id only when it is made as that file, never in a
// folder, nor when the id would only resemble the name (Mapa.canvas, a second
// one). Ids stay: one that is moved or renamed later keeps the name it had.
func (s *Service) newNoteID(ctx context.Context, vaultID uuid.UUID, path string) (string, error) {
	if s.needsOpaqueID(ctx, vaultID, path) {
		return opaqueIDAt(path), nil
	}
	base, tries := slugifyTitle(domain.NoteStem(path)), 50
	if domain.IsCanvasPath(path) {
		if base += domain.NoteExtCanvas; base != path {
			return opaqueIDAt(path), nil
		}
		tries = 1
	}
	for i := 1; i <= tries; i++ {
		id := base
		if i > 1 {
			id = fmt.Sprintf("%s-%d", base, i)
		}
		if _, err := s.rawNotes.Get(ctx, vaultID, id); err == nil {
			continue
		} else if !errors.Is(err, domain.ErrNotFound) {
			return "", err
		}
		if _, retired, err := s.retiredID(ctx, vaultID, id); err != nil {
			return "", err
		} else if !retired {
			return id, nil
		}
	}
	return opaqueIDAt(path), nil // no name is left: any id will do
}
