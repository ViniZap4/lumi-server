package notes

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

type notesAway struct {
	NoteRepo
	err  error
	page domain.NoteChanges
}

func (r notesAway) Changes(context.Context, uuid.UUID, int64, int) (domain.NoteChanges, error) {
	return r.page, nil
}

func (r notesAway) Get(context.Context, uuid.UUID, string) (domain.Note, error) {
	return domain.Note{}, r.err
}

// A note that moved and could not be read is not "hidden": a client erases
// what is hidden from it.
func TestChanges_FailedReadIsNotHidden(t *testing.T) {
	vault := uuid.New()
	v := folders.Unrestricted(vault, uuid.New(), true, true)
	ts := domain.NoteTombstone{ID: "old", NewID: "new", OldPath: "a.md"}
	gone := errors.New("connection refused")
	if _, _, err := (viewRepo{inner: notesAway{err: gone}}).tombstoneFor(context.Background(), v, vault, ts); !errors.Is(err, gone) {
		t.Errorf("failed read: %v", err)
	}
	got, ok, err := (viewRepo{inner: notesAway{err: domain.ErrNotFound}}).tombstoneFor(context.Background(), v, vault, ts)
	if err != nil || !ok || got.Reason != "hidden" || got.NewID != "" {
		t.Errorf("a note that is gone: %+v %v %v", got, ok, err)
	}
}

// One entry that cannot be judged fails the whole answer: left out, the
// client's cursor would pass it.
func TestChanges_FailsWholeWhenAnEntryCannotBeJudged(t *testing.T) {
	vault := uuid.New()
	rule := &folders.Rule{VaultID: vault, Prefix: "RH/", PrefixFold: folders.Fold("RH/")}
	v := folders.Compile(vault, folders.Subject{User: uuid.New()}, true, true, []*folders.Rule{rule})
	ctx := folders.WithView(context.Background(), v)
	gone := errors.New("connection refused")
	repo := notesAway{err: gone, page: domain.NoteChanges{
		Notes:   []domain.Note{{ID: "a", Path: "a.md", ChangeSeq: 1}},
		Deleted: []domain.NoteTombstone{{ID: "old", NewID: "new", OldPath: "b.md", Seq: 2}},
		Head:    2,
	}}
	if got, err := (viewRepo{inner: repo}).Changes(ctx, vault, 0, 100); !errors.Is(err, gone) || len(got.Notes) != 0 || got.Head != 0 {
		t.Errorf("failed read: %+v %v", got, err)
	}
	repo.err = domain.ErrNotFound
	got, err := (viewRepo{inner: repo}).Changes(ctx, vault, 0, 100)
	if err != nil || len(got.Notes) != 1 || len(got.Deleted) != 1 || got.Deleted[0].Reason != "hidden" {
		t.Errorf("a note that is gone: %+v %v", got, err)
	}
}
