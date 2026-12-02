package wsync

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/crdt"
)

// csRepo is a memRepo that also takes the batch append path and keeps
// each row's changeset id (crdt.BatchAppender).
type csRepo struct {
	*memRepo
	mu   sync.Mutex
	rows []crdt.PendingUpdate
}

func (r *csRepo) AppendUpdates(ctx context.Context, rows []crdt.PendingUpdate) error {
	for _, u := range rows {
		if _, err := r.memRepo.AppendUpdate(ctx, u.VaultID, u.NoteID, u.Update, u.OriginUserID, u.OriginKind); err != nil {
			return err
		}
	}
	r.mu.Lock()
	r.rows = append(r.rows, rows...)
	r.mu.Unlock()
	return nil
}

func TestValidPlannedOrigin_Revert(t *testing.T) {
	for _, ok := range []string{"op:web:revert", "ai:mcp:revert"} {
		if !ValidPlannedOrigin(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{":revert", "op::revert", "web:revert", "op:web:revert:revert", "op:web:undo"} {
		if ValidPlannedOrigin(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Several ops on one note are one transaction: one log row (with its
// origin and changeset id), one broadcast frame that a replica applies
// to reach the same text.
func TestApplyPlannedSeq_OneRowOneBroadcast(t *testing.T) {
	repo := &csRepo{memRepo: newMemRepo()}
	reg := crdt.NewRegistry(repo)
	hub := NewHub(reg, WithMirrorDebounce(0))
	defer hub.Close()
	v := uuid.New()
	seedNote(t, reg, v, "n", "- [ ] 😀 a\n- [ ] b\n")
	cl := newClient(t, hub, v, "n")
	defer cl.close(hub)

	res, err := hub.ApplyPlannedSeq(context.Background(), v, "n", func(text string) ([][]crdt.Edit, error) {
		return [][]crdt.Edit{
			{{Pos: 3, Del: 1, Ins: "x"}},  // check the first task
			{{Pos: 10, Del: 0, Ins: "!"}}, // after the 😀 line's "a" (offsets of the new text)
		}, nil
	}, ApplyOptions{Origin: "op:tui", ChangesetID: "cs_01JF8Z5V9Q3W8T6Y2N4M7K1H0C", WantText: true})
	if err != nil {
		t.Fatal(err)
	}
	want := "- [x] 😀 a!\n- [ ] b\n"
	if res.Text != want {
		t.Fatalf("text %q, want %q", res.Text, want)
	}
	if err := cl.doc.ApplyUpdate(recvUpdate(t, cl.sub)); err != nil {
		t.Fatal(err)
	}
	if got, _ := cl.doc.Text(); got != want {
		t.Fatalf("replica %q", got)
	}
	select {
	case m := <-cl.sub.Out:
		t.Fatalf("second frame %v", m)
	default:
	}
	repo.mu.Lock()
	defer repo.mu.Unlock()
	if len(repo.rows) != 1 || repo.rows[0].OriginKind != "op:tui" || repo.rows[0].ChangesetID != "cs_01JF8Z5V9Q3W8T6Y2N4M7K1H0C" {
		t.Fatalf("rows %+v", repo.rows)
	}
}

func TestApplyPlannedSeq_PlanErrorAppliesNothing(t *testing.T) {
	repo := newMemRepo()
	reg := crdt.NewRegistry(repo)
	hub := NewHub(reg)
	defer hub.Close()
	v := uuid.New()
	seedNote(t, reg, v, "n", "abc")
	stale := errors.New("stale")
	_, err := hub.ApplyPlannedSeq(context.Background(), v, "n", func(string) ([][]crdt.Edit, error) {
		return nil, stale
	}, ApplyOptions{Origin: "op:cli"})
	if !errors.Is(err, stale) {
		t.Fatalf("err %v", err)
	}
	if _, err := hub.ApplyPlannedSeq(context.Background(), v, "n", func(string) ([][]crdt.Edit, error) {
		return nil, nil
	}, ApplyOptions{Origin: "web"}); !errors.Is(err, ErrPlannedOrigin) {
		t.Fatalf("client origin: %v", err)
	}
	rows, _ := repo.ListUpdatesSince(context.Background(), v, "n", 0, 0)
	if len(rows) != 0 {
		t.Fatalf("rows %d", len(rows))
	}
}
