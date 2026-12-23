package pg

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// The repair of a canvas id (notes.RepairCanvasIDs) keeps the undo history and
// the answers for repeated requests under the new id, and tells the event log
// of it, unless the canvas is in a restricted folder.
func TestRekeyCanvas(t *testing.T) {
	pool := eventsPool(t)
	ctx := context.Background()
	u, v := eventsBook(t, pool)
	notes, ops, store := NewNoteStore(pool), NewOpsStore(pool), NewFolderStore(pool)
	now := time.Now().UTC().Truncate(time.Second)
	const old, hidden = "boards/x.canvas", "RH/y.canvas"
	newID, newHidden := "n0123456789abcdefghjkmnpqrs.canvas", "n1123456789abcdefghjkmnpqrs.canvas"
	for _, id := range []string{old, hidden, "other"} {
		if _, err := notes.Upsert(ctx, domain.Note{ID: id, VaultID: v.ID, Path: strings.TrimSuffix(id, ".canvas") + ".canvas", Title: id,
			CreatedAt: now, UpdatedAt: now, CRDTEpoch: "e-" + id}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO folder_rules (id, vault_id, prefix, prefix_fold) VALUES ($1, $2, 'RH/', 'rh/')`, uuid.New(), v.ID); err != nil {
		t.Fatal(err)
	}
	if err := NewWebhookStore(pool).SetEventLog(ctx, v.ID, true); err != nil {
		t.Fatal(err)
	}
	cs := "cs_01JF8Z5V9Q3W8T6Y2N4M" + strings.ToUpper(strings.NewReplacer("i", "j", "l", "k", "o", "p", "u", "v").Replace(uuid.NewString()[:6]))
	if err := ops.InsertChangeset(ctx, domain.Changeset{ID: cs, UserID: u.ID, VaultID: v.ID, Origin: "op:tui", NoteIDs: []string{"other", old},
		Ops:       json.RawMessage(`[{"op":"a","note_id":"other"},{"op":"b","note_id":"boards/x.canvas","path":"boards/x.canvas"}]`),
		Inverse:   json.RawMessage(`{"entries":[{"note_id":"boards/x.canvas","path":"boards/x.canvas","batches":[{"text":"boards/x.canvas"}]},{"note_id":"other"}],"model_from":1}`),
		CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	req := domain.OpRequest{UserID: u.ID, IdempotencyKey: "k", VaultID: v.ID, RequestSHA256: strings.Repeat("0", 64), CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if _, ok, err := ops.ReserveOpRequest(ctx, req, time.Minute); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := ops.FinishOpRequest(ctx, u.ID, "k", 200, json.RawMessage(`{"note_id":"boards/x.canvas","path":"boards/x.canvas","steps":[{"id":"boards/x.canvas"}],"n":9007199254740993}`), []string{old}); err != nil {
		t.Fatal(err)
	}

	// Two starts at once: one does it, the other finds it done.
	var wg sync.WaitGroup
	errs := make([]error, 2)
	ids := []string{newID, "n2123456789abcdefghjkmnpqrs.canvas"}
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = store.RekeyCanvas(ctx, v.ID, old, ids[i])
		}()
	}
	wg.Wait()
	won := slices.Index(errs, nil)
	if won < 0 || !errors.Is(errs[1-won], domain.ErrNotFound) {
		t.Fatalf("%v", errs)
	}
	newID = ids[won]
	if err := store.RekeyCanvas(ctx, v.ID, hidden, newHidden); err != nil {
		t.Fatal(err)
	}

	if n, err := notes.Get(ctx, v.ID, newID); err != nil || n.Path != old || n.CRDTEpoch != "e-"+old {
		t.Fatalf("%+v %v", n, err)
	}
	c, err := ops.GetChangeset(ctx, cs)
	if err != nil || !slices.Equal(c.NoteIDs, []string{"other", newID}) {
		t.Fatalf("%+v %v", c, err)
	}
	sameJSON(t, c.Ops, `[{"op":"a","note_id":"other"},{"op":"b","note_id":"`+newID+`","path":"boards/x.canvas"}]`)
	sameJSON(t, c.Inverse, `{"entries":[{"note_id":"`+newID+`","path":"boards/x.canvas","batches":[{"text":"boards/x.canvas"}]},{"note_id":"other"}],"model_from":1}`)
	got, fresh, err := ops.ReserveOpRequest(ctx, req, time.Minute)
	if err != nil || fresh || got.Status != 200 || !strings.Contains(string(got.Response), "9007199254740993") {
		t.Fatalf("%+v %v %v", got, fresh, err)
	}
	sameJSON(t, got.Response, `{"note_id":"`+newID+`","path":"boards/x.canvas","steps":[{"id":"`+newID+`"}],"n":9007199254740993}`)

	var created []string
	rows, err := pool.Query(ctx, `SELECT note_id || ' ' || kind FROM book_events WHERE vault_id = $1 AND type = 'note.created'`, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		created = append(created, s)
	}
	if !slices.Equal(created, []string{newID + " canvas"}) {
		t.Errorf("created in the log: %v", created)
	}
}

func sameJSON(t *testing.T, got []byte, want string) {
	t.Helper()
	var a, b any
	if err := json.Unmarshal(got, &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(want), &b); err != nil {
		t.Fatal(err)
	}
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	if string(x) != string(y) {
		t.Errorf("got  %s\nwant %s", x, y)
	}
}
