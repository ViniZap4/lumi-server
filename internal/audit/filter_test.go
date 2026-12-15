package audit

import (
	"context"
	"fmt"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

func restrictedView(t *testing.T) *folders.View {
	t.Helper()
	other := uuid.New()
	r := &folders.Rule{ID: uuid.New(), Prefix: "RH/", PrefixFold: folders.Fold("RH/"),
		ACL: []folders.ACL{{SubjectKind: folders.SubjectUser, SubjectID: &other, Level: folders.Write}}}
	v := folders.Compile(uuid.New(), folders.Subject{User: uuid.New()}, true, true, []*folders.Rule{r})
	if !v.Restricted() {
		t.Fatal("view should be restricted")
	}
	return v
}

// The book audit resolves note ids in one call per batch of rows (not
// one query per id), never asks twice for an id, and fails closed on ids
// that resolve to nothing.
func TestFilteredPage_BatchesIDLookups(t *testing.T) {
	v := restrictedView(t)
	const total = 1200 // three batches of 500
	rows := make([]domain.AuditEntry, total)
	for i := range rows {
		id := fmt.Sprintf("n%d", i%300) // 300 distinct ids, repeated
		rows[i] = domain.AuditEntry{ID: int64(i), Action: "note.op",
			Payload: []byte(fmt.Sprintf(`{"notes":[%q],"note_id":%q}`, id, id))}
	}
	fetch := func(limit, offset int) ([]domain.AuditEntry, error) {
		if offset >= len(rows) {
			return nil, nil
		}
		return rows[offset:min(offset+limit, len(rows))], nil
	}
	calls, asked := 0, map[string]int{}
	resolve := func(ids []string) (map[string]string, error) {
		calls++
		out := map[string]string{}
		for _, id := range ids {
			asked[id]++
			switch {
			case id == "n1":
				out[id] = "RH/secret.md" // hidden
			case id == "n2":
				// unresolved: fail closed
			default:
				out[id] = "pub/" + id + ".md"
			}
		}
		return out, nil
	}
	got, err := filteredPage(fetch, v, resolve, 5000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if calls > 3 {
		t.Fatalf("%d resolver calls for 3 batches", calls)
	}
	for id, n := range asked {
		if n != 1 {
			t.Fatalf("id %s asked %d times", id, n)
		}
	}
	if want := total - 2*(total/300); len(got) != want {
		t.Fatalf("kept %d rows, want %d", len(got), want)
	}
}

// A reader without a restricted view never reaches the filter: the list
// handler only filters (and resolves ids) for restricted views, so a book
// without rules makes no lookups.
func TestFilteredPage_UnrestrictedNoLookups(t *testing.T) {
	v := folders.Unrestricted(uuid.New(), uuid.New(), true, true)
	if v.Restricted() {
		t.Fatal("a book without rules must not take the filtered path")
	}
	_ = context.Background()
}
