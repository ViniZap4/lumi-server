package retention

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestReplay_GroupsGrantsOrg(t *testing.T) {
	v, other := uuid.New(), uuid.New()
	parent, child := uuid.New(), uuid.New()
	ann, ben, cid, dee := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(h int) time.Time { return t0.Add(time.Duration(h) * time.Hour) }
	p := func(id uuid.UUID) *uuid.UUID { return &id }
	rows := []Row{
		{At: at(0), SubjectKind: "group", SubjectID: p(parent), Change: "create"},
		{At: at(0), SubjectKind: "group", SubjectID: p(child), Change: "create", Via: "parent:" + parent.String()},
		{At: at(1), SubjectKind: "user", SubjectID: p(ann), RoleName: "member", Change: "add", Via: "group:" + child.String()},
		{At: at(1), SubjectKind: "user", SubjectID: p(ben), RoleName: "member", Change: "add", Via: "org"},
		{At: at(1), SubjectKind: "user", SubjectID: p(cid), RoleName: "guest", Change: "add", Via: "org"},
		{At: at(2), VaultID: p(v), SubjectKind: "group", SubjectID: p(parent), RoleName: "Editor", Change: "add"},
		{At: at(2), VaultID: p(v), SubjectKind: "org", RoleName: "Viewer", Change: "add"},
		{At: at(2), VaultID: p(other), SubjectKind: "user", SubjectID: p(dee), RoleName: "Admin", Change: "add", Via: "direct"},
		{At: at(3), VaultID: p(v), SubjectKind: "user", SubjectID: p(dee), RoleName: "Admin", Change: "add", Via: "direct"},
		{At: at(4), VaultID: p(v), SubjectKind: "group", SubjectID: p(parent), RoleName: "Editor", Change: "role", Via: "no_inherit"},
		{At: at(5), SubjectKind: "group", SubjectID: p(child), Change: "reparent"},
		{At: at(6), VaultID: p(v), SubjectKind: "user", SubjectID: nil, RoleName: "Admin", Change: "remove", Via: "direct"},
		{At: at(7), VaultID: p(v), SubjectKind: "user", SubjectID: p(dee), Change: "remove", Via: "direct"},
	}
	who := func(from, to time.Time) map[uuid.UUID]Holder {
		out := map[uuid.UUID]Holder{}
		for _, h := range Replay(v, rows, from, to) {
			out[h.UserID] = h
		}
		return out
	}
	h := who(at(3), at(3))
	if a, ok := h[ann]; !ok || a.Via[0].ThroughGroupID == nil || *a.Via[0].ThroughGroupID != child {
		t.Fatalf("ann via sub-group at 3h: %+v", h[ann])
	}
	if _, ok := h[cid]; ok {
		t.Fatal("org grant reached a guest")
	}
	if _, ok := h[ben]; !ok {
		t.Fatal("org member without the org grant")
	}
	if _, ok := h[dee]; !ok {
		t.Fatal("direct member missing")
	}
	// no_inherit from 4h: the sub-group no longer counts.
	if _, ok := who(at(4), at(4))[ann]; ok {
		t.Fatal("no_inherit grant still reaches the sub-group")
	}
	// A window covers every state inside it.
	if _, ok := who(at(3), at(8))[ann]; !ok {
		t.Fatal("window lost ann")
	}
	h = who(at(8), at(8))
	if _, ok := h[dee]; ok {
		t.Fatal("dee after removal")
	}
	if len(Replay(v, rows, at(-1), at(-1))) != 0 {
		t.Fatal("access before any row")
	}
}

func TestWasPersonal(t *testing.T) {
	v := uuid.New()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(h int) time.Time { return t0.Add(time.Duration(h) * time.Hour) }
	rows := []Row{
		{At: at(0), VaultID: &v, SubjectKind: "book", RoleName: "standard", Change: "seed"},
		{At: at(2), VaultID: &v, SubjectKind: "book", RoleName: "personal", Change: "kind"},
		{At: at(4), VaultID: &v, SubjectKind: "book", RoleName: "standard", Change: "kind"},
	}
	for _, c := range []struct {
		from, to int
		want     bool
	}{{1, 1, false}, {3, 3, true}, {1, 2, true}, {5, 5, false}, {0, 9, true}} {
		if got := WasPersonal(v, rows, at(c.from), at(c.to)); got != c.want {
			t.Errorf("[%d,%d]: %v, want %v", c.from, c.to, got, c.want)
		}
	}
}
