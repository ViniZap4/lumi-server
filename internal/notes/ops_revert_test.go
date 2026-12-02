package notes

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

func TestRevert_RestoresAndIsAChangeset(t *testing.T) {
	f := newOpsFixture(t)
	b := f.note("Quadro", "board", boardBody)
	before := f.text(b.ID)
	r := f.ops(map[string]any{"ops": []any{
		op("card.move", b.ID, map[string]any{"card": card("A fazer", "- [ ] dois 😀", 1), "to_lane": "Feito"}),
		op("card.add", b.ID, map[string]any{"lane": "A fazer", "text": "novo 🎉"}),
	}})
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	// An unrelated live edit after the changeset, after the touched
	// ranges, does not block the revert.
	f.setText(b.ID, f.text(b.ID)+"\nnota solta\n")

	rv := f.revert(r.body.ChangesetID)
	if rv.status != 200 || rv.body.Reverted != r.body.ChangesetID || rv.body.ChangesetID == "" {
		t.Fatalf("revert %d %s", rv.status, rv.raw)
	}
	if got := f.text(b.ID); got != before+"\nnota solta\n" {
		t.Fatalf("after revert %q", got)
	}
	rows := f.yjs.opRows(b.ID)
	last := rows[len(rows)-1]
	if last.OriginKind != "op:tui:revert" || last.ChangesetID != rv.body.ChangesetID {
		t.Fatalf("revert row %+v", last)
	}
	// Twice: conflict.
	if again := f.revert(r.body.ChangesetID); again.status != 409 || errCode(again) != "conflict" {
		t.Fatalf("second revert %d %s", again.status, again.raw)
	}
	// The revert is a changeset itself: reverting it redoes the change.
	redo := f.revert(rv.body.ChangesetID)
	if redo.status != 200 {
		t.Fatalf("redo %d %s", redo.status, redo.raw)
	}
	if got := f.text(b.ID); !strings.Contains(got, "novo 🎉") || !strings.Contains(got, "- [x] tres\n- [ ] dois 😀") {
		t.Fatalf("after redo %q", got)
	}
}

// Drift: a concurrent edit of the bytes the changeset wrote makes that
// note stale (nothing applied there); other notes still revert (207).
func TestRevert_DriftIsStale(t *testing.T) {
	f := newOpsFixture(t)
	a := f.note("A", "markdown", "- [ ] a\n")
	b := f.note("B", "markdown", "- [ ] b\n")
	r := f.ops(map[string]any{"ops": []any{
		op("task.toggle", a.ID, map[string]any{"task": task("- [ ] a", 0)}),
		op("task.toggle", b.ID, map[string]any{"task": task("- [ ] b", 0)}),
	}})
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	f.setText(a.ID, "- [X] a\n") // a human changed the checkbox the op wrote
	rv := f.revert(r.body.ChangesetID)
	if rv.status != http.StatusMultiStatus {
		t.Fatalf("%d %s", rv.status, rv.raw)
	}
	if got := resultCodes(rv); len(got) != 2 || got[0] != "ok" || got[1] != "stale_address" {
		t.Fatalf("codes %v", got)
	}
	if f.text(a.ID) != "- [X] a\n" || f.text(b.ID) != "- [ ] b\n" {
		t.Fatalf("a %q b %q", f.text(a.ID), f.text(b.ID))
	}
	// All notes drifted: 409 and the changeset stays revertible.
	m := f.note("M", "markdown", "- [ ] m\n")
	r = f.ops(map[string]any{"ops": []any{op("task.toggle", m.ID, map[string]any{"task": task("- [ ] m", 0)})}})
	f.setText(m.ID, "")
	if rv := f.revert(r.body.ChangesetID); rv.status != 409 || errCode(rv) != "stale_address" {
		t.Fatalf("all stale: %d %s", rv.status, rv.raw)
	}
	f.setText(m.ID, "- [x] m\n")
	if rv := f.revert(r.body.ChangesetID); rv.status != 200 || f.text(m.ID) != "- [ ] m\n" {
		t.Fatalf("revert after the drift went away: %d %s", rv.status, rv.raw)
	}
}

func TestRevert_OwnerCapsAndUnknown(t *testing.T) {
	f := newOpsFixture(t)
	m := f.note("M", "markdown", "- [ ] m\n")
	r := f.ops(map[string]any{"ops": []any{op("task.toggle", m.ID, map[string]any{"task": task("- [ ] m", 0)})}})
	other := uuid.New()
	f.res.set(other, domain.Role{Capabilities: domain.SeedRoles()["Editor"]})
	if rv := f.do("POST", "/api/changesets/"+r.body.ChangesetID+"/revert", nil, map[string]string{"X-Test-User": other.String()}); rv.status != 404 {
		t.Fatalf("someone else's changeset: %d", rv.status)
	}
	if rv := f.revert("cs_00000000000000000000000000"); rv.status != 404 || errCode(rv) != "not_found" {
		t.Fatalf("unknown: %d %s", rv.status, rv.raw)
	}
	if rv := f.revert("nope"); rv.status != 404 {
		t.Fatalf("malformed: %d", rv.status)
	}
	f.res.set(f.user, domain.Role{Capabilities: domain.SeedRoles()["Viewer"]})
	if rv := f.revert(r.body.ChangesetID); rv.status != 403 || errCode(rv) != "forbidden" {
		t.Fatalf("viewer: %d %s", rv.status, rv.raw)
	}
	f.res.set(f.user, domain.Role{Capabilities: domain.SeedRoles()["Editor"]}.ClampToMirror())
	if rv := f.revert(r.body.ChangesetID); rv.status != 403 || errCode(rv) != "mirror_read_only" {
		t.Fatalf("mirror: %d %s", rv.status, rv.raw)
	}
}

// Changesets are erased with the note (LGPD).
func TestChangeset_ErasedWithNote(t *testing.T) {
	f := newOpsFixture(t)
	m := f.note("M", "markdown", "- [ ] m\n")
	r := f.ops(map[string]any{"ops": []any{op("task.toggle", m.ID, map[string]any{"task": task("- [ ] m", 0)})}})
	if err := f.svc.Delete(context.Background(), f.vault.ID, m.ID, f.user, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.GetChangeset(context.Background(), r.body.ChangesetID); err == nil {
		t.Fatal("changeset survived the note")
	}
}

// Multi-note: a create is a changeset step; its revert deletes the note
// (only while its text is still what the op wrote).
func TestOps_CreateAndRevert(t *testing.T) {
	f := newOpsFixture(t)
	r := f.ops(map[string]any{"ops": []any{
		op("note.create", "", map[string]any{"path": "diario/hoje", "text": "# Hoje\nNada 😀", "meta": map[string]any{"tags": []any{"diario"}}}),
		op("board.create", "", map[string]any{"path": "quadros/novo"}),
	}})
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	steps := r.body.Results[0].Steps
	if len(steps) != 1 || steps[0].ID != "hoje" || !steps[0].Create {
		t.Fatalf("steps %s", r.raw)
	}
	n, err := f.svc.Get(context.Background(), f.vault.ID, "hoje")
	if err != nil || n.Path != "diario/hoje.md" {
		t.Fatalf("%+v %v", n, err)
	}
	if got := f.text("hoje"); got != "# Hoje\nNada 😀\n" {
		t.Fatalf("text %q", got)
	}
	front, body := f.disk(n)
	if body != "# Hoje\nNada 😀\n" || front["id"] != "hoje" {
		t.Fatalf("disk %v %q", front, body)
	}
	if tags, _ := front["tags"].([]any); len(tags) != 1 || tags[0] != "diario" {
		t.Fatalf("tags %v", front["tags"])
	}
	bn, err := f.svc.Get(context.Background(), f.vault.ID, "novo")
	if err != nil {
		t.Fatal(err)
	}
	bf, _ := f.disk(bn)
	if bf["kanban-plugin"] != "board" || !strings.Contains(f.text("novo"), "## A fazer") {
		t.Fatalf("board %v %q", bf, f.text("novo"))
	}
	if rows := f.yjs.opRows("hoje"); len(rows) != 1 || rows[0].OriginKind != "op:tui" {
		t.Fatalf("create rows %+v", rows)
	}
	// A second create at the same path: conflict.
	again := f.ops(map[string]any{"ops": []any{op("note.create", "", map[string]any{"path": "diario/hoje.md"})}})
	if again.status != 409 || errCode(again) != "conflict" {
		t.Fatalf("again %d %s", again.status, again.raw)
	}
	rv := f.revert(r.body.ChangesetID)
	if rv.status != 200 {
		t.Fatalf("revert %d %s", rv.status, rv.raw)
	}
	for _, id := range []string{"hoje", "novo"} {
		if _, err := f.svc.Get(context.Background(), f.vault.ID, id); err == nil {
			t.Fatalf("%s survived the revert", id)
		}
	}
}

// Cross-note move (sprint.plan): insert into the sprint before deleting
// from the backlog; both are one changeset.
func TestOps_SprintPlan(t *testing.T) {
	f := newOpsFixture(t)
	ctx := context.Background()
	mk := func(p, body string, meta map[string]any) {
		mp := &metaPatchSet{set: meta}
		n, err := f.svc.createForOp(ctx, f.vault.ID, p, "board", mp.patch(), OpsCaller{UserID: f.user, Origin: "op:cli"})
		if err != nil {
			t.Fatal(err)
		}
		f.setText(n.ID, body)
	}
	mk("p/backlog.md", "\n## Ideias\n\n- [ ] ideia boa\n- [ ] outra\n", map[string]any{"kanban-plugin": "board"})
	mk("p/sprints/s1.md", "\n## A fazer\n\n## Feito\n\n**Complete**\n", map[string]any{"kanban-plugin": "board", "lumi": "sprint"})
	r := f.ops(map[string]any{"idempotency_key": "plan-1", "ops": []any{
		op("sprint.plan", "", map[string]any{"sprint": "p/sprints/s1.md", "backlog": "p/backlog.md", "cards": []any{card("Ideias", "- [ ] ideia boa", 0)}}),
	}})
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	if got := f.text("backlog"); strings.Contains(got, "ideia boa") {
		t.Fatalf("backlog %q", got)
	}
	if got := f.text("s1"); !strings.Contains(got, "ideia boa") {
		t.Fatalf("sprint %q", got)
	}
	st := r.body.Results[0].Steps
	if len(st) != 2 || st[0].Note != "p/sprints/s1.md" || st[1].Note != "p/backlog.md" {
		t.Fatalf("steps not insert-before-delete: %s", r.raw)
	}
}

type metaPatchSet struct{ set map[string]any }

func (m *metaPatchSet) patch() *ops.MetaPatch { return &ops.MetaPatch{Set: m.set} }
