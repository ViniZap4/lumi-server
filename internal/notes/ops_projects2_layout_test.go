package notes

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// setFront edits a note's frontmatter on disk the way any external writer
// does and bumps its change_seq, so the index must notice.
func (f *v2Fixture) setFront(path string, set map[string]any, unset ...string) domain.Note {
	f.t.Helper()
	n, err := f.svc.notes.GetByPath(context.Background(), f.vault.ID, path)
	if err != nil {
		f.t.Fatalf("setFront %s: %v", path, err)
	}
	front, body := f.disk(n)
	for k, v := range set {
		front[k] = v
	}
	for _, k := range unset {
		delete(front, k)
	}
	if err := f.fsm.WriteNote(f.vault.Slug, n.Path, front, []byte(body)); err != nil {
		f.t.Fatal(err)
	}
	if err := f.svc.upsertMeta(context.Background(), n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// issueAt puts a v2 issue note at path, created at the given day.
func (f *v2Fixture) issueAt(path, key, day string, extra map[string]any) domain.Note {
	f.t.Helper()
	at, _ := time.Parse("2006-01-02T15:04", day+"T15:00")
	prev := f.svc.now
	f.svc.now = func() time.Time { return at }
	defer func() { f.svc.now = prev }()
	meta := map[string]any{"lumi": "issue", "key": key, "projects": []any{"[[Web]]"}, "status": "todo", "type": "task",
		"rank": "G" + key, "title": strings.TrimSuffix(path[strings.LastIndex(path, "/")+1:], ".md")}
	for k, v := range extra {
		meta[k] = v
	}
	return f.put(path, "# x\n", meta, "")
}

func (f *v2Fixture) pathsOf(prefix string) []string {
	var out []string
	all, _ := f.svc.listAllNotes(context.Background(), f.vault.ID)
	for _, n := range all {
		if strings.HasPrefix(n.Path, prefix) {
			out = append(out, n.Path)
		}
	}
	sort.Strings(out)
	return out
}

func resultOf(r httpResp, i int, out any) {
	reJSON(r.body.Results[i].Result, out)
}

// issue.adopt turns a plain note into an issue in place; a second call is
// a no-op; relocate moves it into the shard in the same changeset and the
// changeset reverts to the original path.
func TestIssueAdopt_InPlaceThenRelocateAndRevert(t *testing.T) {
	f := newV2Fixture(t)
	n := f.put("Notas/Ideia.md", "# Ideia\n\ncorpo\n", nil, "")
	ref := f.put("Notas/Ref.md", "ver [a ideia](Ideia.md)\n", nil, "")
	r := f.run("a1", op("issue.adopt", "", map[string]any{"note": "Notas/Ideia.md", "project": "Web"}))
	if r.status != 200 {
		t.Fatalf("adopt: %d %s", r.status, r.raw)
	}
	var res struct{ Key, Path string }
	resultOf(r, 0, &res)
	if res.Key != "LUMI-1" || res.Path != "Notas/Ideia.md" {
		t.Fatalf("adopt result %+v", res)
	}
	front, body := f.disk(n)
	if front["lumi"] != "issue" || front["key"] != "LUMI-1" || body != "# Ideia\n\ncorpo\n" {
		t.Fatalf("adopted note: %v %q", front, body)
	}
	// idempotent: same key, nothing minted
	r = f.run("a2", op("issue.adopt", "", map[string]any{"note": "Notas/Ideia.md", "project": "Web"}))
	resultOf(r, 0, &res)
	if r.status != 200 || res.Key != "LUMI-1" {
		t.Fatalf("re-adopt: %d %s", r.status, r.raw)
	}
	if b, _ := f.settings.BookSettings(context.Background(), f.vault.ID); b.Issues.Seq != 1 {
		t.Fatalf("seq = %d", b.Issues.Seq)
	}
	// the adopted note is an issue in the index now
	if rows, _ := f.list(map[string]any{"project": "Web"}); len(rows) != 1 || rows[0].Path != "Notas/Ideia.md" {
		t.Fatalf("rows %+v", rows)
	}

	// relocate: moved in the same changeset, the link in Ref follows
	n2 := f.put("Notas/Outra.md", "# Outra\n", nil, "")
	r = f.run("a3", op("issue.adopt", "", map[string]any{"note": "Notas/Outra.md", "project": "Web", "relocate": true}))
	if r.status != 200 {
		t.Fatalf("adopt relocate: %d %s", r.status, r.raw)
	}
	resultOf(r, 0, &res)
	moved, err := f.svc.notes.Get(context.Background(), f.vault.ID, n2.ID)
	if err != nil || !strings.HasPrefix(moved.Path, "Issues/20") || !strings.HasSuffix(moved.Path, "/Outra.md") {
		t.Fatalf("not moved into the shard: %+v %v", moved, err)
	}
	cs := r.body.ChangesetID
	if cs == "" {
		t.Fatal("no changeset")
	}
	if rr := f.revert(cs); rr.status != 200 {
		t.Fatalf("revert: %d %s", rr.status, rr.raw)
	}
	back, err := f.svc.notes.Get(context.Background(), f.vault.ID, n2.ID)
	if err != nil || back.Path != "Notas/Outra.md" {
		t.Fatalf("revert did not move it back: %+v", back)
	}
	if front, _ := f.disk(back); front["lumi"] != nil {
		t.Fatalf("revert left lumi: %v", front)
	}
	_ = ref
}

// A hand-typed key on the note moves to legacy_key; the counter mints.
func TestIssueAdopt_PreexistingKeyMovesToLegacyKey(t *testing.T) {
	f := newV2Fixture(t)
	n := f.put("Notas/Livro.md", "# Livro\n", map[string]any{"key": "LUMI-99999"}, "")
	r := f.run("a1", op("issue.adopt", "", map[string]any{"note": "Notas/Livro.md", "project": "Web"}))
	if r.status != 200 {
		t.Fatalf("adopt: %d %s", r.status, r.raw)
	}
	front, _ := f.disk(n)
	if front["key"] != "LUMI-1" || front["legacy_key"] != "LUMI-99999" {
		t.Fatalf("keys: %v", front)
	}
}

// issue.release turns an issue back into a note, retires its key and the
// changeset reverts it.
func TestIssueRelease_RetiresTheKey(t *testing.T) {
	f := newV2Fixture(t)
	a := f.create("c1", map[string]any{"title": "Pai", "type": "epic", "projects": []string{"Web"}})
	b := f.create("c2", map[string]any{"title": "Filho", "projects": []string{"Web"}, "parent": a.Key})
	// children: conflict unless orphan
	r := f.run("r1", op("issue.release", "", map[string]any{"issue": a.Key}))
	if r.status != http.StatusConflict {
		t.Fatalf("release with children: %d %s", r.status, r.raw)
	}
	r = f.run("r2", op("issue.release", "", map[string]any{"issue": a.Key, "orphan": true}))
	if r.status != 200 {
		t.Fatalf("release orphan: %d %s", r.status, r.raw)
	}
	n, _ := f.svc.notes.GetByPath(context.Background(), f.vault.ID, a.Path)
	front, _ := f.disk(n)
	if front["lumi"] != nil || front["key"] != nil || front["released_key"] != a.Key || front["status"] != nil {
		t.Fatalf("released note: %v", front)
	}
	rows, _ := f.list(map[string]any{"project": "Web"})
	if ks := keysOf(rows); len(ks) != 1 || ks[0] != b.Key {
		t.Fatalf("after release: %v", ks)
	}
	// the number stays retired
	if c := f.create("c3", map[string]any{"title": "Novo", "projects": []string{"Web"}}); c.Key != "LUMI-3" {
		t.Fatalf("key after release = %s", c.Key)
	}
	// revert brings the issue back
	if rr := f.revert(r.body.ChangesetID); rr.status != 200 {
		t.Fatalf("revert: %d %s", rr.status, rr.raw)
	}
	rows, _ = f.list(map[string]any{"project": "Web"})
	if len(rows) != 3 {
		t.Fatalf("after revert: %v", keysOf(rows))
	}
}

// issue.relocate: dry run writes nothing, a run moves by creation month,
// a second run moves nothing, a Viewer/Editor without vault.manage is
// refused, and links to a moved note are rewritten.
func TestIssueRelocate_DryRunRunIdempotent(t *testing.T) {
	f := newV2Fixture(t)
	f.issueAt("Issues/LUMI-1 Antiga.md", "LUMI-1", "2026-03-05", nil)
	f.issueAt("Issues/LUMI-2 Nova.md", "LUMI-2", "2026-11-20", nil)
	f.issueAt("Issues/2026/05/LUMI-3 Pronta.md", "LUMI-3", "2026-05-02", nil)
	ref := f.put("Notas/Ref.md", "veja [a](../Issues/LUMI-1%20Antiga.md) e [[LUMI-2 Nova]]\n", nil, "")

	type mv struct{ From, To, Source string }
	type out struct {
		Moves     []mv
		Skipped   int
		Conflicts []any
		Rewritten int
		Next      string
	}
	var o out
	r := f.run("l1", op("issue.relocate", "", map[string]any{"dry_run": true}))
	if r.status != 200 {
		t.Fatalf("dry run: %d %s", r.status, r.raw)
	}
	resultOf(r, 0, &o)
	if len(o.Moves) != 2 || o.Moves[0].To != "Issues/2026/03/LUMI-1 Antiga.md" || o.Moves[1].To != "Issues/2026/11/LUMI-2 Nova.md" || o.Moves[0].Source != "created_at" {
		t.Fatalf("dry run moves: %s", r.raw)
	}
	if got := f.pathsOf("Issues/"); len(got) != 3 || got[0] != "Issues/2026/05/LUMI-3 Pronta.md" || r.body.ChangesetID != "" {
		t.Fatalf("dry run wrote: %v", got)
	}

	r = f.run("l2", op("issue.relocate", "", map[string]any{}))
	if r.status != 200 {
		t.Fatalf("relocate: %d %s", r.status, r.raw)
	}
	resultOf(r, 0, &o)
	if len(o.Moves) != 2 || o.Rewritten != 1 {
		t.Fatalf("relocate: %s", r.raw)
	}
	cs := r.body.ChangesetID
	want := []string{"Issues/2026/03/LUMI-1 Antiga.md", "Issues/2026/05/LUMI-3 Pronta.md", "Issues/2026/11/LUMI-2 Nova.md"}
	if got := f.pathsOf("Issues/"); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("after relocate: %v", got)
	}
	// the markdown link in Ref follows; the wikilink by stem is untouched
	_, body := f.disk(ref)
	if !strings.Contains(body, "../Issues/2026/03/LUMI-1%20Antiga.md") || !strings.Contains(body, "[[LUMI-2 Nova]]") {
		t.Fatalf("links after relocate: %q", body)
	}
	// the index follows: three issues, new paths
	rows, _ := f.list(map[string]any{"project": "Web"})
	if len(rows) != 3 {
		t.Fatalf("rows after relocate: %+v", rows)
	}
	// idempotent
	r = f.run("l3", op("issue.relocate", "", map[string]any{}))
	resultOf(r, 0, &o)
	if r.status != 200 || len(o.Moves) != 0 || r.body.ChangesetID != "" {
		t.Fatalf("second run: %d %s", r.status, r.raw)
	}
	// one changeset reverts the whole batch
	if rr := f.revert(cs); rr.status != 200 {
		t.Fatalf("revert: %d %s", rr.status, rr.raw)
	}
	if got := f.pathsOf("Issues/"); len(got) != 3 || got[0] != "Issues/2026/05/LUMI-3 Pronta.md" || got[1] != "Issues/LUMI-1 Antiga.md" {
		t.Fatalf("after revert: %v", got)
	}
}

func TestIssueRelocate_BatchBoundAndNeedsVaultManage(t *testing.T) {
	f := newV2Fixture(t)
	for i := 1; i <= 7; i++ {
		f.issueAt(fmt.Sprintf("Issues/LUMI-%d T%d.md", i, i), fmt.Sprintf("LUMI-%d", i), fmt.Sprintf("2026-0%d-10", i), nil)
	}
	// explicit refs: only those, an issue already placed is skipped
	r := f.run("b1", op("issue.relocate", "", map[string]any{"issues": []string{"LUMI-1", "LUMI-2"}}))
	var o struct {
		Moves []any
		Next  string
	}
	resultOf(r, 0, &o)
	if r.status != 200 || len(o.Moves) != 2 || len(f.pathsOf("Issues/2026")) != 2 {
		t.Fatalf("explicit: %d %s", r.status, r.raw)
	}
	// an Editor lacks vault.manage
	f.res.set(f.user, domain.Role{Name: "Editor", Capabilities: domain.SeedRoles()["Editor"]})
	r = f.run("b2", op("issue.relocate", "", map[string]any{}))
	if r.status != http.StatusForbidden || r.body.Error == nil || r.body.Error.Details["capability"] != "vault.manage" {
		t.Fatalf("editor relocate: %d %s", r.status, r.raw)
	}
	// but an Editor adopts + relocates one note (note.move, not vault.manage)
	f.put("Notas/X.md", "# X\n", nil, "")
	if r := f.run("b3", op("issue.adopt", "", map[string]any{"note": "Notas/X.md", "project": "Web", "relocate": true})); r.status != 200 {
		t.Fatalf("editor adopt relocate: %d %s", r.status, r.raw)
	}
	// without note.move, the relocate part is refused
	f.res.set(f.user, domain.Role{Name: "Limited", Capabilities: domain.CapabilitySet{domain.CapNoteRead, domain.CapNoteCreate, domain.CapNoteEdit}})
	f.put("Notas/Y.md", "# Y\n", nil, "")
	if r := f.run("b4", op("issue.adopt", "", map[string]any{"note": "Notas/Y.md", "project": "Web", "relocate": true})); r.status != http.StatusForbidden {
		t.Fatalf("no note.move: %d %s", r.status, r.raw)
	}
	if r := f.run("b5", op("issue.adopt", "", map[string]any{"note": "Notas/Y.md", "project": "Web"})); r.status != 200 {
		t.Fatalf("adopt without move: %d %s", r.status, r.raw)
	}
}

// project.set rules: issue.create applies the rule folder and defaults,
// an explicit folder wins, an invalid object is refused.
func TestProjectRules_FolderAndDefaults(t *testing.T) {
	f := newV2Fixture(t)
	r := f.run("p1", op("project.set", "", map[string]any{"project": "Web", "field": "rules", "value": map[string]any{
		"folder": "Issues/{{project}}/YYYY/MM", "defaults": map[string]any{"priority": "p1", "labels": []string{"web"}}}}))
	if r.status != 200 {
		t.Fatalf("project.set rules: %d %s", r.status, r.raw)
	}
	a := f.create("p2", map[string]any{"title": "Com regra", "projects": []string{"Web"}})
	if !strings.HasPrefix(a.Path, "Issues/Web/20") || strings.Count(a.Path, "/") != 4 {
		t.Fatalf("rule folder: %s", a.Path)
	}
	n, _ := f.svc.notes.GetByPath(context.Background(), f.vault.ID, a.Path)
	if front, _ := f.disk(n); front["priority"] != "p1" || front["created_at"] == nil {
		t.Fatalf("rule defaults / created_at: %v", front)
	}
	b := f.create("p3", map[string]any{"title": "Explicita", "projects": []string{"Web"}, "folder": "Livre/YYYY"})
	if !strings.HasPrefix(b.Path, "Livre/20") {
		t.Fatalf("explicit folder: %s", b.Path)
	}
	c := f.create("p4", map[string]any{"title": "Sem regra", "projects": []string{"Web"}, "rules": false})
	if !strings.HasPrefix(c.Path, "Issues/20") || strings.Contains(c.Path, "/Web/") {
		t.Fatalf("rules:false folder: %s", c.Path)
	}
	// invalid rules are refused; null clears
	if r := f.run("p5", op("project.set", "", map[string]any{"project": "Web", "field": "rules", "value": map[string]any{"folder": "../x"}})); r.status != http.StatusUnprocessableEntity {
		t.Fatalf("invalid rules: %d %s", r.status, r.raw)
	}
	if r := f.run("p6", op("project.set", "", map[string]any{"project": "Web", "field": "rules", "value": nil})); r.status != 200 {
		t.Fatalf("clear rules: %d %s", r.status, r.raw)
	}
	if d := f.create("p7", map[string]any{"title": "Depois", "projects": []string{"Web"}}); strings.Contains(d.Path, "/Web/") {
		t.Fatalf("cleared rules still apply: %s", d.Path)
	}
}

// The creation clock is the server's, in the book zone: a create at the
// month edge lands in the book's month, not UTC's.
func TestIssueCreate_ShardFollowsServerClockAndBookZone(t *testing.T) {
	f := newV2Fixture(t)
	at := time.Date(2027, 1, 1, 2, 30, 0, 0, time.UTC) // 23:30 on 31 Dec in São Paulo
	f.svc.now = func() time.Time { return at }
	a := f.create("z1", map[string]any{"title": "Virada", "projects": []string{"Web"}})
	if !strings.HasPrefix(a.Path, "Issues/2026/12/") {
		t.Fatalf("São Paulo shard: %s", a.Path)
	}
	n, _ := f.svc.notes.GetByPath(context.Background(), f.vault.ID, a.Path)
	// the server's create path stamps the creation instant the shard came from
	front, _ := f.disk(n)
	if ca, err := time.Parse(time.RFC3339, fmt.Sprint(front["created_at"])); err != nil || !ca.Equal(at) {
		t.Fatalf("created_at = %v", front["created_at"])
	}
	// the same instant in a UTC book
	st := domain.BookSettings{Projects: &domain.ProjectsSettings{Model: 2}, Issues: &domain.IssuesSettings{Prefix: "LUMI", Seq: 1}, Timezone: "UTC"}
	f.settings.put(f.vault.ID, st)
	b := f.create("z2", map[string]any{"title": "Virada UTC", "projects": []string{"Web"}})
	if !strings.HasPrefix(b.Path, "Issues/2027/01/") {
		t.Fatalf("UTC shard: %s", b.Path)
	}
}

// ---- issue.list {since} ----------------------------------------------------

type syncOut struct {
	Rows []struct {
		ID, Path, Kind string
		ChangeSeq      int `json:"change_seq"`
		Meta           map[string]any
	}
	Removed     []string
	Head        int
	More        bool
	IndexSchema int `json:"index_schema"`
}

func (f *v2Fixture) since(cursor any, limit int) (httpResp, syncOut) {
	f.t.Helper()
	args := map[string]any{"since": cursor}
	if limit > 0 {
		args["limit"] = limit
	}
	r := f.ops(map[string]any{"ops": []any{op("issue.list", "", args)}})
	var o syncOut
	if len(r.body.Results) > 0 && r.body.Results[0].OK {
		resultOf(r, 0, &o)
	}
	return r, o
}

func (f *v2Fixture) deleteNote(id string) {
	f.t.Helper()
	if err := f.svc.Delete(context.Background(), f.vault.ID, id, f.user, "", ""); err != nil {
		f.t.Fatalf("delete %s: %v", id, err)
	}
}

func TestIssueListSince_DeltaRemovedAndResync(t *testing.T) {
	f := newV2Fixture(t)
	a := f.create("s1", map[string]any{"title": "A", "projects": []string{"Web"}})
	b := f.create("s2", map[string]any{"title": "B", "projects": []string{"Web"}})
	c := f.create("s3", map[string]any{"title": "C", "projects": []string{"Web"}})

	// since 0: every indexed note (2 projects + 3 issues), meta raw
	r, o := f.since(0, 0)
	if r.status != 200 || len(o.Rows) != 5 || len(o.Removed) != 0 || o.More || o.IndexSchema != IssueIndexSchema {
		t.Fatalf("since 0: %d %s", r.status, r.raw)
	}
	for _, row := range o.Rows {
		if row.Kind == "issue" && (row.Meta["lumi"] != "issue" || row.Meta["key"] == nil || row.ChangeSeq == 0) {
			t.Fatalf("row %+v", row)
		}
	}
	cur := o.Head
	if _, o2 := f.since(cur, 0); len(o2.Rows) != 0 || len(o2.Removed) != 0 || o2.Head != cur {
		t.Fatalf("nothing changed: %+v", o2)
	}

	// an edit comes back as one row with its new status; a move keeps the id
	if r := f.run("s4", op("issue.set", "", map[string]any{"issue": b.Key, "field": "status", "value": "doing"})); r.status != 200 {
		t.Fatalf("set: %d %s", r.status, r.raw)
	}
	_, o = f.since(cur, 0)
	if len(o.Rows) != 1 || o.Rows[0].Meta["status"] != "doing" || o.Rows[0].Path != b.Path {
		t.Fatalf("edit delta: %+v", o)
	}
	cur = o.Head

	// release: the note is no longer an indexed kind, so its id is removed
	if r := f.run("s5", op("issue.release", "", map[string]any{"issue": a.Key})); r.status != 200 {
		t.Fatalf("release: %d %s", r.status, r.raw)
	}
	an, _ := f.svc.notes.GetByPath(context.Background(), f.vault.ID, a.Path)
	_, o = f.since(cur, 0)
	if len(o.Rows) != 0 || len(o.Removed) != 1 || o.Removed[0] != an.ID {
		t.Fatalf("release delta: %+v", o)
	}
	cur = o.Head

	// a delete is a tombstone
	cn, _ := f.svc.notes.GetByPath(context.Background(), f.vault.ID, c.Path)
	f.deleteNote(cn.ID)
	_, o = f.since(cur, 0)
	if len(o.Removed) != 1 || o.Removed[0] != cn.ID {
		t.Fatalf("delete delta: %+v", o)
	}
	cur = o.Head

	// a hand edit that removes `lumi:` also removes the row
	bn := f.setFront(b.Path, nil, "lumi")
	_, o = f.since(cur, 0)
	if len(o.Removed) != 1 || o.Removed[0] != bn.ID {
		t.Fatalf("de-kinded delta: %+v", o)
	}

	// paging: more with a continuing head
	r, o = f.since(0, 2)
	if r.status != 200 || len(o.Rows)+len(o.Removed) == 0 {
		t.Fatalf("page: %d %s", r.status, r.raw)
	}
	seen := len(o.Rows)
	for guard := 0; o.More && guard < 20; guard++ {
		_, o = f.since(o.Head, 2)
		seen += len(o.Rows)
	}
	if o.More || seen == 0 {
		t.Fatalf("paging did not finish: %+v", o)
	}

	// below the tombstone floor: 410 resync_required
	head := f.svc.issueBook(f.vault.ID).wm
	f.svc.rawNotes.(*fakeNoteRepo).prune(f.vault.ID, head)
	r, _ = f.since(1, 0)
	if r.status != http.StatusGone || r.body.Results[0].Error.Code != "resync_required" {
		t.Fatalf("below floor: %d %s", r.status, r.raw)
	}
	// since is a vault seq: a negative or textual cursor is invalid
	if r, _ = f.since(-3, 0); r.status != http.StatusUnprocessableEntity {
		t.Fatalf("negative since: %d %s", r.status, r.raw)
	}
	if r, _ = f.since("12", 0); r.status != 200 {
		t.Fatalf("string since: %d %s", r.status, r.raw)
	}
	// query and since do not mix
	if r := f.ops(map[string]any{"ops": []any{op("issue.list", "", map[string]any{"since": 0, "query": "status:todo"})}}); r.status != http.StatusUnprocessableEntity {
		t.Fatalf("since+query: %d %s", r.status, r.raw)
	}
}

// ---- the index itself --------------------------------------------------------

type memIssueStore struct {
	mu    sync.Mutex
	rows  map[string]domain.IssueIndexRow
	wm    int64
	has   bool
	saves int
}

func (m *memIssueStore) LoadIssueIndex(context.Context, uuid.UUID) ([]domain.IssueIndexRow, int64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.IssueIndexRow
	for _, r := range m.rows {
		out = append(out, r)
	}
	return out, m.wm, m.has, nil
}

func (m *memIssueStore) SaveIssueIndex(_ context.Context, _ uuid.UUID, up []domain.IssueIndexRow, rm []string, wm int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rows == nil {
		m.rows = map[string]domain.IssueIndexRow{}
	}
	for _, r := range up {
		m.rows[r.NoteID] = r
	}
	for _, id := range rm {
		delete(m.rows, id)
	}
	m.wm, m.has = wm, true
	m.saves++
	return nil
}

func (m *memIssueStore) ResetIssueIndex(context.Context, uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rows, m.has = nil, false
	return nil
}

func (f *v2Fixture) idx() *bookIssueIdx { return f.svc.issueBook(f.vault.ID) }

// A write costs one frontmatter read: the index never walks the book again.
func TestIssueIndex_IncrementalReads(t *testing.T) {
	f := newV2Fixture(t)
	for i := 0; i < 25; i++ {
		f.put(fmt.Sprintf("Notas/N%d.md", i), "# n\n", nil, "")
	}
	f.create("i0", map[string]any{"title": "Primeira", "projects": []string{"Web"}})
	if rows, _ := f.list(map[string]any{}); len(rows) != 1 {
		t.Fatalf("rows %d", len(rows))
	}
	before := f.idx().reads
	for i := 0; i < 10; i++ {
		f.create(fmt.Sprintf("i%d", i+1), map[string]any{"title": fmt.Sprintf("T%d", i), "projects": []string{"Web"}})
		f.list(map[string]any{})
	}
	// each create writes a note (a few seq bumps) but never re-reads the 25
	// plain notes or the other issues: reads stay a small multiple of writes
	if got := f.idx().reads - before; got > 10*4 {
		t.Fatalf("10 creates + 10 lists cost %d frontmatter reads (the book has 38 notes)", got)
	}
	before = f.idx().reads
	for i := 0; i < 5; i++ {
		f.list(map[string]any{})
	}
	if got := f.idx().reads - before; got != 0 {
		t.Fatalf("5 reads of an unchanged book read %d files", got)
	}
	// an external edit is one read
	f.setFront("Notas/N3.md", map[string]any{"lumi": "issue", "key": "LUMI-77", "projects": []any{"[[Web]]"}, "status": "todo", "type": "task", "rank": "Z"})
	before = f.idx().reads
	rows, _ := f.list(map[string]any{})
	if got := f.idx().reads - before; got != 1 || len(rows) != 12 {
		t.Fatalf("external edit: %d reads, %d rows", got, len(rows))
	}
}

// Boot loads the persisted rows and reads only what changed after the
// persisted watermark.
func TestIssueIndex_PersistedBootReadsOnlyTheDelta(t *testing.T) {
	f := newV2Fixture(t)
	st := &memIssueStore{}
	f.svc.SetIssueIndexStore(st)
	for i := 0; i < 20; i++ {
		f.put(fmt.Sprintf("Notas/N%d.md", i), "# n\n", nil, "")
	}
	for i := 0; i < 6; i++ {
		f.create(fmt.Sprintf("b%d", i), map[string]any{"title": fmt.Sprintf("I%d", i), "projects": []string{"Web"}})
	}
	rows, _ := f.list(map[string]any{})
	if len(rows) != 6 || len(st.rows) != 8 || !st.has {
		t.Fatalf("persisted %d rows (has=%v), listed %d", len(st.rows), st.has, len(rows))
	}
	// "restart": the in-memory index is gone; one note changes while down
	f.svc.forgetIssues(f.vault.ID)
	f.setFront("Notas/N4.md", map[string]any{"lumi": "issue", "key": "LUMI-70", "projects": []any{"[[Web]]"}, "status": "todo", "type": "task", "rank": "Z"})
	rows, _ = f.list(map[string]any{})
	if len(rows) != 7 {
		t.Fatalf("after restart: %d rows", len(rows))
	}
	if got := f.idx().reads; got != 1 {
		t.Fatalf("restart read %d frontmatters, want 1 (the book has 28 notes)", got)
	}
	// a restart with nothing changed reads nothing, and a deleted issue is gone
	f.svc.forgetIssues(f.vault.ID)
	gone, _ := f.svc.notes.GetByPath(context.Background(), f.vault.ID, rows[0].Path)
	f.deleteNote(gone.ID)
	f.svc.forgetIssues(f.vault.ID)
	rows, _ = f.list(map[string]any{})
	if got := f.idx().reads; got != 0 || len(rows) != 6 {
		t.Fatalf("second restart: %d reads, %d rows", got, len(rows))
	}
	if _, ok := st.rows[gone.ID]; ok {
		t.Fatal("the deleted issue's row stayed persisted")
	}
	// a persisted schema mismatch or an empty store rebuilds from the files
	f.svc.forgetIssues(f.vault.ID)
	_ = st.ResetIssueIndex(context.Background(), f.vault.ID)
	rows, _ = f.list(map[string]any{})
	if len(rows) != 6 {
		t.Fatalf("rebuild: %d rows", len(rows))
	}
}

// A move updates one row: the old path is not left behind.
func TestIssueIndex_MoveLeavesNoGhost(t *testing.T) {
	f := newV2Fixture(t)
	f.issueAt("Issues/LUMI-1 Antiga.md", "LUMI-1", "2026-03-05", nil)
	f.list(map[string]any{})
	if r := f.run("m1", op("issue.relocate", "", map[string]any{})); r.status != 200 {
		t.Fatalf("relocate: %d %s", r.status, r.raw)
	}
	rows, _ := f.list(map[string]any{})
	if len(rows) != 1 || rows[0].Path != "Issues/2026/03/LUMI-1 Antiga.md" {
		t.Fatalf("rows after move: %+v", rows)
	}
	b := f.idx()
	b.mu.RLock()
	defer b.mu.RUnlock()
	if _, ok := b.rows["Issues/LUMI-1 Antiga.md"]; ok {
		t.Fatal("a row stayed at the old path")
	}
	if len(b.paths) != len(b.byPath) || len(b.pos) != len(b.paths) {
		t.Fatalf("path structures disagree: %d %d %d", len(b.paths), len(b.byPath), len(b.pos))
	}
}

func TestIssueFollowerRefusesAdopt(t *testing.T) {
	f := newV2Fixture(t)
	f.put("Notas/X.md", "# X\n", nil, "")
	f.svc.SetFollowerCheck(func(context.Context, uuid.UUID) bool { return true })
	r := f.run("f1", op("issue.adopt", "", map[string]any{"note": "Notas/X.md", "project": "Web"}))
	if r.status != http.StatusForbidden || r.body.Results[0].Error.Code != "forbidden" {
		t.Fatalf("follower adopt: %d %s", r.status, r.raw)
	}
	if r := f.run("f2", op("issue.release", "", map[string]any{"issue": "LUMI-1"})); r.status == http.StatusForbidden {
		t.Fatalf("release does not mint a key: %d %s", r.status, r.raw)
	}
}

// ---- agents (SPEC-AI, SPEC-PROJECTS-V2 §7.1) --------------------------------

func TestAgentProjects_AdoptAllowedReleaseAndRelocateNeedAPerson(t *testing.T) {
	f := newV2AgentFixture(t)
	f.put("Notas/Ideia.md", "# Ideia\n", nil, "")
	// adopt: the same gate as issue.set
	r := f.agentOps("write", "r1", map[string]any{"ops": []any{op("issue.adopt", "", map[string]any{"note": "Notas/Ideia.md", "project": "Web"})}})
	if r.status != 200 {
		t.Fatalf("agent adopt: %d %s", r.status, r.raw)
	}
	if got := f.feed.last()["origin"]; got != "ai:mcp" && !strings.HasPrefix(fmt.Sprint(got), "ai:") {
		t.Fatalf("origin %v", got)
	}
	// release: destructive scope, then a person confirms
	rel := map[string]any{"ops": []any{op("issue.release", "", map[string]any{"issue": "LUMI-1"})}}
	if r := f.agentOps("write", "r1", rel); r.status != http.StatusForbidden {
		t.Fatalf("release without the destructive scope: %d %s", r.status, r.raw)
	}
	r = f.agentOps("destr", "r1", rel)
	if r.status != http.StatusConflict || r.body.Error == nil || r.body.Error.Code != "needs_confirmation" {
		t.Fatalf("release needs confirmation: %d %s", r.status, r.raw)
	}
	// adopt with relocate contains a note.move: destructive, confirmed
	f.put("Notas/Outra.md", "# Outra\n", nil, "")
	mv := map[string]any{"ops": []any{op("issue.adopt", "", map[string]any{"note": "Notas/Outra.md", "project": "Web", "relocate": true})}}
	if r := f.agentOps("write", "r1", mv); r.status != http.StatusForbidden {
		t.Fatalf("adopt relocate without the destructive scope: %d %s", r.status, r.raw)
	}
	r = f.agentOps("destr", "r1", mv)
	if r.status != http.StatusConflict || r.body.Error.Code != "needs_confirmation" {
		t.Fatalf("adopt relocate needs confirmation: %d %s", r.status, r.raw)
	}
	if n, _ := f.svc.notes.GetByPath(context.Background(), f.vault.ID, "Notas/Outra.md"); n.Path == "" {
		t.Fatal("the note moved before a person confirmed")
	}
	// relocate: never, whatever the token
	for _, tok := range []string{"write", "destr"} {
		r = f.agentOps(tok, "r1", map[string]any{"ops": []any{op("issue.relocate", "", map[string]any{"dry_run": true})}})
		if r.status != http.StatusForbidden || r.body.Error.Code != "agent_forbidden" {
			t.Fatalf("agent relocate (%s): %d %s", tok, r.status, r.raw)
		}
	}
}

func TestAgentProjects_RulesAndKeysAreAPersonsOnly(t *testing.T) {
	f := newV2AgentFixture(t)
	f.put("Notas/Ideia.md", "# Ideia\n", nil, "")
	forbidden := func(name string, call map[string]any) {
		t.Helper()
		r := f.agentOps("destr", "r1", map[string]any{"ops": []any{call}})
		if r.status != http.StatusForbidden || r.body.Error == nil || r.body.Error.Code != "agent_forbidden" {
			t.Fatalf("%s: %d %s", name, r.status, r.raw)
		}
	}
	forbidden("project.set rules", op("project.set", "", map[string]any{"project": "Web", "field": "rules", "value": map[string]any{"folder": "Issues/x"}}))
	web, _ := f.svc.notes.GetByPath(context.Background(), f.vault.ID, "Projetos/Web.md")
	ideia, _ := f.svc.notes.GetByPath(context.Background(), f.vault.ID, "Notas/Ideia.md")
	forbidden("meta.set rules on a project", op("note.meta.set", web.ID, map[string]any{"set": map[string]any{"rules": map[string]any{"folder": "x"}}}))
	forbidden("meta.set unset rules", op("note.meta.set", web.ID, map[string]any{"unset": []string{"rules"}}))
	for _, k := range []string{"key", "released_key", "legacy_key"} {
		forbidden("meta.set "+k, op("note.meta.set", ideia.ID, map[string]any{"set": map[string]any{k: "LUMI-9"}}))
		forbidden("meta.unset "+k, op("note.meta.set", ideia.ID, map[string]any{"unset": []string{k}}))
	}
	// an ordinary property is fine
	if r := f.agentOps("write", "r1", map[string]any{"ops": []any{op("note.meta.set", ideia.ID, map[string]any{"set": map[string]any{"priority": "p1"}})}}); r.status != 200 {
		t.Fatalf("ordinary meta.set: %d %s", r.status, r.raw)
	}
	// registry 1.10.0 lists `rules` among note.meta.set's keys: an agent is
	// refused on any note, since a plain note may become a project later
	forbidden("meta.set rules on a plain note", op("note.meta.set", ideia.ID, map[string]any{"set": map[string]any{"rules": "x"}}))
	forbidden("meta.set rules with lumi: project", op("note.meta.set", ideia.ID, map[string]any{"set": map[string]any{"lumi": "project", "rules": map[string]any{"folder": "x"}}}))
	// a person may set them
	if r := f.do("POST", "/api/vaults/"+f.vault.ID.String()+"/ops", map[string]any{"ops": []any{op("project.set", "", map[string]any{"project": "Web", "field": "rules", "value": map[string]any{"folder": "Issues/{{project}}"}})}}, nil); r.status != 200 {
		t.Fatalf("person project.set rules: %d %s", r.status, r.raw)
	}
}

// LUMI-101: enabling the overview creates Projetos/Visão geral.md with
// scope: all, once; an existing overview or a taken path is left alone.
func TestEnsureOverview_CreatesTheNoteOnce(t *testing.T) {
	f := newV2Fixture(t)
	ctx := context.Background()
	if err := f.svc.EnsureOverview(ctx, f.vault.ID, f.user); err != nil {
		t.Fatal(err)
	}
	n, err := f.svc.notes.GetByPath(ctx, f.vault.ID, "Projetos/Visão geral.md")
	if err != nil {
		t.Fatalf("overview note not created: %v", err)
	}
	front, _ := f.disk(n)
	if front["lumi"] != "project" || front["scope"] != "all" || front["title"] != "Visão geral" {
		t.Fatalf("overview frontmatter: %v", front)
	}
	before, _ := f.svc.listAllNotes(ctx, f.vault.ID)
	if err := f.svc.EnsureOverview(ctx, f.vault.ID, f.user); err != nil {
		t.Fatal(err)
	}
	if after, _ := f.svc.listAllNotes(ctx, f.vault.ID); len(after) != len(before) {
		t.Fatalf("second call created a note: %d -> %d", len(before), len(after))
	}
	// another overview (any name) counts
	g := newV2Fixture(t)
	g.put("Projetos/Tudo.md", "# Tudo\n", map[string]any{"lumi": "project", "title": "Tudo", "scope": "all"}, "")
	if err := g.svc.EnsureOverview(ctx, g.vault.ID, g.user); err != nil {
		t.Fatal(err)
	}
	if _, err := g.svc.notes.GetByPath(ctx, g.vault.ID, "Projetos/Visão geral.md"); err == nil {
		t.Fatal("created a second overview")
	}
	// the overview is visible to project.list as the overview
	if r := f.run("o1", op("project.list", "", map[string]any{})); r.status != 200 || !strings.Contains(string(r.raw), `"overview":true`) {
		t.Fatalf("project.list: %d %s", r.status, r.raw)
	}
}
