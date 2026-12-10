package notes

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// ---- test doubles ------------------------------------------------------------

type memComments struct {
	mu    sync.Mutex
	rows  map[string]domain.CommentLedgerRow // vault|note|id
	users map[string]uuid.UUID               // username → id (members)
}

func newMemComments() *memComments {
	return &memComments{rows: map[string]domain.CommentLedgerRow{}, users: map[string]uuid.UUID{}}
}

func ck(v uuid.UUID, n, c string) string { return v.String() + "|" + n + "|" + c }

func (m *memComments) CommentLedger(_ context.Context, v uuid.UUID, note string) ([]domain.CommentLedgerRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.CommentLedgerRow
	for _, r := range m.rows {
		if r.VaultID == v && r.NoteID == note {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *memComments) PutComment(_ context.Context, c domain.CommentLedgerRow) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rows[ck(c.VaultID, c.NoteID, c.CommentID)] = c
	return nil
}

func (m *memComments) EditComment(_ context.Context, v uuid.UUID, note, id, header string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.rows[ck(v, note, id)]
	if ok {
		r.HeaderSHA256, r.EditedAt = header, &at
		m.rows[ck(v, note, id)] = r
	}
	return nil
}

func (m *memComments) UserComments(_ context.Context, u uuid.UUID) ([]domain.CommentLedgerRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.CommentLedgerRow
	for _, r := range m.rows {
		if r.UserID != nil && *r.UserID == u {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *memComments) VaultPseudonyms(_ context.Context, v uuid.UUID) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, r := range m.rows {
		if r.VaultID == v && r.Pseudonym != "" {
			out = append(out, r.Pseudonym)
		}
	}
	return out, nil
}

func (m *memComments) PseudonymiseComment(_ context.Context, v uuid.UUID, note, id, p, header string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.rows[ck(v, note, id)]
	if ok {
		r.UserID, r.Pseudonym = nil, p
		if header != "" {
			r.HeaderSHA256 = header
		}
		m.rows[ck(v, note, id)] = r
	}
	return nil
}

func (m *memComments) DetachCommentAuthor(_ context.Context, u uuid.UUID) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := int64(0)
	for k, r := range m.rows {
		if r.UserID != nil && *r.UserID == u {
			r.UserID = nil
			m.rows[k] = r
			n++
		}
	}
	return n, nil
}

func (m *memComments) MemberIDsByUsername(_ context.Context, _ uuid.UUID, names []string) ([]uuid.UUID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []uuid.UUID
	for _, n := range names {
		if id, ok := m.users[n]; ok {
			out = append(out, id)
		}
	}
	return out, nil
}

type memCommentFeed struct {
	mu     sync.Mutex
	events []map[string]any
}

func (f *memCommentFeed) CommentAdded(_ uuid.UUID, data any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, _ := json.Marshal(data)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	f.events = append(f.events, m)
}

// flowRegistry is the §2.1 example registry.
func flowRegistry() []domain.IssueStatus {
	st := func(n int) *int { return &n }
	to := func(ids ...string) *[]string { return &ids }
	return []domain.IssueStatus{
		{ID: "backlog", Name: "Backlog", Category: "backlog", Default: true, Step: st(0)},
		{ID: "todo", Name: "A fazer", Category: "todo", Step: st(1)},
		{ID: "doing", Name: "Fazendo", Category: "active", Step: st(2), To: to("review")},
		{ID: "review", Name: "Revisão", Category: "active", Step: st(3), To: to("done", "rejected")},
		{ID: "rejected", Name: "Reprovado", Category: "active", Step: st(3), To: to("doing")},
		{ID: "done", Name: "Feito", Category: "done", Step: st(4)},
		{ID: "canceled", Name: "Cancelado", Category: "canceled"},
	}
}

func (f *v2Fixture) withSettings(mut func(b *domain.BookSettings)) {
	b, _ := f.settings.BookSettings(context.Background(), f.vault.ID)
	mut(&b)
	f.settings.put(f.vault.ID, b)
}

func (f *opsFixture) notePath(p string) domain.Note {
	f.t.Helper()
	n, err := f.svc.resolveOpNote(context.Background(), f.vault.ID, p)
	if err != nil {
		f.t.Fatalf("note %s: %v", p, err)
	}
	return n
}

// ---- vectors -----------------------------------------------------------------

// The quadro issue vectors (ops/vectors/quadro-issues.json: the trail,
// the 30 s correction, block and cancel) run through the executor like the
// projects2 vectors.
func TestQuadro_IssueVectorsThroughExecutor(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "specops", "testdata", "vectors", "quadro-issues.json"))
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Vectors []p2Case `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Vectors) < 5 {
		t.Fatalf("%d vectors", len(d.Vectors))
	}
	for _, c := range d.Vectors {
		c := c
		t.Run(c.Name, func(t *testing.T) { runP2(t, nil, c) })
	}
}

// ---- flow policy and trail ---------------------------------------------------

func TestQuadro_BlockRefusesOutOfFlowWithReason(t *testing.T) {
	f := newV2Fixture(t)
	f.withSettings(func(b *domain.BookSettings) {
		b.IssueStatuses = flowRegistry()
		b.Issues.FlowPolicy = "block"
	})
	is := f.create("c1", map[string]any{"title": "A", "projects": []string{"Web"}})
	r := f.run("m1", op("issue.move", "", map[string]any{"issue": is.Key, "status": "done"}))
	if r.status != 422 || r.body.Error == nil || r.body.Error.Code != ops.ErrInvalidArgs || r.body.Error.Details["reason"] != "out_of_flow" {
		t.Fatalf("block: %d %s", r.status, r.raw)
	}
	// in flow passes and writes the trail with the status
	if r := f.run("m2", op("issue.move", "", map[string]any{"issue": is.Key, "status": "todo"})); r.status != 200 {
		t.Fatalf("in flow: %d %s", r.status, r.raw)
	}
	front, _ := f.disk(f.notePath(is.Path))
	tr, ok := front["trail"].(map[string]any)
	if front["status"] != "todo" || !ok || tr["path"] != "backlog todo" || tr["at"] == nil {
		t.Fatalf("frontmatter %v", front)
	}
	// cancel is never policed (§4.1)
	if r := f.run("m3", op("issue.set", "", map[string]any{"issue": is.Key, "field": "status", "value": "canceled"})); r.status != 200 {
		t.Fatalf("cancel: %d %s", r.status, r.raw)
	}
}

func TestQuadro_TrailOffWritesNone(t *testing.T) {
	f := newV2Fixture(t)
	off := false
	f.withSettings(func(b *domain.BookSettings) { b.Issues.Trail = &off })
	is := f.create("c1", map[string]any{"title": "A", "projects": []string{"Web"}})
	if r := f.run("m1", op("issue.move", "", map[string]any{"issue": is.Key, "status": "doing"})); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	if front, _ := f.disk(f.notePath(is.Path)); front["trail"] != nil || front["status"] != "doing" {
		t.Fatalf("trail written with issues.trail false: %v", front)
	}
}

// ---- follow ------------------------------------------------------------------

// A task gesture on an issue carries the follow step: one request, one
// changeset; reverting it restores the task and the status.
func TestQuadro_FollowStepIsOneChangeset(t *testing.T) {
	f := newV2Fixture(t)
	f.withSettings(func(b *domain.BookSettings) { b.IssueStatuses = flowRegistry() })
	is := f.create("c1", map[string]any{"title": "A", "projects": []string{"Web"}})
	n := f.notePath(is.Path)
	f.setText(n.ID, "# LUMI-7\n\n- [ ] a\n- [ ] b\n")
	r := f.run("t1", op("task.toggle", n.ID, map[string]any{"task": map[string]any{"h": "587a3d25", "n": 0}}))
	if r.status != 200 || r.body.ChangesetID == "" {
		t.Fatalf("toggle: %d %s", r.status, r.raw)
	}
	res, _ := r.body.Results[0].Result.(map[string]any)
	fl, _ := res["follow"].(map[string]any)
	if fl["to"] != "doing" || fl["trigger"] != "started" {
		t.Fatalf("follow %v", res)
	}
	front, _ := f.disk(n)
	if front["status"] != "doing" || front["trail"] == nil {
		t.Fatalf("status %v", front)
	}
	if rv := f.revert(r.body.ChangesetID); rv.status != 200 {
		t.Fatalf("revert: %d %s", rv.status, rv.raw)
	}
	front, _ = f.disk(n)
	if front["status"] != "backlog" || front["trail"] != nil || f.text(n.ID) != "# LUMI-7\n\n- [ ] a\n- [ ] b\n" {
		t.Fatalf("after revert: %v %q", front, f.text(n.ID))
	}
	// follow: false → the task only
	r = f.run("t2", op("task.toggle", n.ID, map[string]any{"task": map[string]any{"h": "587a3d25", "n": 0}, "follow": false}))
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	if front, _ = f.disk(n); front["status"] != "backlog" {
		t.Fatalf("follow:false moved the issue: %v", front)
	}
}

func TestQuadro_FollowProjectOverride(t *testing.T) {
	f := newV2Fixture(t)
	f.withSettings(func(b *domain.BookSettings) { b.IssueStatuses = flowRegistry() })
	web := f.notePath("Projetos/Web.md")
	f.setFront("Projetos/Web.md", map[string]any{"rules": map[string]any{"follow": map[string]any{"started": "todo"}}})
	_ = web
	is := f.create("c1", map[string]any{"title": "A", "projects": []string{"Web"}})
	n := f.notePath(is.Path)
	f.setText(n.ID, "# LUMI-7\n\n- [ ] a\n- [ ] b\n")
	r := f.run("t1", op("task.toggle", n.ID, map[string]any{"task": map[string]any{"h": "587a3d25", "n": 0}}))
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	if front, _ := f.disk(n); front["status"] != "todo" {
		t.Fatalf("project override not applied: %v", front)
	}
}

func TestQuadro_MergeProjectFollow(t *testing.T) {
	reg := ops.DefaultIssueStatuses()
	book := ops.DefaultFollowRule()
	if r := mergeProjectFollow(book, false, reg); !r.Off {
		t.Fatal("false is off")
	}
	r := mergeProjectFollow(book, map[string]any{"all_done": "review", "started": nil}, reg)
	if r.Started != nil || r.AllDone == nil || *r.AllDone != "review" {
		t.Fatalf("merge %+v", r)
	}
	// unknown ids and a done `started` are ignored
	r = mergeProjectFollow(book, map[string]any{"all_done": "nope", "started": "done"}, reg)
	if *r.AllDone != "done" || *r.Started != "doing" {
		t.Fatalf("invalid keys applied %+v", r)
	}
}

// ---- comments ----------------------------------------------------------------

type commentsFixture struct {
	*opsFixture
	store *memComments
	feed  *memCommentFeed
	note  domain.Note
	bob   uuid.UUID
}

func newCommentsFixture(t *testing.T) *commentsFixture {
	f := newOpsFixture(t)
	f.svc.SetBookSettings(staticSettings{})
	cf := &commentsFixture{opsFixture: f, store: newMemComments(), feed: &memCommentFeed{}, bob: uuid.New()}
	f.svc.SetComments(cf.store, cf.feed)
	cf.store.users["bob"] = cf.bob
	cf.store.users["vinizap"] = f.user
	cf.note = f.note("nota", "markdown", "# Nota\n\nTexto.\n")
	return cf
}

func (cf *commentsFixture) as(user uuid.UUID, name string, calls ...any) httpResp {
	cf.t.Helper()
	return cf.do("POST", "/api/vaults/"+cf.vault.ID.String()+"/ops", map[string]any{"ops": calls},
		map[string]string{"X-Test-User": user.String(), "X-Test-Username": name})
}

func TestQuadro_CommentAddLedgerFeedVerified(t *testing.T) {
	cf := newCommentsFixture(t)
	r := cf.ops(map[string]any{"ops": []any{op("comment.add", cf.note.ID, map[string]any{"body": "Olá @bob e @ninguem"})}})
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	text := cf.text(cf.note.ID)
	if !strings.Contains(text, "## Comentários\n\n> [!comment] @vinizap · ") || !strings.HasSuffix(text, " ^c1\n> Olá @bob e @ninguem\n") {
		t.Fatalf("text %q", text)
	}
	rows, _ := cf.store.CommentLedger(context.Background(), cf.vault.ID, cf.note.ID)
	if len(rows) != 1 || rows[0].UserID == nil || *rows[0].UserID != cf.user || rows[0].Origin != "op:tui" {
		t.Fatalf("ledger %+v", rows)
	}
	if len(cf.feed.events) != 1 {
		t.Fatalf("feed %v", cf.feed.events)
	}
	ev := cf.feed.events[0]
	ments, _ := ev["mentions"].([]any)
	if ev["comment_id"] != "c1" || ev["note_id"] != cf.note.ID || len(ments) != 1 || ments[0] != cf.bob.String() {
		t.Fatalf("event %v", ev)
	}
	raw, _ := json.Marshal(ev)
	if strings.Contains(string(raw), "Olá") {
		t.Fatal("the feed event carries comment text")
	}
	// verified while the header matches; a hand-altered header is not
	list := func() map[string]any {
		r := cf.ops(map[string]any{"ops": []any{op("comment.list", cf.note.ID, map[string]any{})}})
		res, _ := r.body.Results[0].Result.(map[string]any)
		th := res["threads"].([]any)[0].(map[string]any)
		return th["root"].(map[string]any)
	}
	if root := list(); root["verified"] != true {
		t.Fatalf("not verified %v", root)
	}
	cf.setText(cf.note.ID, strings.Replace(cf.text(cf.note.ID), "@vinizap", "@bob", 1))
	if root := list(); root["verified"] != false {
		t.Fatalf("a forged header verified %v", root)
	}
}

func TestQuadro_CommenterRole(t *testing.T) {
	cf := newCommentsFixture(t)
	cf.res.set(cf.bob, domain.Role{Name: "Commenter", Capabilities: domain.SeedRoles()["Commenter"]})
	if r := cf.as(cf.bob, "bob", op("comment.add", cf.note.ID, map[string]any{"body": "oi"})); r.status != 200 {
		t.Fatalf("commenter add: %d %s", r.status, r.raw)
	}
	if !strings.Contains(cf.text(cf.note.ID), "@bob · ") {
		t.Fatalf("author %q", cf.text(cf.note.ID))
	}
	// a Commenter undoes their own comment (a comment-only changeset)
	r0 := cf.as(cf.bob, "bob", op("comment.add", cf.note.ID, map[string]any{"body": "desfazer"}))
	if r0.status != 200 {
		t.Fatal(r0.raw)
	}
	if rv := cf.do("POST", "/api/changesets/"+r0.body.ChangesetID+"/revert", nil, map[string]string{"X-Test-User": cf.bob.String()}); rv.status != 200 || strings.Contains(cf.text(cf.note.ID), "desfazer") {
		t.Fatalf("commenter undo: %d %s", rv.status, rv.raw)
	}
	// a Commenter never edits text
	if r := cf.as(cf.bob, "bob", op("note.append", cf.note.ID, map[string]any{"text": "x"})); r.status != 403 {
		t.Fatalf("commenter append: %d %s", r.status, r.raw)
	}
	// the author edits their own comment
	if r := cf.as(cf.bob, "bob", op("comment.edit", cf.note.ID, map[string]any{"id": "c1", "body": "oi!"})); r.status != 200 {
		t.Fatalf("author edit: %d %s", r.status, r.raw)
	}
	// someone else's comment: not the author and no note.edit
	if r := cf.ops(map[string]any{"ops": []any{op("comment.add", cf.note.ID, map[string]any{"body": "do editor"})}}); r.status != 200 {
		t.Fatal(r.status)
	}
	r := cf.as(cf.bob, "bob", op("comment.edit", cf.note.ID, map[string]any{"id": "c2", "body": "x"}))
	if r.status != 403 || r.body.Error.Details["reason"] != "not_author" {
		t.Fatalf("non-author edit: %d %s", r.status, r.raw)
	}
	if r := cf.as(cf.bob, "bob", op("comment.delete", cf.note.ID, map[string]any{"id": "c2"})); r.status != 403 {
		t.Fatalf("non-author delete: %d %s", r.status, r.raw)
	}
	// a resolve is anyone's with note.comment
	if r := cf.as(cf.bob, "bob", op("comment.resolve", cf.note.ID, map[string]any{"id": "c2"})); r.status != 200 {
		t.Fatalf("resolve: %d %s", r.status, r.raw)
	}
	// an Editor (note.edit) deletes another's comment
	if r := cf.ops(map[string]any{"ops": []any{op("comment.delete", cf.note.ID, map[string]any{"id": "c1"})}}); r.status != 200 {
		t.Fatalf("editor delete: %d %s", r.status, r.raw)
	}
	// a comment without a ledger row (hand typed) needs note.edit
	cf.setText(cf.note.ID, cf.text(cf.note.ID)+"\n> [!comment] @bob · 2026-12-08 10:00 ^c9\n> forjado\n")
	if r := cf.as(cf.bob, "bob", op("comment.edit", cf.note.ID, map[string]any{"id": "c9", "body": "x"})); r.status != 403 {
		t.Fatalf("unledgered edit: %d %s", r.status, r.raw)
	}
}

func TestQuadro_CommentAuthorNeverFromArgs(t *testing.T) {
	cf := newCommentsFixture(t)
	r := cf.ops(map[string]any{"ops": []any{op("comment.add", cf.note.ID, map[string]any{"body": "x", "author": "bob"})}})
	if r.status != 422 {
		t.Fatalf("author arg: %d %s", r.status, r.raw)
	}
}

func TestQuadro_CommentProjectionGuard(t *testing.T) {
	before := "# Nota\n\nTexto.\n"
	added := before + "\n## Comentários\n\n> [!comment] @ana · 2026-12-08 10:00 ^c1\n> oi\n"
	if commentProjection(before, "Comentários") != commentProjection(added, "Comentários") {
		t.Fatal("adding a comment changed the projection")
	}
	if commentProjection(added, "Comentários") == commentProjection(strings.Replace(added, "Texto.", "Outro.", 1), "Comentários") {
		t.Fatal("a body change kept the projection")
	}
	// a malformed callout is content: removing it is not a comment edit
	mal := before + "\n> [!comment] sem cabeçalho\n> x\n"
	if commentProjection(mal, "Comentários") == commentProjection(before, "Comentários") {
		t.Fatal("a malformed callout was treated as a comment")
	}
}

func TestQuadro_PseudonymiseComments(t *testing.T) {
	cf := newCommentsFixture(t)
	cf.res.set(cf.bob, domain.Role{Name: "Commenter", Capabilities: domain.SeedRoles()["Commenter"]})
	if r := cf.as(cf.bob, "bob", op("comment.add", cf.note.ID, map[string]any{"body": "do bob"})); r.status != 200 {
		t.Fatal(r.raw)
	}
	if r := cf.ops(map[string]any{"ops": []any{op("comment.reply", cf.note.ID, map[string]any{"re": "c1", "body": "@bob ok"})}}); r.status != 200 {
		t.Fatal(r.raw)
	}
	if err := cf.svc.PseudonymiseComments(context.Background(), cf.bob); err != nil {
		t.Fatal(err)
	}
	text := cf.text(cf.note.ID)
	if strings.Contains(text, "[!comment] @bob") || !strings.Contains(text, "[!comment] @ex-membro-") || !strings.Contains(text, "> @bob ok") {
		t.Fatalf("text %q", text)
	}
	rows, _ := cf.store.CommentLedger(context.Background(), cf.vault.ID, cf.note.ID)
	for _, r := range rows {
		if r.CommentID == "c1" && (r.UserID != nil || !strings.HasPrefix(r.Pseudonym, "ex-membro-")) {
			t.Fatalf("row %+v", r)
		}
	}
	// still verified under the pseudonym
	r := cf.ops(map[string]any{"ops": []any{op("comment.list", cf.note.ID, map[string]any{})}})
	res, _ := r.body.Results[0].Result.(map[string]any)
	root := res["threads"].([]any)[0].(map[string]any)["root"].(map[string]any)
	if root["verified"] != true || !strings.HasPrefix(root["author"].(string), "ex-membro-") {
		t.Fatalf("root %v", root)
	}
}

func TestQuadro_MentionNames(t *testing.T) {
	got := mentionNames("oi @ana, @bob. e-mail a@b.com @ana @eu", "eu")
	if strings.Join(got, ",") != "ana,bob" {
		t.Fatalf("%v", got)
	}
}

// ---- agents ------------------------------------------------------------------

func TestQuadro_AgentTrailIsProtected(t *testing.T) {
	if !protectedMetaKeys["trail"] {
		t.Fatal("trail must be agent-protected")
	}
	if !domain.AgentCeiling([]string{domain.AIScopeWrite}, domain.AIPolicyAllowed).Has(domain.CapNoteComment) {
		t.Fatal("the write scope maps note.comment")
	}
}

// ---- issue index -------------------------------------------------------------

func TestQuadro_IssueListTaskCounts(t *testing.T) {
	f := newV2Fixture(t)
	is := f.create("c1", map[string]any{"title": "A", "projects": []string{"Web"}})
	n := f.notePath(is.Path)
	body := "# A\n\n- [x] feito\n- [/] fazendo\n- [ ] atrasada 📅 2020-01-01\n- [-] cancelada\n  - [ ] aninhada\n"
	f.setText(n.ID, body)
	// the disk mirror carries the body the index scans
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, d := f.disk(n); strings.Contains(d, "aninhada") || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	r := f.run("l1", op("issue.list", "", map[string]any{}))
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	res, _ := r.body.Results[0].Result.(map[string]any)
	rows, _ := res["rows"].([]any)
	if len(rows) != 1 {
		t.Fatalf("rows %v", rows)
	}
	tk, _ := rows[0].(map[string]any)["tasks"].(map[string]any)
	if tk["done"] != 1.0 || tk["doing"] != 1.0 || tk["todo"] != 2.0 || tk["canceled"] != 1.0 || tk["late"] != 1.0 {
		t.Fatalf("tasks %v", tk)
	}
	// a registry change recounts ([/] becomes a done type)
	f.withSettings(func(b *domain.BookSettings) {
		b.TaskStatuses = []domain.TaskStatus{
			{Symbol: " ", Name: "A fazer", Type: "TODO", Next: "x"},
			{Symbol: "x", Name: "Feito", Type: "DONE", Next: " "},
			{Symbol: "/", Name: "Feito também", Type: "DONE", Next: " "},
			{Symbol: "-", Name: "Cancelado", Type: "CANCELLED", Next: " "},
		}
	})
	r = f.run("l2", op("issue.list", "", map[string]any{}))
	res, _ = r.body.Results[0].Result.(map[string]any)
	tk, _ = res["rows"].([]any)[0].(map[string]any)["tasks"].(map[string]any)
	if tk["done"] != 2.0 || tk["doing"] != 0.0 {
		t.Fatalf("not recounted: %v", tk)
	}
}

func TestQuadro_TaskProgressRead(t *testing.T) {
	f := newOpsFixture(t)
	n := f.note("p", "markdown", "- [x] a\n- [ ] b 📅 2020-01-01\n")
	r := f.ops(map[string]any{"ops": []any{op("task.progress", n.ID, map[string]any{})}})
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	res, _ := r.body.Results[0].Result.(map[string]any)
	if res["done"] != 1.0 || res["total"] != 2.0 || res["late"] != 1.0 {
		t.Fatalf("%v", res)
	}
}

func TestQuadro_AgentComments(t *testing.T) {
	f := newAgentOpsFixture(t, domain.AIPolicyAllowed)
	store := newMemComments()
	f.svc.SetComments(store, &memCommentFeed{})
	f.svc.SetUsernameLookup(func(context.Context, uuid.UUID) (string, error) { return "vinizap", nil })
	m := f.note("Inbox", "markdown", "# Hoje\n")
	r := f.agentOps("write", "r1", map[string]any{"ops": []any{op("comment.add", m.ID, map[string]any{"body": "do agente"})}})
	if r.status != 200 {
		t.Fatalf("agent add: %d %s", r.status, r.raw)
	}
	if !strings.Contains(f.text(m.ID), "[!comment] @vinizap (agente) · ") {
		t.Fatalf("agent marker: %q", f.text(m.ID))
	}
	rows, _ := store.CommentLedger(context.Background(), f.vault.ID, m.ID)
	if len(rows) != 1 || rows[0].Origin != "ai:mcp" {
		t.Fatalf("ledger %+v", rows)
	}
	// comment.delete is destructive: always a person's confirmation
	r = f.agentOps("destr", "r1", map[string]any{"ops": []any{op("comment.delete", m.ID, map[string]any{"id": "c1"})}})
	if r.status != 409 || errCode(r) != "needs_confirmation" {
		t.Fatalf("agent delete: %d %s", r.status, r.raw)
	}
	// trail is op-owned
	r = f.agentOps("write", "r1", map[string]any{"ops": []any{op("note.meta.set", m.ID, map[string]any{"set": map[string]any{"trail": map[string]any{"path": "a b"}}})}})
	if r.status != 403 || errCode(r) != "agent_forbidden" {
		t.Fatalf("agent trail: %d %s", r.status, r.raw)
	}
}

// The edit-range guard refuses a comment op whose plan touches anything
// but comment callouts (defence in depth against a planner bug).
func TestQuadro_CommentGuardRefusesOutsideEdits(t *testing.T) {
	f := newOpsFixture(t)
	rs := f.svc.newRunState(context.Background(), f.vault.ID, OpsCaller{UserID: f.user, Origin: "op:tui"}, OpsRequest{}, 1)
	reg, _ := f.svc.ops.reg.Op("comment.add")
	c := checkedOp{call: OpCall{Op: "comment.add"}, reg: reg}
	before := "# Nota\n\nTexto.\n"
	ok := before + "\n## Comentários\n\n> [!comment] @ana · 2026-12-08 10:00 ^c1\n> oi\n"
	if oe := rs.commentPost(c, before, ok, &ops.Output{Result: map[string]any{"id": "c1"}}, &groupPlan{}); oe != nil {
		t.Fatalf("a comment insert refused: %+v", oe)
	}
	bad := strings.Replace(ok, "Texto.", "Texto alterado.", 1)
	if oe := rs.commentPost(c, before, bad, &ops.Output{Result: map[string]any{"id": "c1"}}, &groupPlan{}); oe == nil || oe.Code != codeForbidden {
		t.Fatalf("an outside edit passed: %+v", oe)
	}
	if oe := rs.commentPost(c, before, ok, &ops.Output{Meta: &ops.MetaPatch{Set: map[string]any{"x": 1}}}, &groupPlan{}); oe == nil {
		t.Fatal("a meta patch from a comment op passed")
	}
}

// A project whose rules object is invalid is ignored whole, as the
// planners read it (NormalizeProjectRules): the book rule applies.
func TestQuadro_FollowInvalidProjectRulesIgnored(t *testing.T) {
	f := newV2Fixture(t)
	f.withSettings(func(b *domain.BookSettings) { b.IssueStatuses = flowRegistry() })
	f.setFront("Projetos/Web.md", map[string]any{"rules": map[string]any{"follow": map[string]any{"started": "todo"}, "bogus": 1}})
	is := f.create("c1", map[string]any{"title": "A", "projects": []string{"Web"}})
	n := f.notePath(is.Path)
	f.setText(n.ID, "# LUMI-7\n\n- [ ] a\n- [ ] b\n")
	if r := f.run("t1", op("task.toggle", n.ID, map[string]any{"task": map[string]any{"h": "587a3d25", "n": 0}})); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	if front, _ := f.disk(n); front["status"] != "doing" {
		t.Fatalf("invalid project rules applied: %v", front)
	}
}

// links.convert {part: frontmatter} through the executor: a request-level
// dry_run reaches the planner (result.changes) and writes nothing; the
// real run rewrites the legacy reference to the canonical path.
func TestLinksConvertFrontmatter_DryRun(t *testing.T) {
	f := newV2Fixture(t)
	is := f.create("c1", map[string]any{"title": "A", "projects": []string{"Projetos/Web.md"}})
	n := f.setFront(is.Path, map[string]any{"projects": []any{"[[Web]]", "Nada"}})
	conv := op("links.convert", "", map[string]any{"scope": "book", "part": "frontmatter"})
	r := f.ops(map[string]any{"dry_run": true, "ops": []any{conv}})
	if r.status != 200 {
		t.Fatalf("dry run: %d %s", r.status, r.raw)
	}
	var res struct {
		Converted int `json:"converted"`
		Changes   []struct{ Note, Key, From, To string }
		Skipped   []struct{ Note, Key, Text, Reason string }
	}
	reJSON(r.body.Results[0].Result, &res)
	if res.Converted != 1 || len(res.Changes) != 1 || res.Changes[0].From != "[[Web]]" || res.Changes[0].To != "Projetos/Web.md" ||
		len(res.Skipped) != 1 || res.Skipped[0].Reason != "missing" {
		t.Fatalf("dry-run result: %s", r.raw)
	}
	if front, _ := f.disk(n); fmt.Sprint(front["projects"]) != "[[[Web]] Nada]" {
		t.Fatalf("dry run wrote: %v", front["projects"])
	}
	// an op-level dry_run alone is refused: it would still write
	if r := f.ops(map[string]any{"ops": []any{op("links.convert", "", map[string]any{"scope": "book", "part": "frontmatter", "dry_run": true})}}); r.status != 422 {
		t.Fatalf("op-level dry_run: %d %s", r.status, r.raw)
	}
	r = f.run("k1", conv)
	if r.status != 200 {
		t.Fatalf("convert: %d %s", r.status, r.raw)
	}
	reJSON(r.body.Results[0].Result, &res)
	if front, _ := f.disk(n); fmt.Sprint(front["projects"]) != "[Projetos/Web.md Nada]" {
		t.Fatalf("converted: %v %s", front["projects"], r.raw)
	}
}
