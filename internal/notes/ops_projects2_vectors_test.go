package notes

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// memSettings is an in-memory book settings store that also takes the
// executor's writes (issues.seq, projects.model).
type memSettings struct {
	mu sync.Mutex
	m  map[uuid.UUID]domain.BookSettings
}

func newMemSettings() *memSettings { return &memSettings{m: map[uuid.UUID]domain.BookSettings{}} }

func (s *memSettings) BookSettings(_ context.Context, id uuid.UUID) (domain.BookSettings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[id], nil
}

func (s *memSettings) put(id uuid.UUID, b domain.BookSettings) {
	s.mu.Lock()
	s.m[id] = b
	s.mu.Unlock()
}

func (s *memSettings) RaiseIssueSeq(_ context.Context, id uuid.UUID, n int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.m[id]
	iss := domain.IssuesSettings{}
	if b.Issues != nil {
		iss = *b.Issues
	}
	if iss.Seq < n {
		iss.Seq = n
	}
	b.Issues = &iss
	s.m[id] = b
	return nil
}

func (s *memSettings) SetProjectsModel(_ context.Context, id uuid.UUID, model int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.m[id]
	p := domain.ProjectsSettings{}
	if b.Projects != nil {
		p = *b.Projects
	}
	p.Model = model
	if model != 2 {
		p.Model = 0
	}
	b.Projects = &p
	s.m[id] = b
	return nil
}

// bookSettingsOf turns a vector's ctx into the book settings the executor
// reads (projects, registries).
func bookSettingsOf(ctx ops.Ctx) domain.BookSettings {
	var bs domain.BookSettings
	if p := ctx.Projects; p != nil {
		if p.Model != 0 || p.Overview || p.Folders != nil {
			ps := &domain.ProjectsSettings{Model: p.Model, Overview: p.Overview}
			if p.Folders != nil {
				f := domain.ProjectFolders(*p.Folders)
				ps.Folders = &f
			}
			bs.Projects = ps
		}
		if p.Prefix != "" || p.Seq != 0 {
			bs.Issues = &domain.IssuesSettings{Prefix: p.Prefix, Seq: p.Seq}
		}
	}
	bs.Timezone = ctx.TZ
	for _, s := range ctx.IssueStatuses {
		bs.IssueStatuses = append(bs.IssueStatuses, domain.IssueStatus(s))
	}
	for _, t := range ctx.IssueTypes {
		bs.IssueTypes = append(bs.IssueTypes, domain.IssueType(t))
	}
	return bs
}

// put creates a note at a path with its frontmatter and CRDT text, the way
// the executor's own create step does.
func (f *opsFixture) put(path, text string, meta map[string]any, kind string) domain.Note {
	f.t.Helper()
	set := map[string]any{}
	for k, v := range meta {
		set[k] = v
	}
	if kind == "board" {
		set["kanban-plugin"] = "board"
	}
	caller := OpsCaller{UserID: f.user, Origin: "op:tui"}
	n, err := f.svc.createForOp(context.Background(), f.vault.ID, path, "markdown", &ops.MetaPatch{Set: set}, caller)
	if err != nil {
		f.t.Fatalf("put %s: %v", path, err)
	}
	if text != "" {
		f.setText(n.ID, text)
	}
	return n
}

// p2Case is a case of vectors/projects2 ops.json and migrate.json.
type p2Case struct {
	Name   string                `json:"name"`
	Op     string                `json:"op"`
	Ctx    *ops.Ctx              `json:"ctx"`
	Args   json.RawMessage       `json:"args"`
	Base   string                `json:"base"`
	Notes  map[string]ops.NoteIn `json:"notes"`
	Remove []string              `json:"remove"`
	Paths  []string              `json:"paths"`
	Expect struct {
		Error  *struct{ Code string } `json:"error"`
		Steps  []ops.Step             `json:"steps"`
		Result any                    `json:"result"`
		Absent []string               `json:"absent"`
	} `json:"expect"`
}

func loadP2(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "specops", "testdata", "projects2", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// p2Book is the book a case plans against: the fixture (unless the case
// starts empty), then its own notes, minus the removed ones.
func p2Book(base map[string]ops.NoteIn, c p2Case) map[string]ops.NoteIn {
	book := map[string]ops.NoteIn{}
	if c.Base == "fixture" {
		for p, n := range base {
			book[p] = n
		}
	}
	for p, n := range c.Notes {
		book[p] = n
	}
	for _, p := range c.Remove {
		delete(book, p)
	}
	return book
}

// reCardID is a card block id: the executor seeds them from its own
// idempotency seed, so a vector's ids are masked on both sides.
var reCardID = regexp.MustCompile(`\^[a-z0-9]{6}\b`)

func maskIDs(es []ops.WireEdit) []ops.WireEdit {
	out := make([]ops.WireEdit, len(es))
	for i, e := range es {
		e.Insert = reCardID.ReplaceAllString(e.Insert, "^ID")
		out[i] = e
	}
	return out
}

func stepEq(got StepResult, want ops.Step, withClock bool) bool {
	norm := func(e *[]ops.WireEdit) []ops.WireEdit {
		if e == nil {
			return []ops.WireEdit{}
		}
		return maskIDs(*e)
	}
	wantKind := want.Kind
	if wantKind == "" {
		wantKind = "markdown"
	}
	gotKind := got.Kind
	if gotKind == "" {
		gotKind = "markdown"
	}
	wantEdits, wantInv := maskIDs(want.Edits), maskIDs(want.Inverse)
	if !withClock {
		// the executor always has a clock, so every status write records
		// the trail (SPEC-QUADRO-VIVO §5.2); a vector without ctx.now pins none
		got.Meta, got.MetaInverse = withoutMetaKey(got.Meta, "trail"), withoutMetaKey(got.MetaInverse, "trail")
	}
	if !withClock && got.Meta != nil && got.Create {
		// the executor always stamps created_at (its clock is the server's);
		// a vector without ctx.now does not pin it
		set := map[string]any{}
		for k, v := range got.Meta.Set {
			if k != "created_at" {
				set[k] = v
			}
		}
		m := *got.Meta
		m.Set = set
		got.Meta = &m
	}
	return got.Note == want.Note && got.Create == want.Create && got.MoveTo == want.MoveTo && gotKind == wantKind &&
		jsonEq(norm(got.Edits), wantEdits) && jsonEq(norm(got.Inverse), wantInv) &&
		jsonEq(got.Meta, want.Meta) && jsonEq(got.MetaInverse, want.MetaInverse)
}

// runP2 plans one case through the whole executor (HTTP, index, locks,
// planner) as a dry run and compares steps and result with the vector.
func runP2(t *testing.T, base map[string]ops.NoteIn, c p2Case) *opsFixture {
	t.Helper()
	ctx := ops.Ctx{}
	if c.Ctx != nil {
		ctx = *c.Ctx
	}
	if c.Name == "unsupported_model/sprint.plan" {
		t.Skip("the vector's args (cards: []) fail the registry schema before the planner answers")
	}
	if c.Op == "issue.list" && strings.Contains(c.Name, "since") {
		t.Skip("the planner refuses since; the executor serves it (TestIssueListSince*)")
	}
	if ctx.Neighbors != nil || ctx.Frontmatter == ops.FrontmatterInline {
		t.Skip("a ctx the executor derives itself (neighbors) or inline frontmatter")
	}
	f := newOpsFixture(t)
	f.t = t
	f.res.set(f.user, domain.Role{Name: "Admin", Capabilities: domain.SeedRoles()["Admin"]})
	settings := newMemSettings()
	bs := bookSettingsOf(ctx)
	quadroIssueSettings(&bs, ctx)
	settings.put(f.vault.ID, bs)
	f.svc.SetBookSettings(settings)
	if ctx.Me != "" {
		f.username = ctx.Me
	}
	if ctx.Today != "" {
		day, _ := time.Parse("2006-01-02", ctx.Today)
		noon := day.Add(15 * time.Hour) // 12:00 in São Paulo
		f.svc.now = func() time.Time { return noon }
	}
	if ctx.Now != "" {
		// the executor's clock is the server's: the vector's instant
		if at, ok := ops.ParseInstant(ctx.Now, ctx.TZ); ok {
			f.svc.now = func() time.Time { return at }
		}
	}
	book := p2Book(base, c)
	paths := make([]string, 0, len(book))
	for p := range book {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		n := book[p]
		f.put(p, n.Text, n.Meta, n.Kind)
	}
	for _, p := range c.Paths {
		if _, ok := book[p]; !ok {
			f.put(p, "", nil, "")
		}
	}
	r := f.ops(map[string]any{"dry_run": true, "include_edits": true, "ops": []any{
		map[string]any{"op": c.Op, "args": json.RawMessage(c.Args)},
	}})
	if e := c.Expect.Error; e != nil {
		got := errCode(r)
		if len(r.body.Results) > 0 && r.body.Results[0].Error != nil {
			got = r.body.Results[0].Error.Code
		}
		if got != e.Code {
			t.Fatalf("want error %s, got %d %s", e.Code, r.status, r.raw)
		}
		return f
	}
	if r.status != 200 || len(r.body.Results) != 1 || !r.body.Results[0].OK {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	res := r.body.Results[0]
	if len(res.Steps) != len(c.Expect.Steps) {
		t.Fatalf("%d steps, want %d:\n%s", len(res.Steps), len(c.Expect.Steps), r.raw)
	}
	for i, st := range res.Steps {
		if !stepEq(st, c.Expect.Steps[i], ctx.Now != "") {
			got, _ := json.Marshal(st)
			want, _ := json.Marshal(c.Expect.Steps[i])
			t.Fatalf("step %d differs:\n got  %s\n want %s", i, got, want)
		}
	}
	gotRes := res.Result
	if c.Op == "issue.list" {
		// the executor adds the index's task counts (SPEC-QUADRO-VIVO §6.3)
		gotRes = withoutDeep(gotRes, "tasks")
	}
	if !jsonEq(gotRes, c.Expect.Result) {
		got, _ := json.Marshal(gotRes)
		want, _ := json.Marshal(c.Expect.Result)
		t.Fatalf("result differs:\n got  %s\n want %s", got, want)
	}
	return f
}

// The lumi-spec projects v2 vectors (ops.json) run through the executor:
// the index rows replace the planner's note map, so a pass proves the
// executor hands the planners the same book the vectors describe.
func TestProjects2_OpsVectorsThroughExecutor(t *testing.T) {
	var d struct {
		Fixture map[string]ops.NoteIn `json:"fixture"`
		Cases   []p2Case              `json:"cases"`
	}
	loadP2(t, "ops.json", &d)
	for _, c := range d.Cases {
		c := c
		t.Run(strings.ReplaceAll(c.Name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			runP2(t, d.Fixture, c)
		})
	}
}

// withoutMetaKey drops key from a meta patch (set and unset).
func withoutMetaKey(p *ops.MetaPatch, key string) *ops.MetaPatch {
	if p == nil {
		return nil
	}
	out := &ops.MetaPatch{}
	for k, v := range p.Set {
		if k != key {
			if out.Set == nil {
				out.Set = map[string]any{}
			}
			out.Set[k] = v
		}
	}
	for _, k := range p.Unset {
		if k != key {
			out.Unset = append(out.Unset, k)
		}
	}
	if out.Set == nil && out.Unset == nil {
		return nil
	}
	return out
}
