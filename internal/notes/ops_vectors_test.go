package notes

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

type vecDoc struct {
	Vectors []struct {
		Name   string          `json:"name"`
		Op     string          `json:"op"`
		Kind   string          `json:"kind"`
		Args   json.RawMessage `json:"args"`
		Ctx    *ops.Ctx        `json:"ctx"`
		Input  *string         `json:"input"`
		Expect struct {
			Edits       []ops.WireEdit `json:"edits"`
			Inverse     []ops.WireEdit `json:"inverse"`
			Output      *string        `json:"output"`
			Result      any            `json:"result"`
			Meta        *ops.MetaPatch `json:"meta"`
			MetaInverse *ops.MetaPatch `json:"meta_inverse"`
			Error       *struct {
				Code     string `json:"code"`
				HasFresh bool   `json:"has_fresh"`
			} `json:"error"`
		} `json:"expect"`
	} `json:"vectors"`
}

func jsonEq(a, b any) bool {
	norm := func(v any) any {
		raw, _ := json.Marshal(v)
		var out any
		_ = json.Unmarshal(raw, &out)
		return out
	}
	return reflect.DeepEqual(norm(a), norm(b))
}

// The lumi-spec single-note vectors run through the whole executor path:
// HTTP request, validation, planning against the note's CRDT text under
// the room lock, one yrs transaction, mirror. Vectors the executor cannot
// express are skipped: inline frontmatter (the server is external mode),
// an explicit id seed (the executor seeds from the idempotency key) and
// an explicit stamp flag (the executor derives it from `lumi: sprint`).
func TestOps_SpecVectorsThroughExecutor(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("..", "specops", "testdata", "vectors", "*.json"))
	ran, skipped := 0, 0
	for _, file := range files {
		base := filepath.Base(file)
		if base == "multi.json" || base == "concurrency.json" || base == "vector.schema.json" {
			continue
		}
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var doc vecDoc
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		f := newOpsFixture(t)
		f.svc.SetOps(f.store)                   // a fresh limiter budget per file
		f.svc.SetBookSettings(staticSettings{}) // defaults; a vector's task_statuses below
		for i, v := range doc.Vectors {
			if v.Input == nil || v.Op == "" {
				continue
			}
			ctx := ops.Ctx{}
			if v.Ctx != nil {
				ctx = *v.Ctx
			}
			// ctx.agent needs an ai:* origin (an lpk_ token): ops_quadro_test
			// covers the agent marker through the agent path
			if ctx.Frontmatter == ops.FrontmatterInline || ctx.Seed != "" || ctx.Stamp != nil || ctx.Agent {
				skipped++
				continue
			}
			kind := ctx.Kind
			if kind == "" {
				kind = "markdown"
			}
			t.Run(v.Name, func(t *testing.T) {
				f.t = t
				// ctx.task_statuses is the book's registry (book_settings)
				var bs domain.BookSettings
				for _, s := range ctx.TaskStatuses {
					bs.TaskStatuses = append(bs.TaskStatuses, domain.TaskStatus{Symbol: s.Symbol, Name: s.Name, Type: s.Type, Next: s.Next, Icon: s.Icon, Tone: s.Tone})
				}
				vectorQuadroSettings(&bs, ctx)
				f.svc.SetBookSettings(staticSettings{f.vault.ID: bs})
				// the comment author is the session's username (§10.2)
				f.username = "vinizap"
				if strings.HasPrefix(v.Op, "comment.") {
					f.username = ctx.Author
				}
				if ctx.Now != "" {
					at, ok := ops.ParseInstant(ctx.Now, bs.Zone())
					if !ok {
						t.Fatalf("ctx.now %q", ctx.Now)
					}
					f.svc.now = func() time.Time { return at }
				} else if ctx.Today != "" {
					day, _ := time.Parse("2006-01-02", ctx.Today)
					noon := day.Add(15 * time.Hour) // 12:00 in São Paulo
					f.svc.now = func() time.Time { return noon }
				} else {
					f.svc.now = time.Now
				}
				placeholder := ""
				if kind == "canvas" {
					placeholder = EmptyCanvas
				}
				n := f.note(fmt.Sprintf("v%d", i), kind, placeholder)
				if kind != "canvas" {
					front := map[string]any{"id": n.ID, "created_at": "2026-01-01T00:00:00Z"}
					if kind == "board" {
						front["kanban-plugin"] = "board"
					}
					for k, val := range ctx.Meta {
						front[k] = val
					}
					if err := f.fsm.WriteNote(f.vault.Slug, n.Path, front, []byte(*v.Input)); err != nil {
						t.Fatal(err)
					}
				}
				f.setText(n.ID, *v.Input)
				r := f.ops(map[string]any{"include_edits": true, "ops": []any{
					map[string]any{"op": v.Op, "note": n.ID, "args": v.Args},
				}})
				if e := v.Expect.Error; e != nil {
					if len(r.body.Results) == 0 {
						if errCode(r) != e.Code {
							t.Fatalf("want %s, got %d %s", e.Code, r.status, r.raw)
						}
						return
					}
					got := r.body.Results[0].Error
					if got == nil || got.Code != e.Code || (e.HasFresh && got.Details["fresh"] == nil) {
						t.Fatalf("want %s (fresh %v), got %s", e.Code, e.HasFresh, r.raw)
					}
					if f.text(n.ID) != *v.Input {
						t.Fatal("a failed op changed the note")
					}
					return
				}
				if r.status != 200 || len(r.body.Results) != 1 || !r.body.Results[0].OK {
					t.Fatalf("%d %s", r.status, r.raw)
				}
				res := r.body.Results[0]
				if !jsonEq(*res.Edits, v.Expect.Edits) || !jsonEq(*res.Inverse, v.Expect.Inverse) {
					t.Fatalf("edits %v inverse %v, want %v %v", *res.Edits, *res.Inverse, v.Expect.Edits, v.Expect.Inverse)
				}
				gotResult, wantResult := res.Result, v.Expect.Result
				if v.Op == "comment.list" {
					// the executor adds `verified` (the ledger, §10.2)
					gotResult = withoutDeep(gotResult, "verified")
				}
				if v.Op == "note.read" {
					// The server's note carries its own frontmatter (id,
					// created_at, updated_at) in note.read's meta.
					gotResult, wantResult = withoutKey(gotResult, "meta"), withoutKey(wantResult, "meta")
				}
				if v.Expect.Result != nil && !jsonEq(gotResult, wantResult) {
					t.Fatalf("result %s", r.raw)
				}
				if !jsonEq(res.Meta, v.Expect.Meta) {
					t.Fatalf("meta %v want %v", res.Meta, v.Expect.Meta)
				}
				want := *v.Input
				if v.Expect.Output != nil {
					want = *v.Expect.Output
				}
				if got := f.text(n.ID); got != want {
					t.Fatalf("text %q\nwant %q", got, want)
				}
			})
			ran++
		}
	}
	if ran < 120 {
		t.Fatalf("only %d vectors ran (%d skipped)", ran, skipped)
	}
	t.Logf("%d spec vectors through the executor, %d skipped", ran, skipped)
}

func withoutKey(v any, k string) any {
	raw, _ := json.Marshal(v)
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return v
	}
	delete(m, k)
	return m
}

// A planner panic on user text never crashes the room: the op fails
// with unparseable and the note keeps serving.
func TestOps_PlannerPanicGuard(t *testing.T) {
	out, oe := runPlanner("board.read", "x", json.RawMessage(`{`), ops.Ctx{Kind: "board"})
	_ = out
	if oe == nil {
		t.Fatal("bad args accepted")
	}
	out, oe = runPlanner("no.such", "", nil, ops.Ctx{})
	if out != nil || oe == nil {
		t.Fatal("unknown op")
	}
	// The former crasher (a trailing kanban:settings opener) plans fine.
	f := newOpsFixture(t)
	b := f.note("Q", "board", "%%kanban:settings")
	r := f.ops(map[string]any{"ops": []any{op("card.add", b.ID, map[string]any{"lane": "A", "text": "x"}), op("board.read", b.ID, map[string]any{})}})
	if r.status >= 500 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	_ = context.Background()
}

// vectorQuadroSettings maps a vector's planning context onto the book
// settings the executor derives it from (SPEC-QUADRO-VIVO §14).
func vectorQuadroSettings(bs *domain.BookSettings, c ops.Ctx) {
	if c.TZ != "" {
		bs.Timezone = c.TZ
	}
	if c.Projects != nil {
		bs.Projects = &domain.ProjectsSettings{Model: c.Projects.Model}
	}
	for _, st := range c.IssueStatuses {
		bs.IssueStatuses = append(bs.IssueStatuses, domain.IssueStatus(st))
	}
	for _, t := range c.IssueTypes {
		bs.IssueTypes = append(bs.IssueTypes, domain.IssueType(t))
	}
	quadroIssueSettings(bs, c)
}

// quadroIssueSettings maps ctx.flow_policy, trail, follow and the comments
// heading onto the book settings.
func quadroIssueSettings(bs *domain.BookSettings, c ops.Ctx) {
	is := domain.IssuesSettings{}
	if bs.Issues != nil {
		is = *bs.Issues
	}
	is.FlowPolicy, is.Trail = c.FlowPolicy, c.Trail
	if f := c.Follow; f != nil {
		is.Follow = &domain.FollowSetting{Off: f.Off, Rule: map[string]*string{"started": f.Started, "all_done": f.AllDone, "reopened": f.Reopened}}
	}
	if is != (domain.IssuesSettings{}) {
		bs.Issues = &is
	}
	if c.CommentsHeading != "" {
		bs.Comments = &domain.CommentsSettings{Heading: c.CommentsHeading}
	}
}

// withoutDeep drops key from every object of a JSON value.
func withoutDeep(v any, key string) any {
	raw, _ := json.Marshal(v)
	var x any
	_ = json.Unmarshal(raw, &x)
	var walk func(any) any
	walk = func(v any) any {
		switch t := v.(type) {
		case map[string]any:
			delete(t, key)
			for k, e := range t {
				t[k] = walk(e)
			}
		case []any:
			for i, e := range t {
				t[i] = walk(e)
			}
		}
		return v
	}
	return walk(x)
}
