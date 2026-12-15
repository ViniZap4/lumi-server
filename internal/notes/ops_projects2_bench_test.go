package notes

// Benchmarks of the issue index and the project ops at 5 000 and 50 000
// issues against docs/PERF-BUDGETS.md §3.6 / SPEC-PROJECTS-V2 §11:
//
//	read op over 5 000 rows ≤ 150 ms p95 · index update after a note
//	change ≤ 5 ms · issue.move durable ≤ 300 ms p95
//
//	GOTOOLCHAIN=go1.26.11 go test -run '^$' -bench Projects2Scale -benchtime 20x ./internal/notes
//
// The note repository is the in-memory fake (its Get/Changes scan rows
// linearly; Postgres answers them from indexes), so these numbers bound
// what the index, the planners and the executor own, SQL excluded.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

const benchRankDigits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// benchRank is the i-th rank in a fixed-width ascending sequence (4 digits
// plus a non-zero tail).
func benchRank(i int) string {
	b := []byte{'M', '0', '0', '0', '0', 'V'}
	for k := 4; k >= 1; k-- {
		b[k] = benchRankDigits[i%62]
		i /= 62
	}
	return string(b)
}

// populateIssues writes n issue files and their note rows straight into
// the fixture (no CRDT: reads and the first write seed lazily).
func populateIssues(tb testing.TB, f *v2Fixture, n int) {
	tb.Helper()
	repo := f.svc.rawNotes.(*fakeNoteRepo)
	statuses := []string{"backlog", "todo", "doing", "done"}
	base := time.Date(2020, 1, 1, 9, 0, 0, 0, time.UTC)
	repo.mu.Lock()
	defer repo.mu.Unlock()
	for i := 0; i < n; i++ {
		created := base.AddDate(0, i/420, 0)
		rel := fmt.Sprintf("Issues/%04d/%02d/LUMI-%d Issue %d.md", created.Year(), int(created.Month()), i+1, i+1)
		full, err := f.fsm.NotePath(f.vault.Slug, rel)
		if err != nil {
			tb.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			tb.Fatal(err)
		}
		id := fmt.Sprintf("lumi-%d", i+1)
		fm := fmt.Sprintf("---\nid: %s\ntitle: Issue %d\nlumi: issue\nkey: LUMI-%d\ntype: task\nstatus: %s\nprojects:\n  - \"[[Web]]\"\nrank: %s\ncreated_at: %s\nlabels: [a, b]\n---\n# Issue %d\n\n%s\n",
			id, i+1, i+1, statuses[i%4], benchRank(i), created.Format(time.RFC3339), i+1, "corpo da issue, discussão e checklist ficam no corpo")
		if err := os.WriteFile(full, []byte(fm), 0o644); err != nil {
			tb.Fatal(err)
		}
		seq := repo.bumpLocked(f.vault.ID)
		repo.byVault[f.vault.ID] = append(repo.byVault[f.vault.ID], domain.Note{
			ID: id, VaultID: f.vault.ID, Path: rel, Title: fmt.Sprintf("Issue %d", i+1),
			CreatedAt: created, UpdatedAt: created, ChangeSeq: seq, CRDTEpoch: domain.NewCRDTEpoch(),
		})
	}
	st := f.settings
	st.put(f.vault.ID, domain.BookSettings{Projects: &domain.ProjectsSettings{Model: 2}, Issues: &domain.IssuesSettings{Prefix: "LUMI", Seq: n}})
}

func (f *v2Fixture) exec(tb testing.TB, req OpsRequest) (int, OpsResponse) {
	tb.Helper()
	return f.svc.ExecOps(context.Background(), f.vault.ID, OpsCaller{UserID: f.user, Username: "vinizap", Origin: "op:web"}, req, map[string]string{})
}

func call(op string, args any) OpCall {
	raw, _ := json.Marshal(args)
	return OpCall{Op: op, Args: raw}
}

func BenchmarkProjects2Scale(b *testing.B) {
	for _, n := range []int{5000, 50000} {
		n := n
		f := newV2Fixture(b)
		start := time.Now()
		populateIssues(b, f, n)
		store := &memIssueStore{}
		f.svc.SetIssueIndexStore(store)
		if err := f.svc.syncIssues(context.Background(), f.vault.ID, f.idx()); err != nil {
			b.Fatal(err)
		}
		b.Logf("n=%d: populated and cold-indexed in %s (%d frontmatter reads)", n, time.Since(start).Round(time.Millisecond), f.idx().reads)

		run := func(name string, fn func(i int)) {
			b.Run(fmt.Sprintf("n=%d/%s", n, name), func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					fn(i)
				}
			})
		}
		ok := func(st int, r OpsResponse) {
			if st != 200 {
				b.Fatalf("status %d %+v", st, r.Error)
			}
		}
		run("issue.list/200 rows", func(int) {
			ok(f.exec(b, OpsRequest{Ops: []OpCall{call("issue.list", map[string]any{"limit": 200})}}))
		})
		run("issue.list/query status:doing", func(int) {
			ok(f.exec(b, OpsRequest{Ops: []OpCall{call("issue.list", map[string]any{"query": "status:doing", "limit": 200})}}))
		})
		run("project.status", func(int) {
			ok(f.exec(b, OpsRequest{Ops: []OpCall{call("project.status", map[string]any{"project": "Web"})}}))
		})
		head := f.idx().wm
		run("issue.list/since head-5", func(int) {
			ok(f.exec(b, OpsRequest{Ops: []OpCall{call("issue.list", map[string]any{"since": head - 5})}}))
		})
		run("index/sync unchanged", func(int) {
			if err := f.svc.syncIssues(context.Background(), f.vault.ID, f.idx()); err != nil {
				b.Fatal(err)
			}
		})
		// the write itself (file + change_seq bump) is outside the timer: the
		// number is the index's cost to take one changed note in
		b.Run(fmt.Sprintf("n=%d/index/sync after one note change", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				f.setFront(fmt.Sprintf("Issues/2020/01/LUMI-%d Issue %d.md", 1+i%400, 1+i%400), map[string]any{"status": "review"})
				b.StartTimer()
				if err := f.svc.syncIssues(context.Background(), f.vault.ID, f.idx()); err != nil {
					b.Fatal(err)
				}
			}
		})
		run("issue.move durable (issue.set status)", func(i int) {
			ok(f.exec(b, OpsRequest{Ops: []OpCall{call("issue.set", map[string]any{"issue": fmt.Sprintf("LUMI-%d", 500+i%100), "field": "status", "value": "doing"})}}))
		})
		run("issue.create", func(i int) {
			ok(f.exec(b, OpsRequest{Ops: []OpCall{call("issue.create", map[string]any{"title": fmt.Sprintf("Nova %d", i), "projects": []string{"Web"}})}}))
		})
		run("index/boot persisted rows", func(int) {
			f.svc.forgetIssues(f.vault.ID)
			if err := f.svc.syncIssues(context.Background(), f.vault.ID, f.idx()); err != nil {
				b.Fatal(err)
			}
		})
		if r := f.idx().reads; r > 4*b.N+n {
			b.Logf("n=%d: warm boots read %d frontmatters in total", n, r)
		}
		f.svc.SetIssueIndexStore(nil)
		run("index/boot cold (reads every file)", func(int) {
			f.svc.forgetIssues(f.vault.ID)
			if err := f.svc.syncIssues(context.Background(), f.vault.ID, f.idx()); err != nil {
				b.Fatal(err)
			}
		})
	}
}
