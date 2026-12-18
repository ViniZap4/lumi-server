package notes

// issue.list {since}: the index sync of docs/SPEC-PROJECTS-V2.md §3.5. It
// answers from the issue index in the same cursor space as /changes (the
// vault head seq) and with the same tombstone floor: a cursor below it is
// 410 resync_required, and the client rebuilds from keyset pages.

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// codeResyncRequired is the executor's 410 (`issue.list {since}` below the
// tombstone floor, SPEC-LIVROS §6).
const codeResyncRequired = "resync_required"

// IssueIndexSchema is index_schema, reported with every sync answer: a
// client whose stored schema differs rebuilds.
const IssueIndexSchema = domain.IssueIndexSchema

// sinceArg is the `since` argument of issue.list (nil = not a sync call).
func sinceArg(raw json.RawMessage) (since int64, isSync bool, bad bool) {
	var a struct {
		Since any `json:"since"`
	}
	if json.Unmarshal(raw, &a) != nil || a.Since == nil {
		return 0, false, false
	}
	switch v := a.Since.(type) {
	case float64:
		if v < 0 || v != float64(int64(v)) {
			return 0, true, true
		}
		return int64(v), true, false
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil || n < 0 {
			return 0, true, true
		}
		return n, true, false
	}
	return 0, true, true
}

// execIssueSince serves issue.list {since}. Rows are the raw index rows
// `{id, path, kind, change_seq, meta}` (meta: the frontmatter, no body);
// derived fields are the client's to compute (§3.5 "Stored values are raw").
func (rs *runState) execIssueSince(ctx context.Context, c checkedOp, since int64) {
	s := rs.s
	var a struct {
		Limit  int    `json:"limit"`
		Query  string `json:"query"`
		Tree   bool   `json:"tree"`
		Cursor string `json:"cursor"`
	}
	_ = json.Unmarshal(c.call.Args, &a)
	if a.Query != "" || a.Tree || a.Cursor != "" {
		rs.fail(c.idx, c.call, newOpError(ops.ErrInvalidArgs, map[string]any{"reason": "since takes no query, tree or cursor: the client filters its own rows"}))
		return
	}
	limit := a.Limit
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	if rs.bs.ProjectsModel() != 2 {
		rs.fail(c.idx, c.call, newOpError(ops.ErrUnsupportedModel, map[string]any{"projects_model": rs.bs.ProjectsModel()}))
		return
	}
	v, err := s.issueView(ctx, rs.vaultID)
	if err != nil {
		rs.fail(c.idx, c.call, newOpError(codeInternal, nil))
		return
	}
	defer v.Release()
	ch, err := s.notes.Changes(ctx, rs.vaultID, since, limit)
	if err != nil {
		var rr *domain.ResyncRequiredError
		if errors.As(err, &rr) {
			rs.fail(c.idx, c.call, newOpError(codeResyncRequired, map[string]any{"head": v.WM, "index_schema": IssueIndexSchema}))
			return
		}
		rs.fail(c.idx, c.call, newOpError(codeInternal, nil))
		return
	}
	// only what the index has applied: a write after the sync is the next
	// call's (the head reported is the index's own)
	var evs []ops.IndexNote
	last := since
	for _, n := range ch.Notes {
		if n.ChangeSeq > v.WM {
			continue
		}
		kind := ""
		if e := v.b.byID[n.ID]; e != nil {
			kind = e.kind
		}
		evs = append(evs, ops.IndexNote{ID: n.ID, Path: n.Path, Kind: kind, ChangeSeq: int(n.ChangeSeq)})
		last = max(last, n.ChangeSeq)
	}
	for _, t := range ch.Deleted {
		if t.Seq > v.WM {
			continue
		}
		evs = append(evs, ops.IndexNote{ID: t.ID, Deleted: true, ChangeSeq: int(t.Seq)})
		last = max(last, t.Seq)
	}
	d := ops.ComputeIndexDelta(evs, int(since), int(v.WM), 0, limit)
	if ch.More && !d.More {
		// the change log was cut at the limit (plain notes and files count
		// against it): continue from the last seq seen
		d.More, d.Head = true, int(last)
	}
	rows := make([]map[string]any, 0, len(d.Rows))
	for _, r := range d.Rows {
		row := map[string]any{"id": r.ID, "path": r.Path, "kind": r.Kind, "change_seq": r.ChangeSeq}
		if e := v.b.byID[r.ID]; e != nil && e.meta != nil {
			row["meta"] = e.meta
		}
		if e := v.b.byID[r.ID]; e != nil && e.tasks != nil {
			row["tasks"] = taskView(e.tasks, rs.today, true)
		}
		rows = append(rows, row)
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i]["change_seq"].(int) < rows[j]["change_seq"].(int) })
	rs.results[c.idx] = OpResult{OK: true, Op: c.call.Op, Result: map[string]any{
		"rows": rows, "removed": d.Removed, "head": d.Head, "more": d.More, "index_schema": IssueIndexSchema,
	}}
}

// taskView is an issue row's `tasks` (SPEC-QUADRO-VIVO §6.3): the counts
// and `late`, derived now from the open tasks' due dates and ctx.today (so
// a day rollover needs no rescan); the sync rows also carry due_open.
func taskView(t *domain.IssueTasks, today string, withDue bool) map[string]any {
	late := 0
	for _, d := range t.DueOpen {
		if d < today {
			late++
		}
	}
	v := map[string]any{"done": t.Done, "doing": t.Doing, "todo": t.Todo, "canceled": t.Canceled, "late": late}
	if withDue {
		due := t.DueOpen
		if due == nil {
			due = []string{}
		}
		v["due_open"] = due
	}
	return v
}

// addTaskCounts adds `tasks` to every issue row of an issue.list result,
// and `links` (SPEC-PROJECTS §3.4): the issue's stored items as written,
// so the Issues table shows a links column without reading every note.
// Items are passed through, never canonicalised or fetched; clients run
// IssueLinkOf on each and show an invalid one as inert text (the view
// is still read-locked).
func (rs *runState) addTaskCounts(result any, v *issueView) {
	res, ok := result.(map[string]any)
	if !ok {
		return
	}
	rows, _ := res["rows"].([]map[string]any)
	for _, row := range rows {
		p, _ := row["path"].(string)
		n, ok := v.ByPath[p]
		if !ok {
			continue
		}
		e := v.b.byID[n.ID]
		if e == nil {
			continue
		}
		if e.tasks != nil {
			row["tasks"] = taskView(e.tasks, rs.today, false)
		}
		if ls := issueLinkItems(e.meta); len(ls) > 0 {
			row["links"] = ls
		}
	}
}

// issueLinkItems is an issue's `links` frontmatter as a list of strings
// (SPEC-PROJECTS §3.4): a lone string reads as one item; non-string items
// and a map (unreadable) give nothing.
func issueLinkItems(meta map[string]any) []string {
	switch x := meta[ops.IssueLinksKey].(type) {
	case string:
		if strings.TrimSpace(x) == "" {
			return nil
		}
		return []string{x}
	case []any:
		out := make([]string, 0, len(x))
		for _, it := range x {
			if s, ok := it.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return append([]string(nil), x...)
	}
	return nil
}
