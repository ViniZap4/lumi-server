package ops

// Task progress and overdue (docs/SPEC-QUADRO-VIVO.md §6–§7) and the
// issue-follows-its-tasks rule (§8). Computed, never written: one shared
// count of done / doing / to-do tasks (cancelled outside the total,
// NON_TASK ignored, every depth, outside frontmatter, fenced code and
// [!comment] callouts). Vectors: vectors/quadro/progress.json, follow.json.

import (
	"encoding/json"
	"sort"
	"strconv"
)

// dueOpenCap bounds Progress.DueOpen (the index keeps at most 32 dates).
const dueOpenCap = 32

// TaskCounts are the counts by category; Total = Done + Doing + Todo.
type TaskCounts struct {
	Done     int `json:"done"`
	Doing    int `json:"doing"`
	Todo     int `json:"todo"`
	Canceled int `json:"canceled"`
	Total    int `json:"total"`
}

// AllDone reports total ≥ 1 and done = total.
func (c TaskCounts) AllDone() bool { return c.Total >= 1 && c.Done == c.Total }

// ProgressNext is the first open task and the symbol its click leads to.
type ProgressNext struct {
	Line int    `json:"line"` // 1-based line of the text
	From string `json:"from"`
	To   string `json:"to"`
}

// Progress is TaskProgress's result.
type Progress struct {
	TaskCounts
	Late      int           `json:"late"`
	LateLines []int         `json:"late_lines"`
	DueOpen   []string      `json:"due_open"`
	Next      *ProgressNext `json:"next"`
	lineIdx   int           // 0-based line of Next (-1)
}

// LabelPT is the bar's text ("2/4 · 1 fazendo"); "" when total is 0.
func (p Progress) LabelPT() string {
	if p.Total == 0 {
		return ""
	}
	s := strconv.Itoa(p.Done) + "/" + strconv.Itoa(p.Total)
	if p.Doing > 0 {
		s += " · " + strconv.Itoa(p.Doing) + " fazendo"
	}
	return s
}

// TaskProgress counts the task lines of text (a note body or a whole
// file) under the registry statuses (nil = the defaults). today
// (YYYY-MM-DD) decides `late`: an open task whose first due date is
// before today ("" = no overdue).
func TaskProgress(text string, statuses []TaskStatus, today string) Progress {
	set := NewStatusSet(statuses)
	p := Progress{LateLines: []int{}, DueOpen: []string{}, lineIdx: -1}
	ls := scanMarkdown(text)
	skip := commentLines(text, ls)
	for i, l := range ls {
		if !isTask(l) || skip[i] {
			continue
		}
		st := set.Of(l.status)
		open := false
		switch st.Type {
		case StatusDone:
			p.Done++
		case StatusInProgress:
			p.Doing++
			open = true
		case StatusCancelled:
			p.Canceled++
		case StatusNonTask:
			continue
		default:
			p.Todo++
			open = true
		}
		if !open {
			continue
		}
		if p.Next == nil {
			p.Next = &ProgressNext{Line: i + 1, From: l.status, To: st.Next}
			p.lineIdx = i
		}
		if due := DatesOf(l.s).Due; due != "" {
			p.DueOpen = append(p.DueOpen, due)
			if today != "" && due < today {
				p.Late++
				p.LateLines = append(p.LateLines, i+1)
			}
		}
	}
	p.Total = p.Done + p.Doing + p.Todo
	sort.Strings(p.DueOpen)
	if len(p.DueOpen) > dueOpenCap {
		p.DueOpen = p.DueOpen[:dueOpenCap]
	}
	return p
}

// task.progress {} → {done, doing, todo, canceled, total, late, next?, due_open}.
func planTaskProgress(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	if err := decodeArgs(raw, &struct{}{}); err != nil {
		return nil, err
	}
	if err := needMarkdown(ctx); err != nil {
		return nil, err
	}
	p := TaskProgress(text, ctx.TaskStatuses, ctx.today())
	res := map[string]any{"done": p.Done, "doing": p.Doing, "todo": p.Todo, "canceled": p.Canceled,
		"total": p.Total, "late": p.Late, "due_open": p.DueOpen}
	if p.Next != nil {
		ls := scanMarkdown(text)
		res["next"] = map[string]any{"line": p.Next.Line, "from": p.Next.From, "to": p.Next.To,
			"task": lineAddrOf(ls, p.lineIdx, isTask)}
	}
	return &Plan{Result: res}, nil
}

// ---- follow rules (§8) ----------------------------------------------------------

// FollowRule is the resolved rule of an issue (book default merged with
// the project override) or of a note board (lane titles). A nil target
// disables that trigger; Off is `follow: false`.
type FollowRule struct {
	Started  *string `json:"started,omitempty"`
	AllDone  *string `json:"all_done,omitempty"`
	Reopened *string `json:"reopened,omitempty"`
	Off      bool    `json:"-"`
}

// UnmarshalJSON accepts the rule object or `false` (off).
func (r *FollowRule) UnmarshalJSON(b []byte) error {
	if string(b) == "false" {
		*r = FollowRule{Off: true}
		return nil
	}
	type plain FollowRule
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*r = FollowRule(p)
	return nil
}

func strp(s string) *string { return &s }

// DefaultFollowRule is the book default {started: doing, all_done: done}.
func DefaultFollowRule() *FollowRule {
	return &FollowRule{Started: strp("doing"), AllDone: strp("done")}
}

// FollowTasks decides whether an issue in status follows its tasks after
// a gesture (counts before and after it): the first trigger that fires
// (all_done, reopened, started) decides, forward only (reopened is the
// one backward rule), skipped under block when out of flow. It returns
// the target and trigger, or "" and the reason (off, not_on_flow,
// no_trigger, not_forward, blocked).
func FollowTasks(list []IssueStatus, rule *FollowRule, policy, status string, before, after TaskCounts) (to, trigger, reason string) {
	if rule == nil || rule.Off {
		return "", "", "off"
	}
	g := newFlowGraph(list)
	cur, ok := g.stage(status)
	if !ok {
		return "", "", "not_on_flow"
	}
	var target *string
	switch {
	case after.AllDone():
		trigger, target = "all_done", rule.AllDone
	case g.closedDone(status) && after.Done < before.Done:
		trigger, target = "reopened", rule.Reopened
		if target == nil {
			return "", "", "not_forward" // the backward rule is opt-in; no fall-through
		}
	case after.Doing+after.Done >= 1:
		trigger, target = "started", rule.Started
	default:
		return "", "", "no_trigger"
	}
	if target == nil {
		return "", "", "no_trigger"
	}
	ts, ok := g.stage(*target)
	if !ok {
		return "", "", "no_trigger"
	}
	if trigger != "reopened" && ts <= cur {
		return "", "", "not_forward"
	}
	if *target == status {
		return "", "", "not_forward"
	}
	if policy == FlowBlock && !g.inFlow(status, *target) {
		return "", "", "blocked"
	}
	return *target, trigger, ""
}

func (g *flowGraph) closedDone(id string) bool {
	s, ok := g.entry(id)
	return ok && s.Category == CatDone
}
