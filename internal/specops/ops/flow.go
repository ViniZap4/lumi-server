package ops

// Branching flow (docs/SPEC-QUADRO-VIVO.md §2–§4): steps and transitions
// over the issue status registry (and over note-board lanes through
// BoardFlow.Stages), the H/L/J/K resolution with the reopen fallback,
// the flow policy, the move picker and the drawn arrows. Pure functions:
// clients run the same vectors (vectors/quadro/flow.json).

import (
	"sort"
)

// Flow policies (book setting issues.flow_policy, lumi-flow.policy).
const (
	FlowFree    = "free"
	FlowConfirm = "confirm"
	FlowBlock   = "block"
)

// Flow outcome actions.
const (
	FlowMove    = "move"
	FlowAsk     = "confirm"
	FlowRefuse  = "refuse"
	FlowPick    = "pick"
	FlowNothing = "none"
)

const (
	flowMaxStep    = 11
	flowMaxPerStep = 4
)

// ValidateIssueFlow checks the flow keys of a registry (§2.1). It returns
// "" when valid, else one code: step_partial, step_range, step_full,
// step_canceled, to_unknown, to_self (a duplicate target also reads as
// to_self: "unique and not the entry itself").
func ValidateIssueFlow(list []IssueStatus) string {
	ids := map[string]bool{}
	for _, s := range list {
		ids[s.ID] = true
	}
	withStep, board := 0, 0
	perStep := map[int]int{}
	for _, s := range list {
		if s.Category == CatCanceled {
			if s.Step != nil {
				return "step_canceled"
			}
			continue
		}
		board++
		if s.Step != nil {
			withStep++
		}
	}
	if withStep > 0 && withStep < board {
		return "step_partial"
	}
	for _, s := range list {
		if s.Step == nil {
			continue
		}
		if *s.Step < 0 || *s.Step > flowMaxStep {
			return "step_range"
		}
		perStep[*s.Step]++
		if perStep[*s.Step] > flowMaxPerStep {
			return "step_full"
		}
	}
	for _, s := range list {
		if s.To == nil {
			continue
		}
		seen := map[string]bool{}
		for _, t := range *s.To {
			if !ids[t] {
				return "to_unknown"
			}
			if t == s.ID || seen[t] {
				return "to_self"
			}
			seen[t] = true
		}
	}
	return ""
}

// flowGraph is a registry read as a flow.
type flowGraph struct {
	list     []IssueStatus
	byID     map[string]int
	step     map[string]int // only entries on the board (never canceled)
	explicit bool           // some entry has `to`
	steps    []int          // distinct steps, ascending
}

func newFlowGraph(list []IssueStatus) *flowGraph {
	g := &flowGraph{list: list, byID: map[string]int{}, step: map[string]int{}}
	stepped := false
	for _, s := range list {
		if s.Category != CatCanceled && s.Step != nil {
			stepped = true
		}
		if s.To != nil {
			g.explicit = true
		}
	}
	n := 0
	for i, s := range list {
		if _, dup := g.byID[s.ID]; !dup {
			g.byID[s.ID] = i
		}
		if s.Category == CatCanceled {
			continue
		}
		switch {
		case stepped && s.Step != nil:
			g.step[s.ID] = *s.Step
		case !stepped:
			g.step[s.ID] = n // implicit layout: one step per entry, registry order
		}
		n++
	}
	seen := map[int]bool{}
	for _, v := range g.step {
		if !seen[v] {
			seen[v] = true
			g.steps = append(g.steps, v)
		}
	}
	sort.Ints(g.steps)
	return g
}

func (g *flowGraph) entry(id string) (IssueStatus, bool) {
	i, ok := g.byID[id]
	if !ok {
		return IssueStatus{}, false
	}
	return g.list[i], true
}

func (g *flowGraph) canceled(id string) bool {
	s, ok := g.entry(id)
	return ok && s.Category == CatCanceled
}

// stage reports whether id is a board stage (known, not canceled, stepped).
func (g *flowGraph) stage(id string) (int, bool) {
	st, ok := g.step[id]
	return st, ok
}

// stack is the stages of one step, registry order.
func (g *flowGraph) stack(step int) []string {
	var out []string
	for _, s := range g.list {
		if st, ok := g.step[s.ID]; ok && st == step && !contains(out, s.ID) {
			out = append(out, s.ID)
		}
	}
	return out
}

// columns are the stacks of every step, left to right.
func (g *flowGraph) columns() [][]string {
	out := make([][]string, 0, len(g.steps))
	for _, st := range g.steps {
		out = append(out, g.stack(st))
	}
	return out
}

// targets are the transitions from id: its `to`, else the first entry
// of the next step (none from the last step).
func (g *flowGraph) targets(id string) []string {
	s, ok := g.entry(id)
	if !ok {
		return nil
	}
	if s.To != nil {
		return append([]string(nil), (*s.To)...)
	}
	st, ok := g.stage(id)
	if !ok {
		return nil
	}
	for _, n := range g.steps {
		if n > st {
			return g.stack(n)[:1]
		}
	}
	return nil
}

// split classifies id's targets by direction.
func (g *flowGraph) split(id string) (fwd, branch, ret []string) {
	fwd, branch, ret = []string{}, []string{}, []string{}
	st, ok := g.stage(id)
	if !ok {
		return
	}
	for _, t := range g.targets(id) {
		ts, ok := g.stage(t)
		if !ok {
			continue
		}
		switch {
		case ts > st:
			fwd = append(fwd, t)
		case ts == st:
			branch = append(branch, t)
		default:
			ret = append(ret, t)
		}
	}
	return
}

// inFlow reports whether from → to is a transition. The implicit flow
// (no `to` anywhere) and moves into or out of a canceled status are
// always in flow (§2.1, §4.1).
func (g *flowGraph) inFlow(from, to string) bool {
	if !g.explicit || g.canceled(from) || g.canceled(to) {
		return true
	}
	return contains(g.targets(from), to)
}

// isReturn reports a hop into an earlier step (stepless ids never return).
func (g *flowGraph) isReturn(from, to string) bool {
	fs, ok1 := g.stage(from)
	ts, ok2 := g.stage(to)
	return ok1 && ok2 && ts < fs
}

// FlowOutcome is what a gesture does (vectors flow.json `expect`).
type FlowOutcome struct {
	Action   string   `json:"action"`
	To       string   `json:"to,omitempty"`
	InFlow   *bool    `json:"in_flow,omitempty"`
	Return   *bool    `json:"return,omitempty"`
	Warn     *bool    `json:"warn,omitempty"`
	Fallback bool     `json:"fallback,omitempty"`
	Targets  []string `json:"targets,omitempty"`
	Reason   string   `json:"reason,omitempty"`
}

func bp(b bool) *bool { return &b }

func (g *flowGraph) outcome(policy, from, to string, fallback bool) FlowOutcome {
	in := g.inFlow(from, to)
	o := FlowOutcome{To: to, InFlow: bp(in), Return: bp(g.isReturn(from, to)), Fallback: fallback}
	switch {
	case in:
		o.Action, o.Warn = FlowMove, bp(false)
	case policy == FlowConfirm:
		o.Action = FlowAsk
	case policy == FlowBlock:
		o.Action = FlowRefuse
	default:
		o.Action, o.Warn = FlowMove, bp(true)
	}
	return o
}

func flowNone(reason string) FlowOutcome { return FlowOutcome{Action: FlowNothing, Reason: reason} }

// FlowColumns are the stages of each step, left to right, top to bottom
// (canceled is never a column).
func FlowColumns(list []IssueStatus) [][]string { return newFlowGraph(list).columns() }

// FlowTargets are one stage's transitions by direction.
type FlowTargets struct {
	Forward []string `json:"forward"`
	Branch  []string `json:"branch"`
	Return  []string `json:"return"`
}

// FlowTransitions are the transitions of every board stage; explicit is
// false for the implicit (legacy) flow.
func FlowTransitions(list []IssueStatus) (map[string]FlowTargets, bool) {
	g := newFlowGraph(list)
	out := map[string]FlowTargets{}
	for id := range g.step {
		f, b, r := g.split(id)
		out[id] = FlowTargets{f, b, r}
	}
	return out, g.explicit
}

// FlowArrow is one drawn arrow: a branch inside a step or a return.
type FlowArrow struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"` // branch | return
}

// FlowArrows is what the board draws (never forward transitions), in
// registry order of the source.
func FlowArrows(list []IssueStatus) []FlowArrow {
	g := newFlowGraph(list)
	out := []FlowArrow{}
	for _, s := range list {
		if _, ok := g.stage(s.ID); !ok {
			continue
		}
		_, br, ret := g.split(s.ID)
		for _, t := range g.targets(s.ID) {
			switch {
			case contains(br, t):
				out = append(out, FlowArrow{s.ID, t, "branch"})
			case contains(ret, t):
				out = append(out, FlowArrow{s.ID, t, "return"})
			}
		}
	}
	return out
}

// FlowResolve resolves a board key on a card in status (§4.1): L and H
// follow the transitions (H falls back to where the card came from), J
// and K cross into the next / previous stacked stage at a stage's edge.
// trail is the issue's `trail` frontmatter value (nil when none).
func FlowResolve(list []IssueStatus, policy, status, key string, trail any) FlowOutcome {
	g := newFlowGraph(list)
	st, ok := g.stage(status)
	if !ok {
		return flowNone("unknown_status")
	}
	switch key {
	case "L", "H":
		f, _, r := g.split(status)
		ts := f
		if key == "H" {
			ts = r
		}
		switch {
		case len(ts) == 1:
			return g.outcome(policy, status, ts[0], false)
		case len(ts) > 1:
			return FlowOutcome{Action: FlowPick, Targets: ts}
		case key == "L":
			return flowNone("no_forward")
		}
		if st == g.steps[0] {
			return flowNone("start")
		}
		return g.outcome(policy, status, g.reopenTarget(status, st, trail), true)
	case "J", "K":
		stack := g.stack(st)
		i := indexOf(stack, status)
		if key == "J" {
			i++
		} else {
			i--
		}
		if i < 0 || i >= len(stack) {
			return flowNone("stack_edge")
		}
		return g.outcome(policy, status, stack[i], false)
	}
	return flowNone("unknown_key")
}

// reopenTarget is the reopen fallback: the stop before the current one
// when the trail is current and that stop is in an earlier step, else
// the first stage of the previous step.
func (g *flowGraph) reopenTarget(status string, st int, trail any) string {
	if t, ok := parseTrail(trail); ok && len(t.path) >= 2 && t.path[len(t.path)-1] == status {
		prev := t.path[len(t.path)-2]
		if ps, ok := g.stage(prev); ok && ps < st {
			return prev
		}
	}
	prevStep := g.steps[0]
	for _, n := range g.steps {
		if n < st {
			prevStep = n
		}
	}
	return g.stack(prevStep)[0]
}

// FlowCheck is the outcome of a drag or picker move from → to.
func FlowCheck(list []IssueStatus, policy, from, to string) FlowOutcome {
	return newFlowGraph(list).outcome(policy, from, to, false)
}

// FlowPickRow is one row of the move picker; Off is "fora do fluxo".
type FlowPickRow struct {
	ID  string `json:"id"`
	Off bool   `json:"off"`
}

// FlowPicker orders the move picker (§4.3): every stage but the current
// one, in-flow first, then out-of-flow, each by step then registry
// order; canceled last and never "fora do fluxo".
func FlowPicker(list []IssueStatus, status string) []FlowPickRow {
	g := newFlowGraph(list)
	type row struct {
		FlowPickRow
		group, step, order int
	}
	var rows []row
	for i, s := range list {
		if s.ID == status {
			continue
		}
		r := row{FlowPickRow: FlowPickRow{ID: s.ID}, order: i}
		if st, ok := g.stage(s.ID); ok {
			r.step = st
			if !g.inFlow(status, s.ID) {
				r.Off, r.group = true, 1
			}
		} else {
			r.group = 2 // canceled (and unstepped ids) last
		}
		rows = append(rows, r)
	}
	sort.SliceStable(rows, func(a, b int) bool {
		x, y := rows[a], rows[b]
		if x.group != y.group {
			return x.group < y.group
		}
		if x.step != y.step {
			return x.step < y.step
		}
		return x.order < y.order
	})
	out := make([]FlowPickRow, len(rows))
	for i, r := range rows {
		out[i] = r.FlowPickRow
	}
	return out
}

// flowMoveCheck is the planners' `block` enforcement (§4.1): a status
// change that is not a transition is refused with invalid_args
// out_of_flow under flow_policy block. free and confirm are client UX.
func flowMoveCheck(list []IssueStatus, policy, from, to string) *OpError {
	if policy != FlowBlock || from == to {
		return nil
	}
	g := newFlowGraph(list)
	if _, ok := g.entry(from); !ok {
		return nil // "Outros" and absent statuses are outside the flow: any move leaves it
	}
	if g.inFlow(from, to) {
		return nil
	}
	e := errf(ErrInvalidArgs, "%s → %s is not in the flow (flow_policy block)", from, to)
	e.Details = map[string]any{"reason": "out_of_flow", "from": from, "to": to}
	return e
}
