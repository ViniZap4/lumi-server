package ops

// Quadro vivo glue in the existing planners (docs/SPEC-QUADRO-VIVO.md
// §4.1, §5, §8.3): the status write of an issue carries its `trail` and
// obeys flow_policy block; task gestures on a `lumi: issue` note (or a
// note board with lumi-flow.follow) carry the follow step in the same
// plan; card.task.setStatus sets the n-th task line inside a card.

import (
	"encoding/json"
	"strings"
)

func (c *Ctx) trailOn() bool { return c.Trail == nil || *c.Trail }

func (c *Ctx) followRule() *FollowRule {
	if c.Follow == nil {
		return DefaultFollowRule()
	}
	return c.Follow
}

// statusWrite completes an issue status change in pt: closed_at, the trail
// (when issues.trail is on and ctx.now is known) and the block policy.
// cur is the issue's raw status, meta its frontmatter.
// policy is the flow policy to enforce ("" when the caller already did:
// follow rules decide block themselves).
func statusWrite(ctx *Ctx, policy string, reg *IssueRegistry, meta map[string]any, pt *patch, cur string, to IssueStatus, today string) *OpError {
	from := cur
	if s, ok := reg.Status(cur); ok {
		from = s.ID
	}
	if from != to.ID {
		if err := flowMoveCheck(reg.Statuses, policy, from, to.ID); err != nil {
			return err
		}
	}
	pt.put("status", to.ID)
	closedAtPatch(pt, to.Category, today)
	if from == to.ID || !ctx.trailOn() {
		return nil
	}
	if now, ok := ctx.instant(); ok {
		if t := TrailRecord(reg.Statuses, meta["trail"], from, to.ID, now); t != nil {
			pt.put("trail", t)
		}
	}
	return nil
}

// followArg reads the optional `follow` arg every task gesture accepts.
type followArg struct {
	Follow *bool `json:"follow"`
}

func (f followArg) on() bool { return f.Follow == nil || *f.Follow }

// issueFollow adds the follow step to a task gesture's plan on a
// `lumi: issue` note of a projects.model 2 book (§8.3): the status meta
// patch (with closed_at and trail) in the same plan, and result.follow.
func issueFollow(text string, plan *Plan, ctx *Ctx, arg followArg) *OpError {
	if !arg.on() || !ctx.model2() || len(plan.Edits) == 0 {
		return nil
	}
	meta := currentMeta(text, ctx)
	if metaString(meta, "lumi") != "issue" {
		return nil
	}
	reg, err := ctx.issueRegistry()
	if err != nil {
		return err
	}
	cur := metaString(meta, "status")
	id := cur
	if s, ok := reg.Status(cur); ok {
		id = s.ID
	}
	before := TaskProgress(text, ctx.TaskStatuses, ctx.today()).TaskCounts
	after := TaskProgress(Apply(text, mustNorm(text, plan.Edits)), ctx.TaskStatuses, ctx.today()).TaskCounts
	to, trig, _ := FollowTasks(reg.Statuses, ctx.followRule(), ctx.FlowPolicy, id, before, after)
	if to == "" {
		return nil
	}
	st, _ := reg.Status(to)
	pt := newPatch(meta)
	if err := statusWrite(ctx, "", reg, meta, pt, cur, st, ctx.today()); err != nil {
		return err
	}
	withMeta(text, ctx, plan, pt.meta())
	if res, ok := plan.Result.(map[string]any); ok {
		res["follow"] = map[string]any{"from": id, "to": to, "trigger": trig}
	}
	return nil
}

// cardTaskLines are the indexes (into ls) of the task lines inside card c,
// its first line excluded, document order.
func cardTaskLines(ls []mdLine, b *Board, c *Card) []int {
	var out []int
	for i, l := range ls {
		if l.start > c.Start && l.start < c.End && isTask(l) {
			out = append(out, i)
		}
	}
	return out
}

// cardTaskCounts counts a card's own continuation tasks.
func cardTaskCounts(b *Board, c *Card, ctx *Ctx) TaskCounts {
	_, _, next := lineAt(b.Text, c.Start)
	if next >= c.End {
		return TaskCounts{}
	}
	return TaskProgress(dedentCard(b.Text[next:c.End]), ctx.TaskStatuses, ctx.today()).TaskCounts
}

// dedentCard strips the card's continuation indent so nested tasks read
// as list items.
func dedentCard(s string) string {
	lines := strings.Split(s, "\n")
	ind := commonIndent(lines)
	for i, l := range lines {
		lines[i] = strings.TrimPrefix(l, ind)
	}
	return strings.Join(lines, "\n")
}

// boardFollow turns a card gesture into gesture + card.move when the
// board's lumi-flow.follow fires on the card's own tasks (§8.1): the
// card's lines are deleted and re-inserted, already edited, at the end of
// the target lane. es are the gesture's edits (inside the card).
func boardFollow(text string, b *Board, c *Card, es []Edit, res map[string]any, ctx *Ctx, arg followArg) []Edit {
	if !arg.on() || len(es) == 0 {
		return es
	}
	f := boardFlowOf(text, b, ctx)
	rule := f.Rule()
	if rule == nil {
		return es
	}
	df, dt := cardDeleteRange(b, c)
	for _, e := range es {
		if e.From < c.Start || e.To > dt {
			return es // a gesture outside the card's lines never moves it
		}
	}
	lanes, complete := boardLanes(b)
	after := Apply(text, mustNorm(text, es))
	b2 := ParseKanban(after)
	if c.Lane >= len(b2.Lanes) || c.Index >= len(b2.Lanes[c.Lane].Cards) {
		return es
	}
	c2 := b2.Lanes[c.Lane].Cards[c.Index]
	before := cardTaskCounts(b, c, ctx)
	now := cardTaskCounts(b2, c2, ctx)
	from := b.Lanes[c.Lane].Title
	policy := f.Policy
	to, trig, _ := FollowTasks(f.Stages(lanes, complete), rule, policy, from, before, now)
	if to == "" {
		return es
	}
	var dest *Lane
	for _, l := range b.Lanes {
		if l.Title == to {
			dest = l
			break
		}
	}
	if dest == nil {
		return es
	}
	idx := laneIndexAfter(b, dest, 1<<30, c)
	ins := cardInsertion(b, dest, idx, c)
	body := movedBody(b2, c2, b2.Lanes[c.Lane], b2.Lanes[dest.Index], ctx)
	res["follow"] = map[string]any{"from": from, "to": to, "trigger": trig}
	out := []Edit{{df, dt, ""}, {ins.at, ins.at, ins.before + body + ins.after}}
	res["card"] = cardAddrIn(Apply(text, mustNorm(text, out)), dest.Title, dest.Index, idx)
	return out
}

// card.task.setStatus {card, n, symbol? | cycle?, modifier?, follow?}: the
// n-th (0-based) task line inside a card, same rules as task.setStatus.
func planCardTaskSetStatus(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Card CardAddr `json:"card"`
		N    int      `json:"n"`
		statusArgs
		followArg
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	b, err := needBoard(text, ctx)
	if err != nil {
		return nil, err
	}
	c, err := resolveCard(b, ctx, a.Card)
	if err != nil {
		return nil, err
	}
	ls := scanMarkdown(text)
	tasks := cardTaskLines(ls, b, c)
	if a.N < 0 || a.N >= len(tasks) {
		return nil, staleBoard(b, ctx, "the card has %d task lines (n=%d)", len(tasks), a.N)
	}
	i := tasks[a.N]
	sym, mod, err := a.target(ctx.statuses(), ls[i].status)
	if err != nil {
		return nil, err
	}
	plan, err := planTaskStatusChange(text, ls, i, sym, mod, ctx)
	if err != nil {
		return nil, err
	}
	res, _ := plan.Result.(map[string]any)
	if res == nil {
		res = map[string]any{}
	}
	delete(res, "task")
	res["n"] = a.N
	if _, ok := res["card"]; !ok {
		res["card"] = cardAddrIn(Apply(text, mustNorm(text, plan.Edits)), b.Lanes[c.Lane].Title, c.Lane, c.Index)
	}
	plan.Edits = boardFollow(text, b, c, plan.Edits, res, ctx, a.followArg)
	plan.Result = res
	return plan, nil
}

// withTaskFollow wraps a task gesture's plan with its follow step: the
// issue's status on a `lumi: issue` note, or the card move when the task
// line lies inside a card of a board with lumi-flow.follow.
func withTaskFollow(text string, ls []mdLine, i int, ctx *Ctx, arg followArg) func(*Plan, *OpError) (*Plan, *OpError) {
	return func(plan *Plan, err *OpError) (*Plan, *OpError) {
		if err != nil {
			return nil, err
		}
		if ctx.Kind == "board" || IsKanbanText(text) {
			b := ParseKanban(text)
			for _, l := range b.Lanes {
				for _, c := range l.Cards {
					if ls[i].start > c.Start && ls[i].start < c.End {
						res, _ := plan.Result.(map[string]any)
						if res == nil {
							res = map[string]any{}
						}
						plan.Edits = boardFollow(text, b, c, plan.Edits, res, ctx, arg)
						plan.Result = res
						return plan, nil
					}
				}
			}
			return plan, nil
		}
		if err := issueFollow(text, plan, ctx, arg); err != nil {
			return nil, err
		}
		return plan, nil
	}
}

// withCardFollow is the follow step of card.toggle / card.setStatus. A
// card's own checkbox is not one of its continuation tasks, so the board
// rule rarely fires here; the call keeps the arg's contract uniform.
func withCardFollow(text string, b *Board, c *Card, ctx *Ctx, arg followArg, plan *Plan) *Plan {
	res, _ := plan.Result.(map[string]any)
	if res == nil {
		return plan
	}
	plan.Edits = boardFollow(text, b, c, plan.Edits, res, ctx, arg)
	return plan
}
