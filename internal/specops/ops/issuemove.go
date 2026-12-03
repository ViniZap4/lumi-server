package ops

// issue.move (SPEC-PROJECTS §3.1, registry 1.6.0): a card move on a
// project board that also sets the issue note's `status` to the
// destination lane's title, in one plan (one changeset, one undo).
// Within a board it is card.move; across boards (backlog ↔ sprint) it is
// sprint.plan's insert-before-delete with relinked card links. A card
// that links no issue moves like a plain card.

import (
	"encoding/json"
	"strings"
)

func planIssueMove(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Issue   string    `json:"issue"`
		Card    *CardAddr `json:"card"`
		From    string    `json:"from"`
		Board   string    `json:"board"`
		ToLane  *LaneRef  `json:"to_lane"`
		ToIndex *int      `json:"to_index"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	a.Issue, a.From, a.Board = strings.TrimSpace(a.Issue), strings.TrimSpace(a.From), strings.TrimSpace(a.Board)
	if (a.Issue == "") == (a.Card == nil) {
		return nil, nil, errf(ErrInvalidArgs, "pass issue or card (with from)")
	}
	if a.Card != nil && a.From == "" {
		return nil, nil, errf(ErrInvalidArgs, "card needs from (the board holding it)")
	}
	if a.ToIndex != nil && *a.ToIndex < 0 {
		return nil, nil, errf(ErrInvalidArgs, "to_index must be ≥ 0")
	}

	// the source: the issue's card, or the addressed card
	ip, anchor := "", a.From
	if a.Issue != "" {
		ip = a.Issue
		if !strings.HasSuffix(ip, ".md") {
			ip += ".md"
		}
		if _, err := in.note(ip); err != nil {
			return nil, nil, err
		}
		anchor = ip
	}
	var p *pmProject
	var m *pmModel
	if root := projectRoot(in, anchor); root != "" {
		var err *OpError
		if p, err = loadProject(in, root, ctx); err != nil {
			return nil, nil, err
		}
		if ip != "" && !containsStr(p.issues, ip) {
			p.issues = append(p.issues, ip)
		}
		m = buildModel(in, p, ctx)
	} else if ip != "" {
		return nil, nil, errf(ErrInvalidArgs, "%s is not inside a project", ip)
	}
	var is *pmIssue
	src := ""
	var sb *Board
	var sc *Card
	if ip != "" {
		is = m.byPath[ip]
		if is.card != nil {
			src, sb, sc = is.card.board, is.card.b, is.card.card
		}
	} else {
		b, _, bctx, err := boardOf(in, a.From, ctx)
		if err != nil {
			return nil, nil, err
		}
		c, err := resolveCard(b, bctx, *a.Card)
		if err != nil {
			return nil, nil, err
		}
		src, sb, sc = a.From, b, c
		if m != nil {
			is = m.issueOfCard(a.From, b, c)
		}
	}

	// the destination board and lane
	dest := src
	if a.Board != "" {
		dest = a.Board
		if _, ok := in.Notes[dest]; !ok {
			if _, ok := in.Notes[dest+".md"]; ok {
				dest += ".md"
			} else if p != nil {
				dest = p.findBoard(in, ctx, a.Board)
			}
		}
		if dest == "" {
			return nil, nil, errf(ErrNotFound, "board %q not found", a.Board)
		}
	}
	if dest == "" {
		if dest = p.backlog; dest == "" {
			return nil, nil, errf(ErrNotFound, "%s has no card and %s has no backlog.md; pass board", ip, p.file)
		}
	}
	db, dn, dctx, err := boardOf(in, dest, ctx)
	if err != nil {
		return nil, nil, err
	}
	if len(db.Lanes) == 0 {
		return nil, nil, errf(ErrInvalidArgs, "%s has no lanes", dest)
	}
	var lane *Lane
	switch {
	case a.ToLane != nil:
		if lane, err = resolveLane(db, dctx, *a.ToLane); err != nil {
			return nil, nil, err
		}
	case sc != nil && dest == src:
		lane = db.Lanes[sc.Lane]
	default:
		lane = db.Lanes[0]
	}

	res := map[string]any{"board": dest}
	var before, after []rawStep
	switch {
	case sc != nil && dest == src:
		// within the board: card.move
		mv := map[string]any{"card": addrOf(sb, sc), "to_lane": map[string]any{"title": lane.Title, "i": lane.Index}}
		if a.ToIndex != nil {
			mv["to_index"] = *a.ToIndex
		}
		argsJSON, _ := json.Marshal(mv)
		plan, perr := planCardMove(dn.Text, argsJSON, dctx)
		if perr != nil {
			return nil, nil, perr
		}
		if len(plan.Edits) > 0 {
			before = append(before, rawStep{note: dest, text: dn.Text, edits: plan.Edits})
		}
		if r, ok := plan.Result.(map[string]any); ok {
			res["card"] = r["card"]
		}
	default:
		// across boards (sprint.plan's insert before delete), or a new
		// card for an issue that has none
		at := laneIndexAfter(db, lane, 1<<30, nil)
		if a.ToIndex != nil {
			at = laneIndexAfter(db, lane, *a.ToIndex, nil)
		}
		var body string
		if sc != nil {
			body = cardBodyAcross(sb, sc, lane.Complete, noteCtx(ctx, src, in.Notes[src]), ctx)
			body = relinkBody(NewLinkIndex(linkFiles(in)), body, src, dest)
			res["from"] = src
		} else {
			body = cardLines(promoteLink(in, ctx, dest, ip, linkLabel(is))+" ^"+ctx.nextBlockID(), lane.Complete, db.Marker, db.Indent, db.EOL)
		}
		ins := insertCardAt(db, lane, at, body)
		before = append(before, rawStep{note: dest, text: dn.Text, edits: []Edit{ins}})
		if sc != nil {
			after = append(after, rawStep{note: src, text: in.Notes[src].Text, edits: deleteCards(sb, []*Card{sc})})
		}
		na := ParseKanban(Apply(dn.Text, []Edit{ins}))
		if l := na.Lanes[lane.Index]; at < len(l.Cards) {
			res["card"] = addrOf(na, l.Cards[at])
		}
	}

	steps := before
	if is != nil {
		res["issue"] = is.path
		res["status"] = lane.Title
		n := in.Notes[is.path]
		ictx := noteCtx(ctx, is.path, n)
		cur := noteMeta(n, ictx)
		if !sameMetaValue(cur["status"], lane.Title) {
			plan := &Plan{}
			withMeta(n.Text, ictx, plan, MetaPatch{Set: map[string]any{"status": lane.Title}})
			steps = append(steps, rawStep{note: is.path, text: n.Text, edits: plan.Edits, meta: plan.Meta, cur: cur})
		}
	}
	steps = append(steps, after...)
	return steps, res, nil
}

// cardBodyAcross is a card's body moving to a lane of another board: the
// checkbox follows a change of Complete-ness (card.move's rule) and the
// first line gains a ^id when it has none.
func cardBodyAcross(b *Board, c *Card, toComplete bool, bctx, ctx *Ctx) string {
	body := cardBody(b, c)
	if b.Lanes[c.Lane].Complete != toComplete {
		if es := checkEdits(b, c, toComplete, bctx); len(es) > 0 {
			n := mustNorm(b.Text, es)
			body = Apply(b.Text, n)[c.Start : c.TextEnd+deltaOf(n)]
		}
	}
	if cardID(b, c) == "" {
		body = appendIDFirstLine(body, ctx.nextBlockID())
	}
	return body
}
