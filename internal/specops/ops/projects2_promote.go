package ops

import "strings"

// promote2 is card.promote's input once the card is read (model 2).
type promote2 struct {
	board, folder, template string
	projects                []string
	project, typ            string
	title, content, plain   string
	kept                    []string
}

// promoteToIssue2 is card.promote on a model-2 book (SPEC-PROJECTS-V2
// §7): the card becomes a v2 issue (`lumi: issue`, type, status from the
// card's lane, projects, rank, sharded path or the project rule's folder)
// instead of a v1 `<KEY>-<n>` note, and the card turns into a link to it
// exactly as in model 1. The projects come from the call (`projects` or
// `project`, the picker); there is no v1 project folder to read them from.
func promoteToIssue2(in *MultiIn, ctx *Ctx, p promote2, bd *Board, bn NoteIn, bctx *Ctx, c *Card) ([]rawStep, any, *OpError) {
	bk, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	cont := ""
	if parts := strings.SplitN(c.Text, "\n", 2); len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
		cont = strings.TrimRight(parts[1], " \t\n") + "\n"
	}
	m := metaOf(p.content)
	cp := createParams{title: p.title, body: cont, template: p.template, folder: p.folder,
		projects: p.projects, projectCtx: p.project}
	cp.explicit.typ = p.typ
	cp.explicit.due = m.Due
	if len(m.Assignees) > 0 {
		cp.explicit.assignee = m.Assignees[0]
	}
	// the card's lane names the status when the registry knows it
	if lane := bd.Lanes[c.Lane].Title; lane != "" {
		if s, ok := bk.reg.Status(lane); ok {
			cp.explicit.status = s.ID
		}
	}
	id := cardID(bd, c)
	if id == "" {
		id = bctx.nextBlockID()
		ctx.idn = bctx.idn
	}
	cp.vars = func(np string, v *TemplateVars) {
		v.Task = strings.Join(strings.Fields(p.plain), " ")
		v.Source = sourceLink(in, ctx, np, p.board, agendaNoteTitle(p.board, noteMeta(bn, bctx)), id)
	}
	steps, res, cerr := bk.createIssue(cp)
	if cerr != nil {
		return nil, nil, cerr
	}
	out := res.(map[string]any)
	np := out["path"].(string)
	link := promoteLink(in, ctx, p.board, np, p.title)
	repl := link
	if len(p.kept) > 0 {
		repl += " " + strings.Join(p.kept, " ")
	}
	repl += " ^" + id
	var es []Edit
	if e, ok := DiffRange(bd.Text[c.TextStart:c.TextEnd], repl, c.TextStart); ok {
		es = append(es, e)
	}
	steps = append(steps, rawStep{note: p.board, text: bn.Text, edits: es})
	out["note"], out["link"] = np, link
	out["card"] = CardAddr{ID: id, Lane: bd.Lanes[c.Lane].Title, H: Hash(bd.Text[c.Start:c.TextStart] + repl), I: c.Index}
	return steps, out, nil
}
