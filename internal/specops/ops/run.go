package ops

import (
	"encoding/json"
	"sort"
)

type planner func(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError)

// single-note planners, by registry name.
var planners = map[string]planner{
	"note.read":          planNoteRead,
	"note.outline":       planNoteOutline,
	"note.append":        planNoteAppend,
	"note.edit":          planNoteEdit,
	"note.meta.set":      planNoteMetaSet,
	"task.toggle":        planTaskToggle,
	"task.add":           planTaskAdd,
	"task.edit":          planTaskEdit,
	"task.delete":        planTaskDelete,
	"board.read":         planBoardRead,
	"card.add":           planCardAdd,
	"card.edit":          planCardEdit,
	"card.toggle":        planCardToggle,
	"card.move":          planCardMove,
	"card.delete":        planCardDelete,
	"card.archive":       planCardArchive,
	"card.setMeta":       planCardSetMeta,
	"lane.add":           planLaneAdd,
	"lane.rename":        planLaneRename,
	"lane.move":          planLaneMove,
	"lane.delete":        planLaneDelete,
	"lane.setWip":        planLaneSetWip,
	"board.settings.set": planBoardSettingsSet,
	"sprint.status":      v1OnlySingle(planSprintStatus),
	"canvas.read":        planCanvasRead,
	"canvas.node.add":    planCanvasNodeAdd,
	"canvas.node.update": planCanvasNodeUpdate,
	"canvas.node.remove": planCanvasNodeRemove,
	"canvas.edge.add":    planCanvasEdgeAdd,
	"canvas.edge.remove": planCanvasEdgeRemove,
	"canvas.group":       planCanvasGroup,
	"canvas.layout":      planCanvasLayout,
	"outline.add":        planOutlineAdd,
	"outline.indent": func(t string, r json.RawMessage, c *Ctx) (*Plan, *OpError) {
		return planOutlineIndent(t, r, c, false)
	},
	"outline.outdent": func(t string, r json.RawMessage, c *Ctx) (*Plan, *OpError) {
		return planOutlineIndent(t, r, c, true)
	},
	"outline.move": planOutlineMove,
	// SPEC-DATES
	"date.set": planDateSet,
	// SPEC-TEMPLATES
	"template.insert": planTemplateInsert,
	// SPEC-PROJECTS
	"task.setStatus": planTaskSetStatus,
	"card.setStatus": planCardSetStatus,
	// SPEC-QUADRO-VIVO
	"task.progress":       planTaskProgress,
	"card.task.setStatus": planCardTaskSetStatus,
	"board.flow.set":      planBoardFlowSet,
	"comment.list":        planCommentList,
	"comment.add":         planCommentAdd,
	"comment.reply":       planCommentReply,
	"comment.resolve":     planCommentResolve,
	"comment.reopen":      planCommentReopen,
	"comment.edit":        planCommentEdit,
	"comment.delete":      planCommentDelete,
	// SPEC-PROJECTS §3.4 (issue links, 1.12.0)
	"issue.link.add":    planIssueLinkAdd,
	"issue.link.remove": planIssueLinkRemove,
}

// multi-note planners, by registry name.
var multiPlanners = map[string]multiPlanner{
	"note.create":    planNoteCreate,
	"note.move":      planNoteMoveAliased,
	"links.convert":  planLinksConvert,
	"board.create":   planBoardCreate,
	"canvas.create":  planCanvasCreate,
	"card.promote":   planCardPromote,
	"sprint.create":  v1Only(planSprintCreate),
	"sprint.plan":    v1Only(planSprintPlan),
	"sprint.close":   v1Only(planSprintClose),
	"project.create": byModel(planProjectCreate, planProjectCreate2),
	"project.list":   byModel(planProjectList, planProjectList2),
	"project.status": byModel(planProjectStatus, planProjectStatus2),
	// SPEC-DATES
	"agenda.read": planAgendaRead,
	"daily.open":  planDailyOpen,
	// SPEC-TEMPLATES
	"template.list": planTemplateList,
	"task.promote":  planTaskPromote,
	// SPEC-PROJECTS
	"milestone.create": v1Only(planMilestoneCreate),
	"epic.create":      v1Only(planEpicCreate),
	"issue.create":     byModel(planIssueCreate, planIssueCreate2),
	"issue.set":        byModel(planIssueSet, planIssueSet2),
	"issue.move":       byModel(planIssueMove, planIssueMove2),
	"roadmap.read":     byModel(planRoadmapRead, planRoadmapRead2),
	"issue.list":       byModel(planIssueList, planIssueList2),
	// SPEC-PROJECTS-V2 (projects.model 2 only)
	"issue.rerank":    v2Only(planIssueRerank),
	"issue.relink":    v2Only(planIssueRelink),
	"issue.remap":     v2Only(planIssueRemap),
	"issue.adopt":     v2Only(planIssueAdopt),
	"issue.release":   v2Only(planIssueRelease),
	"issue.relocate":  v2Only(planIssueRelocate),
	"project.set":     v2Only(planProjectSet),
	"cycle.create":    v2Only(planCycleCreate),
	"cycle.set":       v2Only(planCycleSet),
	"cycle.plan":      v2Only(planCyclePlan),
	"cycle.close":     v2Only(planCycleClose),
	"cycle.summary":   v2Only(planCycleSummary),
	"cycle.report":    v2Only(planCycleReport),
	"release.create":  v2Only(planReleaseCreate),
	"release.set":     v2Only(planReleaseSet),
	"project.migrate": planProjectMigrate,
}

// byModel picks the planner by the book's projects.model: the v1 planner
// (SPEC-PROJECTS) unless ctx.projects.model is 2 (SPEC-PROJECTS-V2).
func byModel(v1, v2 multiPlanner) multiPlanner {
	return func(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
		if ctx.model2() {
			return v2(in, raw, ctx)
		}
		return v1(in, raw, ctx)
	}
}

// v2Only is a planner that exists only on model-2 books.
func v2Only(p multiPlanner) multiPlanner {
	return func(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
		if !ctx.model2() {
			return nil, nil, errf(ErrUnsupportedModel, "this op needs projects.model 2")
		}
		return p(in, raw, ctx)
	}
}

// v1Only is a v1 multi-note planner: a model-2 book answers unsupported_model.
func v1Only(p multiPlanner) multiPlanner {
	return func(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
		if ctx.model2() {
			return nil, nil, errf(ErrUnsupportedModel, "this op belongs to projects.model 1")
		}
		return p(in, raw, ctx)
	}
}

func v1OnlySingle(p planner) planner {
	return func(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
		if ctx.model2() {
			return nil, errf(ErrUnsupportedModel, "this op belongs to projects.model 1")
		}
		return p(text, raw, ctx)
	}
}

// Planners lists every op this package plans, sorted.
func Planners() (single, multi []string) {
	for k := range planners {
		single = append(single, k)
	}
	for k := range multiPlanners {
		multi = append(multi, k)
	}
	sort.Strings(single)
	sort.Strings(multi)
	return
}

// IsMulti reports whether name is a multi-note op.
func IsMulti(name string) bool { _, ok := multiPlanners[name]; return ok }

// Run plans a single-note op against text. A failed plan returns an
// *OpError and no edits.
func Run(name, text string, args json.RawMessage, ctx Ctx) (*Output, *OpError) {
	p, ok := planners[name]
	if !ok {
		return nil, errf(ErrUnknownOp, "unknown op %q", name)
	}
	if ctx.Frontmatter == "" {
		ctx.Frontmatter = FrontmatterExternal
	}
	if ctx.Frontmatter != FrontmatterExternal && ctx.Frontmatter != FrontmatterInline {
		return nil, errf(ErrInvalidArgs, "ctx.frontmatter must be external or inline")
	}
	if err := checkLinkStyle(ctx); err != nil {
		return nil, err
	}
	if ctx.Frontmatter == FrontmatterInline {
		ctx.text = text
	}
	plan, err := p(text, args, &ctx)
	if err != nil {
		return nil, err
	}
	es, nerr := Normalize(text, plan.Edits)
	if nerr != nil {
		return nil, errf("internal", "planner produced bad edits: %v", nerr)
	}
	out := &Output{Edits: ToWire(text, es), Result: plan.Result}
	out.Inverse = ToWire(Apply(text, es), Inverse(text, es))
	if !plan.Meta.empty() {
		out.Meta = plan.Meta
		out.MetaInverse = metaInverse(ctx.Meta, *plan.Meta)
	}
	return out, nil
}

// RunMulti plans a multi-note op.
func RunMulti(name string, in MultiIn, args json.RawMessage, ctx Ctx) (*MultiOutput, *OpError) {
	p, ok := multiPlanners[name]
	if !ok {
		return nil, errf(ErrUnknownOp, "unknown op %q", name)
	}
	if ctx.Frontmatter == "" {
		ctx.Frontmatter = FrontmatterExternal
	}
	if err := checkLinkStyle(ctx); err != nil {
		return nil, err
	}
	if in.Notes == nil {
		in.Notes = map[string]NoteIn{}
	}
	steps, res, err := p(&in, args, &ctx)
	if err != nil {
		return nil, err
	}
	ws, werr := wireSteps(&in, steps)
	if werr != nil {
		return nil, werr
	}
	return &MultiOutput{Steps: ws, Result: res}, nil
}

// wireSteps lowers planned steps into wire form (UTF-16 edits with their
// inverses and meta inverses) against the book `in`.
func wireSteps(in *MultiIn, steps []rawStep) ([]Step, *OpError) {
	out := []Step{}
	for _, s := range steps {
		es, nerr := Normalize(s.text, s.edits)
		if nerr != nil {
			return nil, errf("internal", "planner produced bad edits for %s: %v", s.note, nerr)
		}
		st := Step{Note: s.note, Create: s.create, MoveTo: s.moveTo, Kind: s.kind, Edits: ToWire(s.text, es),
			Inverse: ToWire(Apply(s.text, es), Inverse(s.text, es))}
		if !s.meta.empty() {
			st.Meta = s.meta
			if !s.create {
				cur := s.cur
				if cur == nil {
					cur = in.Notes[s.note].Meta
				}
				st.MetaInverse = metaInverse(cur, *s.meta)
			}
		}
		out = append(out, st)
	}
	return out, nil
}

func checkLinkStyle(ctx Ctx) *OpError {
	switch ctx.LinkStyle {
	case "", LinkStyleMarkdown, LinkStyleWiki:
		return nil
	}
	return errf(ErrInvalidArgs, "ctx.link_style must be markdown or wiki")
}

// RunOnNote plans op for one note of a concurrency pair: a single-note op
// runs on text; a multi-note op runs over notes and yields the edits of
// its step on note (none when it does not touch it). Used by the
// concurrency vectors (ops/vectors, `note` + `notes`).
func RunOnNote(name, text string, args json.RawMessage, ctx Ctx, notes map[string]NoteIn, note string) (*Output, *OpError) {
	if !IsMulti(name) {
		return Run(name, text, args, ctx)
	}
	if n, ok := notes[note]; !ok || n.Text != text {
		return nil, errf(ErrInvalidArgs, "concurrency pair: notes[%q] must hold the input", note)
	}
	out, err := RunMulti(name, MultiIn{Notes: notes}, args, ctx)
	if err != nil {
		return nil, err
	}
	o := &Output{Edits: []WireEdit{}, Inverse: []WireEdit{}, Result: out.Result}
	for _, s := range out.Steps {
		if s.Note == note && !s.Create {
			o.Edits, o.Inverse = s.Edits, s.Inverse
		}
	}
	return o, nil
}
