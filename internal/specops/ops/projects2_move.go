package ops

import "encoding/json"

// planNoteMoveAliased is note.move; on a model-2 book, moving a project,
// cycle or release note also appends the old file stem to its `aliases`,
// so the name stage of reference resolution keeps resolving every issue
// that points at it (SPEC-PROJECTS-V2 §3.4).
func planNoteMoveAliased(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	steps, res, err := planNoteMove(in, raw, ctx)
	if err != nil || !ctx.model2() {
		return steps, res, err
	}
	for i := range steps {
		st := &steps[i]
		if st.moveTo == "" {
			continue
		}
		n := in.Notes[st.note]
		meta := noteMeta(n, ctx)
		switch k, _ := meta["lumi"].(string); k {
		case "project", "cycle", "release":
		default:
			continue
		}
		oldStem, newStem := linkStem(st.note), linkStem(st.moveTo)
		aliases := stringList(meta["aliases"])
		if oldStem == newStem || containsFoldStr(aliases, oldStem) {
			continue
		}
		pt := newPatch(meta)
		pt.put("aliases", anyList(append(aliases, oldStem)))
		plan := &Plan{}
		withMeta(n.Text, noteCtx(ctx, st.note, n), plan, pt.meta())
		st.edits = append(st.edits, plan.Edits...)
		if plan.Meta != nil {
			if st.meta != nil { // the moved note's own reference rewrites
				for k, v := range st.meta.Set {
					plan.Meta.Set[k] = v
				}
			}
			st.meta, st.cur = plan.Meta, meta
		}
	}
	return steps, res, nil
}
