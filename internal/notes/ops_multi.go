package notes

// Multi-note ops (docs/SPEC-OPS.md §4.4, §10.2 step 4): creates and
// cross-note moves. Steps run in the planner's order (insert before
// delete); each step is one note's atomic apply. A step after the first
// failing leaves the earlier ones applied (a duplicated card, never a lost
// one) and the op reports the failure with details.applied_steps.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

// errStepBase: the note changed between planning and applying a step.
var errStepBase = errors.New("ops: step base changed")

// listAllNotes returns every note of the vault.
func (s *Service) listAllNotes(ctx context.Context, vaultID uuid.UUID) ([]domain.Note, error) {
	const page = 1000
	var out []domain.Note
	for off := 0; ; off += page {
		ns, err := s.notes.ListForVault(ctx, vaultID, page, off)
		if err != nil {
			return nil, err
		}
		out = append(out, ns...)
		if len(ns) < page || len(out) > 100000 {
			return out, nil
		}
	}
}

// multiNeededPaths lists the notes a multi-note op reads (the planner
// fails with not_found for a note it is not handed): the notes its args
// name, every project.md (project keys, project.list), a project's
// backlog and sprints (project.status) and the backlogs above a sprint
// (sprint.plan/close default backlog).
func multiNeededPaths(name string, raw json.RawMessage, all []string) []string {
	var a map[string]any
	_ = json.Unmarshal(raw, &a)
	str := func(k string) string { v, _ := a[k].(string); return strings.TrimSpace(v) }
	set := map[string]bool{}
	for _, k := range []string{"sprint", "backlog", "next", "board", "note", "from"} {
		if v := str(k); v != "" {
			set[v] = true
		}
	}
	sprint := str("sprint")
	proj := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(str("project"), "/"), "project.md"), "/")
	if proj == "." {
		proj = ""
	}
	wide := proj != "" || str("project") != ""
	if anchor := projectAnchor(name, str); anchor != "" {
		// issue.set / issue.move find their project above the issue (or,
		// for issue.move, above the board holding the card)
		// a project at the book root reads the whole book, like the
		// planners' projectRoot (bounded by maxMultiNotes)
		proj = issueProjectDir(anchor, all)
		wide = proj != "" || hasPath(all, "project.md")
	}
	for _, p := range all {
		base := path.Base(p)
		switch {
		case base == "project.md":
			set[p] = true
		case base == "backlog.md" && sprint != "" && strings.HasPrefix(sprint, path.Dir(p)+"/"):
			set[p] = true
		case base == "backlog.md" && path.Dir(p) == "." && sprint != "":
			set[p] = true
		}
		if projectWideOps[name] && wide {
			// SPEC-PROJECTS: every note of the project folder (backlog,
			// sprints, milestones, epics, issues). A project at the book
			// root reads the whole book (bounded by maxMultiNotes).
			if proj == "" || strings.HasPrefix(p, proj+"/") {
				set[p] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	return out
}

// projectWideOps read a whole project folder (docs/SPEC-PROJECTS.md).
// Every multi op taking a `project` or an `issue` is here unless
// projectFileOps lists it (TestProjectWideOpsCoverRegistry keeps the two
// in step with the registry).
var projectWideOps = map[string]bool{
	"project.status": true, "roadmap.read": true, "milestone.create": true, "epic.create": true,
	"issue.create": true, "issue.set": true, "issue.list": true, "issue.move": true,
}

// projectAnchor is the path an op locates its project from when it takes
// no `project`: the issue (issue.set, issue.move) or the board holding the
// card (issue.move with card + from).
func projectAnchor(name string, str func(string) string) string {
	switch name {
	case "issue.set":
		return str("issue")
	case "issue.move":
		if v := str("issue"); v != "" {
			return v
		}
		return str("from")
	}
	return ""
}

func hasPath(all []string, p string) bool {
	for _, x := range all {
		if x == p {
			return true
		}
	}
	return false
}

// projectFileOps take a `project` but read only its project.md (every
// project.md is always handed over).
//
// project.set and project.migrate are projects-v2 ops: they are planned over
// the issue index (ops_projects.go), so on the legacy reader they only reach
// the planner that answers unsupported_model.
//
// cycle.summary and cycle.report (1.13.0) are model-2 reads over the index
// too: a model-1 book reaches only the planner's unsupported_model.
var projectFileOps = map[string]bool{"sprint.create": true, "project.set": true, "project.migrate": true, "issue.adopt": true, "issue.release": true, "card.promote": true,
	"cycle.summary": true, "cycle.report": true}

// issueProjectDir is the folder above an issue holding project.md (up to
// three levels, like the planners' projectRoot), or "".
func issueProjectDir(issue string, all []string) string {
	if issue == "" {
		return ""
	}
	has := make(map[string]bool, len(all))
	for _, p := range all {
		has[p] = true
	}
	d := path.Dir(issue)
	for i := 0; i < 3 && d != "." && d != "/"; i++ {
		if has[d+"/project.md"] {
			return d
		}
		d = path.Dir(d)
	}
	return ""
}

// execMulti runs one multi-note op.
func (rs *runState) execMulti(ctx context.Context, c checkedOp) {
	if c.call.Op == "issue.list" {
		if since, isSync, bad := sinceArg(c.call.Args); isSync {
			if bad {
				rs.fail(c.idx, c.call, newOpError(ops.ErrInvalidArgs, map[string]any{"reason": "since is a vault seq (a non-negative integer)"}))
				return
			}
			rs.execIssueSince(ctx, c, since)
			return
		}
	}
	flow := rs.projectsFlow(c.call.Op)
	if flow == flowRefuse {
		rs.fail(c.idx, c.call, newOpError(ops.ErrUnsupportedModel, map[string]any{"projects_model": rs.bs.ProjectsModel()}))
		return
	}
	if flow != flowLegacy && !c.reg.Read {
		// keys (issues.seq) and ranks are minted from the current rows:
		// one writer at a time per book (SPEC-PROJECTS-V2 §5, §7)
		defer rs.s.lockProjects(rs.vaultID)()
	}
	const attempts = 3
	for try := 0; ; try++ {
		retry := rs.execMultiOnce(ctx, c)
		if !retry {
			return
		}
		if try+1 >= attempts {
			rs.fail(c.idx, c.call, newOpError(ops.ErrStaleAddress, map[string]any{"reason": "the notes kept changing; read again"}))
			return
		}
	}
}

// execMultiOnce plans and applies; it returns true when the first step
// found its note changed since planning (nothing applied: replan).
func (rs *runState) execMultiOnce(ctx context.Context, c checkedOp) bool {
	s := rs.s
	flow := rs.projectsFlow(c.call.Op)
	var (
		all    []domain.Note
		byPath map[string]domain.Note
		paths  []string
		view   *issueView
		pre    []string
	)
	release := func() {
		if view != nil {
			view.Release()
		}
	}
	defer release()
	if flow == flowIndex && movesLinks(c) {
		// the notes that move and the notes linking to them: found before
		// the plan, without holding the index
		var oe *OpError
		if pre, oe = rs.relocateNeeds(ctx, c); oe != nil {
			rs.fail(c.idx, c.call, oe)
			return false
		}
	}
	if flow == flowIndex || flow == flowMigrate {
		// the index answers: no walk of the book's notes (the migration, a
		// one-off, still lists them for titles)
		var err error
		if view, err = s.issueView(ctx, rs.vaultID); err != nil {
			rs.fail(c.idx, c.call, newOpError(codeInternal, nil))
			return false
		}
		byPath, paths = view.ByPath, view.Paths
		if flow == flowMigrate {
			if all, err = s.listAllNotes(ctx, rs.vaultID); err != nil {
				rs.fail(c.idx, c.call, newOpError(codeInternal, nil))
				return false
			}
		}
	} else {
		var err error
		all, err = s.listAllNotes(ctx, rs.vaultID)
		if err != nil {
			rs.fail(c.idx, c.call, newOpError(codeInternal, nil))
			return false
		}
		byPath = make(map[string]domain.Note, len(all))
		paths = make([]string, 0, len(all))
		for _, n := range all {
			byPath[n.Path] = n
			paths = append(paths, n.Path)
		}
	}
	args := c.call.Args
	var need []string
	in := ops.MultiIn{Notes: map[string]ops.NoteIn{}, Paths: paths}
	epochs := map[string]string{}
	limit := maxMultiNotes
	pctx := rs.planCtx()
	if flow != flowLegacy {
		rs.freshProjects(ctx, &pctx)
		if !c.reg.Read && mintsKey(c) && s.followerCheck != nil && s.followerCheck(ctx, rs.vaultID) {
			rs.fail(c.idx, c.call, newOpError(codeForbidden, map[string]any{"reason": "federated follower: the home server mints issue keys"}))
			return false
		}
	}
	guard, err := rs.newTemplateGuard(ctx, c.call.Op, c.call.Args)
	if err != nil {
		rs.fail(c.idx, c.call, newOpError(codeInternal, nil))
		return false
	}
	copied := flow == flowMigrate
	if flow != flowLegacy {
		var oe *OpError
		if in, need, oe = rs.projectsInput(ctx, c, flow, view, all, byPath, pre, guard == nil); oe != nil {
			rs.fail(c.idx, c.call, oe)
			return false
		}
		limit = maxProjectsRead
	} else if linkOps[c.call.Op] {
		var oe *OpError
		if in, args, epochs, oe = rs.linkInput(ctx, c, all, byPath); oe != nil {
			rs.fail(c.idx, c.call, oe)
			return false
		}
	} else {
		need = multiNeededPaths(c.call.Op, c.call.Args, paths)
		need = append(need, rs.templatePaths(c.call.Op, c.call.Args, byPath, paths, guard == nil)...)
	}
	if len(need) > limit {
		rs.fail(c.idx, c.call, newOpError(ops.ErrInvalidArgs, map[string]any{"reason": fmt.Sprintf("the op would read more than %d notes", limit)}))
		return false
	}
	load := func(p string) error {
		n, ok := byPath[p]
		if !ok {
			return nil
		}
		front, err := s.noteFront(ctx, rs.vaultID, n)
		if err != nil {
			return err
		}
		text, _, cur, err := s.readText(ctx, rs.vaultID, n.ID)
		if err != nil {
			return err
		}
		if view != nil && !copied {
			// the rows are the index's own: text goes in a private copy
			in.Notes, copied = view.copyNotes(), true
		}
		nin := ops.NoteIn{Text: text, Kind: opKind(p, front), Meta: jsonMeta(front)}
		if !n.CreatedAt.IsZero() {
			nin.CreatedAt = n.CreatedAt.Format(time.RFC3339)
		}
		in.Notes[p] = nin
		epochs[p] = cur.CRDTEpoch
		return nil
	}
	for _, p := range need {
		if err := load(p); err != nil {
			rs.fail(c.idx, c.call, newOpError(codeInternal, nil))
			return false
		}
	}
	pctx.Seed = rs.seed(c.idx)
	plan, skipped, dest := true, false, ""
	var out *ops.MultiOutput
	var oe *ops.OpError
	if guard != nil {
		// Where does the note go? Planned without the settings' templates;
		// a plan that fails or creates nothing is the answer as it is.
		out, oe = runMultiPlanner(c.call.Op, in, args, withoutTemplates(pctx))
		if oe == nil {
			dest = createdPath(out)
		}
		if plan = dest != ""; plan {
			var tpl string
			pctx, tpl, skipped = guard.decide(pctx, dest, byPath, in.Notes)
			if tpl != "" {
				if err := load(tpl); err != nil {
					rs.fail(c.idx, c.call, newOpError(codeInternal, nil))
					return false
				}
				need = append(need, tpl)
			}
			if view != nil {
				in.Notes = guard.projectRules(pctx, dest, in.Notes)
			}
		}
	}
	if plan {
		out, oe = runMultiPlanner(c.call.Op, in, args, pctx)
	}
	if oe == nil && dest != "" && createdPath(out) != dest {
		// The template was allowed for dest, not for where the note goes.
		rs.fail(c.idx, c.call, newOpError(codeInternal, nil))
		return false
	}
	if oe != nil {
		rs.fail(c.idx, c.call, fromPlanError(oe))
		return false
	}
	if c.call.Op == "issue.list" && view != nil {
		// task counts from the index (SPEC-QUADRO-VIVO §6.3)
		rs.addTaskCounts(out.Result, view)
	}
	running := map[string]string{}
	loaded := map[string]bool{}
	if view == nil {
		for p, n := range in.Notes {
			running[p] = n.Text
			loaded[p] = flow == flowLegacy
		}
	} else {
		// index flows: the notes the plan names are resolved now, under the
		// read lock; the apply below runs on this small map, never on the
		// index's own
		local := make(map[string]domain.Note, len(out.Steps)+len(need))
		for _, p := range need {
			if n, ok := byPath[p]; ok {
				local[p] = n
				running[p] = in.Notes[p].Text
			}
		}
		for _, st := range out.Steps {
			if n, ok := byPath[st.Note]; ok {
				local[st.Note] = n
			}
		}
		byPath = local
		release()
	}
	for _, p := range need {
		loaded[p] = true
	}
	if res, ok := out.Result.(map[string]any); ok && skipped && res["template"] == nil {
		// a template of the settings was left out: said without its path
		res["template_skipped"] = true
	}
	result := OpResult{OK: true, Op: c.call.Op, Result: out.Result}
	withEdits := rs.req.DryRun || rs.req.IncludeEdits
	stepResult := func(st ops.Step) StepResult {
		sr := StepResult{Note: st.Note, Create: st.Create, MoveTo: st.MoveTo, Kind: st.Kind}
		if withEdits {
			e, inv := st.Edits, st.Inverse
			sr.Edits, sr.Inverse, sr.Meta, sr.MetaInverse = &e, &inv, st.Meta, st.MetaInverse
		}
		return sr
	}
	if rs.req.DryRun || len(out.Steps) == 0 {
		for _, st := range out.Steps {
			sr := stepResult(st)
			if n, ok := byPath[st.Note]; ok {
				sr.ID, sr.CRDTEpoch = n.ID, epochs[st.Note]
			}
			result.Steps = append(result.Steps, sr)
		}
		rs.results[c.idx] = result
		return false
	}

	// Folder write access is checked for every step before the first one
	// is applied: a plan that names a note the caller sees but cannot
	// write (a read-level restricted folder) is refused whole, never half
	// applied (cycle.close over such an issue closes nothing).
	for _, st := range out.Steps {
		target := st.Note
		if !st.Create {
			n, ok := byPath[st.Note]
			if !ok {
				continue // the step itself answers not_found
			}
			target = n.Path
		}
		denied := requireWrite(ctx, rs.vaultID, target) != nil
		if !denied && st.MoveTo != "" {
			denied = requireWrite(ctx, rs.vaultID, st.MoveTo) != nil
		}
		if denied {
			rs.fail(c.idx, c.call, newOpError(codeFolderDenied, map[string]any{"applied_steps": 0, "failed_note": st.Note}))
			return false
		}
	}
	if flow != flowLegacy {
		// the key counter moves before anything is written: a key lost to a
		// failed apply is skipped, never handed out twice
		if err := rs.raiseSeq(ctx, out.Steps); err != nil {
			rs.fail(c.idx, c.call, newOpError(codeInternal, nil))
			return false
		}
	}
	for k, st := range out.Steps {
		sr := stepResult(st)
		var entry csEntry
		var err error
		if flow != flowLegacy && !loaded[st.Note] && !st.Create && (len(st.Edits) > 0 || st.MoveTo != "") {
			// an index row carries no text: read it for a step that edits it
			if n, ok := byPath[st.Note]; ok {
				if text, _, _, rerr := s.readText(ctx, rs.vaultID, n.ID); rerr == nil {
					running[st.Note], loaded[st.Note] = text, true
				}
			}
		}
		if st.MoveTo != "" {
			entry, err = rs.applyMoveStep(ctx, st, byPath, running)
		} else {
			entry, err = rs.applyStep(ctx, st, byPath, running)
		}
		if err != nil {
			if k == 0 && errors.Is(err, errStepBase) {
				return true
			}
			code := codeInternal
			var oe *OpError
			switch {
			case errors.As(err, &oe):
				code = oe.Code
			case errors.Is(err, errStepBase):
				code = ops.ErrStaleAddress
			case errors.Is(err, errCreateBusy):
				code = codeUnavailable
			case errors.Is(err, domain.ErrConflict):
				code = ops.ErrConflict
			case errors.Is(err, domain.ErrNotFound):
				code = ops.ErrNotFound
			case errors.Is(err, domain.ErrMirrorReadOnly):
				code = codeMirrorReadOnly
			case errors.Is(err, folders.ErrFolderDeclassify):
				code = codeFolderDeclassify
			case errors.Is(err, folders.ErrFolderDenied):
				code = codeFolderDenied
			case errors.Is(err, domain.ErrValidation):
				code = ops.ErrInvalidArgs
			}
			e := newOpError(code, map[string]any{"applied_steps": k, "failed_note": st.Note})
			rs.fail(c.idx, c.call, e)
			rs.results[c.idx].Steps = result.Steps
			return false
		}
		sr.ID, sr.CRDTEpoch = entry.NoteID, entry.Epoch
		result.Steps = append(result.Steps, sr)
		rs.entries = append(rs.entries, entry)
		rs.csOps = append(rs.csOps, csOp{Op: c.call.Op, NoteID: entry.NoteID, Path: entry.Path, Address: opAddress(args)})
		rs.touch(entry.NoteID)
		if next, err := ops.ApplyWire(running[st.Note], st.Edits); err == nil {
			key := st.Note
			if st.MoveTo != "" {
				key = st.MoveTo
			}
			running[key] = next
		}
	}
	if flow == flowMigrate && finishedMigration(out.Result) {
		if err := rs.finishMigration(ctx); err != nil {
			rs.fail(c.idx, c.call, newOpError(codeInternal, map[string]any{"reason": "projects.model not written", "applied_steps": len(out.Steps)}))
			rs.results[c.idx].Steps = result.Steps
			return false
		}
	}
	rs.results[c.idx] = result
	return false
}

// applyStep applies one step of a multi plan and returns its changeset
// entry.
func (rs *runState) applyStep(ctx context.Context, st ops.Step, byPath map[string]domain.Note, running map[string]string) (csEntry, error) {
	s := rs.s
	pd, ok := s.docs.(plannedDocs)
	if !ok {
		return csEntry{}, newOpError(codeCRDTUnavailable, nil)
	}
	var n domain.Note
	base := ""
	if st.Create {
		created, err := s.createForOp(ctx, rs.vaultID, st.Note, st.Kind, st.Meta, rs.caller)
		if err != nil {
			return csEntry{}, err
		}
		n = created
		byPath[st.Note] = n
	} else {
		var ok bool
		if n, ok = byPath[st.Note]; !ok {
			return csEntry{}, newOpError(ops.ErrNotFound, nil)
		}
		if err := requireWrite(ctx, rs.vaultID, n.Path); err != nil {
			return csEntry{}, newOpError(codeFolderDenied, nil)
		}
		base = running[st.Note]
	}
	edits := toCRDTEdits(st.Edits)
	if len(edits) > 0 {
		_, err := pd.ApplyPlannedSeq(ctx, rs.vaultID, n.ID, func(text string) ([][]crdt.Edit, error) {
			if text != base {
				return nil, errStepBase
			}
			return [][]crdt.Edit{edits}, nil
		}, wsync.ApplyOptions{
			Actor: rs.caller.UserID, Origin: rs.caller.Origin, Mirror: wsync.MirrorNow, ChangesetID: rs.csID,
		})
		if err != nil {
			if st.Create {
				// A created note whose body could not be written is removed
				// again rather than left empty.
				_ = s.deleteInternal(ctx, rs.vaultID, n.ID, rs.caller.UserID, rs.caller.IP, rs.caller.UA, true)
			}
			return csEntry{}, err
		}
	}
	entry := csEntry{NoteID: n.ID, Path: n.Path, Created: st.Create,
		Batches: [][]csEdit{csBatch(st.Edits, st.Inverse)}}
	if st.Meta != nil && !st.Create {
		if err := s.applyMetaPatch(ctx, rs.vaultID, n.ID, st.Meta, rs.caller); err != nil {
			return csEntry{}, err
		}
		entry.MetaInverse = st.MetaInverse
	}
	if cur, err := s.notes.Get(ctx, rs.vaultID, n.ID); err == nil {
		entry.Epoch = cur.CRDTEpoch
	}
	return entry, nil
}

// createForOp creates an empty note at relPath for a create step: the id
// is the slug of the file name (canvas: see newNoteID), the
// frontmatter is meta (external mode) plus the server's id, title and
// timestamps. The body is then written by the step's edits with the op
// origin, so the creation is in the changeset.
func (s *Service) createForOp(ctx context.Context, vaultID uuid.UUID, relPath, kind string, meta *ops.MetaPatch, caller OpsCaller) (domain.Note, error) {
	cleaned, err := validateNoteRelPath(relPath)
	if err != nil {
		return domain.Note{}, newOpError(ops.ErrInvalidArgs, map[string]any{"reason": err.Error()})
	}
	if err := requireWrite(ctx, vaultID, cleaned); err != nil {
		return domain.Note{}, newOpError(codeFolderDenied, nil)
	}
	unlock, err := s.lockCreate(ctx, vaultID)
	if err != nil {
		return domain.Note{}, err
	}
	defer unlock()
	if _, err := s.rawNotes.GetByPath(ctx, vaultID, cleaned); err == nil {
		return domain.Note{}, newOpError(ops.ErrConflict, map[string]any{"path": cleaned})
	} else if !errors.Is(err, domain.ErrNotFound) {
		return domain.Note{}, err
	}
	v, err := s.vaults.GetByID(ctx, vaultID)
	if err != nil {
		return domain.Note{}, err
	}
	noteKind := domain.NoteKindOf(cleaned)
	id, err := s.newNoteID(ctx, vaultID, cleaned)
	if err != nil {
		return domain.Note{}, err
	}
	title := domain.NoteStem(cleaned)
	now := s.now().UTC()
	front := map[string]any{}
	if noteKind != domain.NoteKindCanvas {
		front = map[string]any{
			"id": id, "created_at": now.Format(time.RFC3339), "updated_at": now.Format(time.RFC3339),
		}
		if meta != nil {
			for k, val := range meta.Set {
				if frontWritable(k) {
					front[k] = val
				}
			}
		}
		if t, ok := front["title"].(string); ok && strings.TrimSpace(t) != "" {
			title = strings.TrimSpace(t)
		}
		front["title"] = title
	}
	s.suppressFSEvent(v.Slug, cleaned)
	if err := s.fs.WriteNote(v.Slug, cleaned, front, nil); err != nil {
		return domain.Note{}, fmt.Errorf("write note: %w", err)
	}
	note := domain.Note{ID: id, VaultID: vaultID, Path: cleaned, Title: title, CreatedAt: now, UpdatedAt: now, CRDTEpoch: domain.NewCRDTEpoch()}
	seq, err := s.notes.Upsert(ctx, note)
	if err != nil {
		s.dropCreatedFile(ctx, v, cleaned)
		return domain.Note{}, err
	}
	if s.crdt != nil {
		s.dropLiveDoc(vaultID, id)
		if _, err := s.crdt.InitFromTextEpoch(ctx, vaultID, id, "", note.CRDTEpoch, caller.UserID, "snapshot-init"); err != nil {
			_ = s.deleteMeta(context.WithoutCancel(ctx), vaultID, id)
			s.dropCreatedFile(ctx, v, cleaned)
			return domain.Note{}, fmt.Errorf("seed crdt: %w", err)
		}
	}
	unlock()
	if fresh, err := s.notes.Get(ctx, vaultID, id); err == nil {
		note = fresh
		seq = max(seq, fresh.ChangeSeq)
	}
	s.publishHead(vaultID, seq)
	if s.fedNotify != nil {
		s.fedNotify.NoteCreated(vaultID, id, cleaned, title)
	}
	_ = kind
	s.recordAudit(ctx, caller.UserID, vaultID, domain.ActionNoteCreate, caller.IP, caller.UA, map[string]any{
		"note_id": id, "path": cleaned, "title": title, "source": caller.Origin,
	})
	return note, nil
}
