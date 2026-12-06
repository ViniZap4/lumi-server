package notes

// Projects v2 through the executor (docs/SPEC-PROJECTS-V2.md §5, §7, §9):
// the planners of lumi-spec (`go/ops/projects2*.go`) are handed rows from
// the issue index instead of note text, run under the book's projects lock
// (issue keys from `issues.seq`, ranks from the current order), and their
// frontmatter patches are planned here against the files' current YAML,
// never in a client (a stale ctx.meta would turn a list add into a clobber).

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// extraCaps are capabilities an op needs beyond the registry's: they
// change the book's model or the meaning of its registries (§7 "AI
// agents" (3)), so they need vault.manage, which no `lpk_` token ever
// holds (domain.InAgentHardFloor).
var extraCaps = map[string][]string{
	"project.migrate": {string(domain.CapVaultManage)},
	"issue.remap":     {string(domain.CapVaultManage)},
}

// opCaps is an op's registry caps plus extraCaps.
func opCaps(o *specops.Op) []string {
	if x := extraCaps[o.Name]; len(x) > 0 {
		return append(append([]string(nil), o.Caps...), x...)
	}
	return o.Caps
}

// indexOps are the multi-note ops planned over the issue index on a
// model-2 book.
var indexOps = map[string]bool{
	"issue.create": true, "issue.set": true, "issue.move": true, "issue.list": true,
	"issue.rerank": true, "issue.relink": true, "issue.remap": true,
	"project.create": true, "project.list": true, "project.status": true, "project.set": true,
	"roadmap.read": true,
	"cycle.create": true, "cycle.set": true, "cycle.plan": true, "cycle.close": true,
	"release.create": true, "release.set": true,
}

// v1OnlyMulti are the v1 project ops: a model-2 book answers
// unsupported_model before reading anything.
var v1OnlyMulti = map[string]bool{
	"milestone.create": true, "epic.create": true, "sprint.create": true, "sprint.plan": true, "sprint.close": true,
}

// projectsFlow tells how a multi-note op gets its input.
type projectsFlow int

const (
	flowLegacy  projectsFlow = iota // the v1 reader (multiNeededPaths)
	flowIndex                       // rows from the issue index
	flowMigrate                     // index rows + the text of the v1 project folders
	flowRefuse                      // unsupported_model, nothing is read
)

func (rs *runState) projectsFlow(op string) projectsFlow {
	model2 := rs.bs.ProjectsModel() == 2
	switch {
	case op == "project.migrate":
		if model2 {
			return flowRefuse
		}
		return flowMigrate
	case model2 && v1OnlyMulti[op]:
		return flowRefuse
	case model2 && indexOps[op]:
		return flowIndex
	}
	return flowLegacy
}

func projectsConfig(b domain.BookSettings) *ops.ProjectsConfig {
	if b.Projects == nil && b.Issues == nil {
		return nil
	}
	c := &ops.ProjectsConfig{Model: b.ProjectsModel()}
	if p := b.Projects; p != nil {
		c.Overview = p.Overview
		if p.Folders != nil {
			f := ops.ProjectFolders(*p.Folders)
			c.Folders = &f
		}
	}
	if i := b.Issues; i != nil {
		c.Prefix, c.Seq = i.Prefix, i.Seq
	}
	return c
}

func issueStatuses(b domain.BookSettings) []ops.IssueStatus {
	if len(b.IssueStatuses) == 0 {
		return nil
	}
	out := make([]ops.IssueStatus, len(b.IssueStatuses))
	for i, s := range b.IssueStatuses {
		out[i] = ops.IssueStatus(s)
	}
	return out
}

func issueTypes(b domain.BookSettings) []ops.IssueType {
	if len(b.IssueTypes) == 0 {
		return nil
	}
	out := make([]ops.IssueType, len(b.IssueTypes))
	for i, s := range b.IssueTypes {
		out[i] = ops.IssueType(s)
	}
	return out
}

// mintsKey reports whether the call can mint an issue key: those ops are
// refused on a federated follower (the home server owns the counter).
func mintsKey(c checkedOp) bool {
	switch c.call.Op {
	case "issue.create", "project.migrate":
		return true
	case "issue.set":
		var a struct {
			Field string `json:"field"`
		}
		_ = json.Unmarshal(c.call.Args, &a)
		return a.Field == "key"
	}
	return false
}

// projectsInput is the planner input of an index or migrate flow: the
// index rows, every path of the book, and the notes whose text the op also
// needs (returned as `need`, read by the caller like any multi op's notes).
func (rs *runState) projectsInput(ctx context.Context, c checkedOp, flow projectsFlow, all []domain.Note, byPath map[string]domain.Note, paths []string) (ops.MultiIn, []string, *OpError) {
	rows, err := rs.s.issueRows(ctx, rs.vaultID, all)
	if err != nil {
		return ops.MultiIn{}, nil, newOpError(codeInternal, nil)
	}
	in := ops.MultiIn{Notes: rows, Paths: paths}
	var need []string
	switch {
	case flow == flowMigrate:
		// the v1 project folders (boards, issues, milestones, epics, sprints)
		dirs := map[string]bool{}
		for _, p := range v1ProjectPaths(rows, projectsFolderOf(rs.bs)) {
			dirs[path.Dir(p)] = true
		}
		for _, p := range paths {
			if dirHas(dirs, p) {
				need = append(need, p)
			}
		}
		// merge targets: the release and cycle notes a conversion appends
		// sections to or compares against
		for p, n := range rows {
			if k, _ := n.Meta["lumi"].(string); (k == "release" || k == "cycle") && !dirHas(dirs, p) {
				need = append(need, p)
			}
		}
		// every other markdown note: its title, for link labels (book-wide
		// link planning, like note.move)
		for _, n := range all {
			if _, ok := in.Notes[n.Path]; !ok && strings.HasSuffix(strings.ToLower(n.Path), domain.NoteExtMarkdown) {
				in.Notes[n.Path] = ops.NoteIn{Meta: titleMeta(n)}
			}
		}
		var a struct {
			Finish bool `json:"finish"`
		}
		_ = json.Unmarshal(c.call.Args, &a)
		if a.Finish {
			// finish moves each project.md: the notes whose links name it are
			// rewritten, so their text is read too (candidates by file content,
			// as note.move filters them)
			more, err := rs.linkCandidates(ctx, rows, all, need)
			if err != nil {
				return in, nil, newOpError(codeInternal, nil)
			}
			need = append(need, more...)
		}
		if len(need) > maxProjectsRead {
			return in, nil, newOpError(ops.ErrInvalidArgs, map[string]any{"reason": fmt.Sprintf("the v1 projects hold more than %d notes", maxProjectsRead)})
		}
	case templateOps[c.call.Op]:
		need = rs.templatePaths(c.call.Op, c.call.Args, byPath, paths)
	}
	return in, need, nil
}

// freshProjects re-reads the book settings under the projects lock and
// puts them in the planning context (the counter may have moved since the
// request started).
func (rs *runState) freshProjects(ctx context.Context, pctx *ops.Ctx) {
	rs.bs = rs.s.settingsFor(ctx, rs.vaultID)
	pctx.Projects = projectsConfig(rs.bs)
	pctx.IssueStatuses = issueStatuses(rs.bs)
	pctx.IssueTypes = issueTypes(rs.bs)
}

var reKeyNum = func(k string) int {
	_, n, ok := ops.SplitKey(k)
	if !ok || len(n) > 12 {
		return 0
	}
	v, _ := strconv.Atoi(n)
	return v
}

// highestKey is the largest numeric key suffix a plan writes (issues it
// creates or renumbers): the new floor of issues.seq.
func highestKey(steps []ops.Step) int {
	hi := 0
	for _, st := range steps {
		if st.Meta == nil {
			continue
		}
		if k, ok := st.Meta.Set["key"].(string); ok {
			hi = max(hi, reKeyNum(k))
		}
	}
	return hi
}

// raiseSeq persists issues.seq before the steps are applied, so a key
// minted by a failed apply is skipped, never reused.
func (rs *runState) raiseSeq(ctx context.Context, steps []ops.Step) error {
	hi := highestKey(steps)
	if hi == 0 {
		return nil
	}
	w, ok := rs.s.bookSettings.(SettingsWriter)
	if !ok {
		return nil
	}
	return w.RaiseIssueSeq(ctx, rs.vaultID, hi)
}

// finishedMigration reports a project.migrate finish result.
func finishedMigration(result any) bool {
	m, ok := result.(map[string]any)
	if !ok {
		return false
	}
	st, _ := m["settings"].(map[string]any)
	if st == nil {
		return false
	}
	return fmt.Sprint(st["projects.model"]) == "2"
}

// finishMigration flips projects.model to 2 after a finish applied (the
// changeset keeps the old model for its revert) and audits it.
func (rs *runState) finishMigration(ctx context.Context) error {
	w, ok := rs.s.bookSettings.(SettingsWriter)
	if !ok {
		return nil
	}
	if err := w.SetProjectsModel(ctx, rs.vaultID, 2); err != nil {
		return err
	}
	one := 1
	rs.modelFrom = &one
	rs.s.recordAudit(ctx, rs.caller.UserID, rs.vaultID, domain.ActionBookSettingsSet, rs.caller.IP, rs.caller.UA,
		map[string]any{"projects": true, "model": 2, "source": rs.caller.Origin})
	return nil
}

// linkCandidates are the markdown notes outside `have` whose file holds a
// link that may name a v1 project note (its stem or its title): the notes a
// finish may rewrite.
func (rs *runState) linkCandidates(ctx context.Context, rows map[string]ops.NoteIn, all []domain.Note, have []string) ([]string, error) {
	v, err := rs.s.vaults.GetByID(ctx, rs.vaultID)
	if err != nil {
		return nil, err
	}
	skip := map[string]bool{}
	for _, p := range have {
		skip[p] = true
	}
	var needles []string
	for _, p := range v1ProjectPaths(rows, projectsFolderOf(rs.bs)) {
		needles = append(needles, foldLink(stemOf(p)))
		if t, _ := rows[p].Meta["title"].(string); t != "" {
			needles = append(needles, foldLink(t))
		}
	}
	var out []string
	for _, n := range all {
		if skip[n.Path] || !strings.HasSuffix(strings.ToLower(n.Path), domain.NoteExtMarkdown) {
			continue
		}
		_, body, rerr := rs.s.fs.ReadNote(v.Slug, n.Path)
		if rerr != nil {
			continue
		}
		f := foldLink(string(body))
		if !strings.Contains(f, "[[") && !strings.Contains(f, "](") {
			continue
		}
		for _, nd := range needles {
			if nd != "" && strings.Contains(f, nd) {
				out = append(out, n.Path)
				break
			}
		}
	}
	return out, nil
}

// dirHas reports whether p lies under one of the directories (".": all).
func dirHas(dirs map[string]bool, p string) bool {
	for d := range dirs {
		if d == "." || strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

// agentBulkNotes is the cumulative number of distinct notes a run may
// write before a person confirms (SPEC-PROJECTS-V2 §7 "AI agents" (2)):
// counted over the whole run, so splitting a bulk edit into small requests
// does not avoid it.
const agentBulkNotes = 20

// RunNotesStore is the optional part of the ops store that lists the notes
// an agent run has already written (pg.OpsStore).
type RunNotesStore interface {
	RunNoteIDs(ctx context.Context, tokenID uuid.UUID, runID string) ([]string, error)
}

// agentBulk reports whether an agent request would take its run past
// agentBulkNotes distinct notes. Only the model-2 project write ops can
// reach many notes in one request, so only those are planned (as a dry
// run, nothing applied) to count the notes they would touch.
func (s *Service) agentBulk(ctx context.Context, vaultID uuid.UUID, caller OpsCaller, a *domain.AgentContext, req OpsRequest, checked []checkedOp) bool {
	var writes []checkedOp
	for _, c := range checked {
		if !c.reg.Read && indexOps[c.call.Op] {
			writes = append(writes, c)
		}
	}
	if len(writes) == 0 {
		return false
	}
	dry := req
	dry.DryRun = true
	rs := s.newRunState(ctx, vaultID, caller, dry, len(checked))
	if rs.bs.ProjectsModel() != 2 {
		return false
	}
	distinct := map[string]bool{}
	if st, ok := s.ops.store.(RunNotesStore); ok && a.RunID != "" {
		if ids, err := st.RunNoteIDs(ctx, a.Token.ID, a.RunID); err == nil {
			for _, id := range ids {
				distinct[id] = true
			}
		}
	}
	for _, c := range writes {
		rs.execMulti(ctx, c)
		for _, sr := range rs.results[c.idx].Steps {
			if sr.ID != "" {
				distinct[sr.ID] = true
			} else {
				distinct["new:"+sr.Note] = true
			}
		}
	}
	return len(distinct) > agentBulkNotes
}
