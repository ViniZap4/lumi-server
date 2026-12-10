package ops

// Projects v2 write planners: issue.create / issue.set / issue.move /
// issue.rerank / issue.relink / issue.remap (SPEC-PROJECTS-V2 §7). Every
// write is one planner returning a meta patch per note (external mode)
// or minimal YAML edits (inline mode); all of them are idempotent.

import (
	"encoding/json"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// fileTitle is a title fit for an issue file name: card.promote's rule
// (unsafe characters become spaces), cut at 80 UTF-16 units on a word
// boundary (SPEC-PROJECTS-V2 §3.1).
func fileTitle(s string) string {
	t := strings.TrimSpace(reFileUnsafe.ReplaceAllString(oneLine(s), " "))
	t = strings.Join(strings.Fields(t), " ")
	if len(utf16.Encode([]rune(t))) <= 80 {
		return t
	}
	cut, units := 0, 0
	lastSpace := -1
	for i, r := range t {
		n := 1
		if r > 0xFFFF {
			n = 2
		}
		if units+n > 80 {
			break
		}
		units += n
		cut = i + len(string(r))
		if r == ' ' {
			lastSpace = i
		}
	}
	if lastSpace > 0 && cut < len(t) && t[cut] != ' ' {
		return strings.TrimSpace(t[:lastSpace])
	}
	return strings.TrimSpace(t[:cut])
}

// ---- patches -------------------------------------------------------------------

// patch accumulates the frontmatter change of one note against its
// current values; a key whose new value equals the current one is not
// written (idempotent).
type patch struct {
	cur   map[string]any
	set   map[string]any
	unset map[string]bool
}

func newPatch(cur map[string]any) *patch {
	return &patch{cur: cur, set: map[string]any{}, unset: map[string]bool{}}
}

// put writes k (nil removes it).
func (p *patch) put(k string, v any) {
	delete(p.set, k)
	delete(p.unset, k)
	if v == nil {
		if _, ok := p.cur[k]; ok {
			p.unset[k] = true
		}
		return
	}
	if cv, ok := p.cur[k]; ok && sameMetaValue(cv, v) {
		return
	}
	p.set[k] = v
}

// get is the value k will have after the patch.
func (p *patch) get(k string) (any, bool) {
	if v, ok := p.set[k]; ok {
		return v, true
	}
	if p.unset[k] {
		return nil, false
	}
	v, ok := p.cur[k]
	return v, ok
}

func (p *patch) empty() bool { return len(p.set) == 0 && len(p.unset) == 0 }

func (p *patch) meta() MetaPatch {
	m := MetaPatch{}
	if len(p.set) > 0 {
		m.Set = p.set
	}
	for k := range p.unset {
		m.Unset = append(m.Unset, k)
	}
	sort.Strings(m.Unset)
	return m
}

// step plans the patch on an existing note (nil when nothing changes).
func (b *book) patchStep(p string, pt *patch) *rawStep {
	if pt.empty() {
		return nil
	}
	n := b.in.Notes[p]
	nctx := noteCtx(b.ctx, p, n)
	plan := &Plan{}
	withMeta(n.Text, nctx, plan, pt.meta())
	return &rawStep{note: p, text: n.Text, edits: plan.Edits, meta: plan.Meta, cur: pt.cur}
}

// ---- address helpers -----------------------------------------------------------

func mdPath(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasSuffix(s, ".md") {
		s += ".md"
	}
	return s
}

// findIssue resolves an issue argument: `KEY`, a path, a wikilink or a name.
func (b *book) findIssue(arg string) (*issueRow, *OpError) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return nil, errf(ErrInvalidArgs, "an issue is required")
	}
	if reKeyArg.MatchString(arg) {
		var hits []*issueRow
		for _, r := range b.rows {
			if r.key == arg {
				hits = append(hits, r)
			}
		}
		switch len(hits) {
		case 1:
			return hits[0], nil
		case 0:
		default:
			e := errf(ErrAmbiguous, "the key %s is used by %d issues", arg, len(hits))
			e.Details = map[string]any{"paths": rowPaths(hits)}
			return nil, e
		}
	}
	if r, ok := b.byPath[mdPath(arg)]; ok {
		return r, nil
	}
	if _, ok := b.in.Notes[mdPath(arg)]; ok {
		return nil, errf(ErrWrongKind, "%s is not an issue (lumi: issue)", mdPath(arg))
	}
	res := b.resolve("issue", "", arg)
	switch res.State {
	case RefOK, RefStale:
		return b.byPath[res.Path], nil
	case RefAmbiguous:
		return nil, errf(ErrAmbiguous, "%q matches several issues", arg)
	}
	return nil, errf(ErrNotFound, "issue %q not found", arg)
}

func rowPaths(rs []*issueRow) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.path
	}
	sort.Strings(out)
	return out
}

// findNote resolves a project / cycle / release argument: a path, a
// wikilink or a name (folded stem, title or alias).
func (b *book) findNote(kind, arg string) (*lumiNote, *OpError) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return nil, errf(ErrInvalidArgs, "a %s is required", kind)
	}
	if n := b.noteOf(kind, mdPath(arg)); n != nil {
		return n, nil
	}
	// a path naming a note of another kind is wrong_kind; a bare name is
	// a name, resolved among notes of the kind only (§3.4)
	if _, ok := b.in.Notes[mdPath(arg)]; ok && isPathRef(arg) {
		return nil, errf(ErrWrongKind, "%s is not a %s (lumi: %s)", mdPath(arg), kind, kind)
	}
	res := b.resolve(kind, "", arg)
	switch res.State {
	case RefOK, RefStale:
		return b.noteOf(kind, res.Path), nil
	case RefAmbiguous:
		return nil, errf(ErrAmbiguous, "%q matches several %ss", arg, kind)
	}
	return nil, errf(ErrNotFound, "%s %q not found", kind, arg)
}

// projectTargets resolves membership targets; the overview is refused.
func (b *book) projectTargets(args []string) ([]*lumiNote, *OpError) {
	var out []*lumiNote
	seen := map[string]bool{}
	for _, a := range args {
		n, err := b.findNote("project", a)
		if err != nil {
			return nil, err
		}
		if n.overall {
			return nil, errf(ErrInvalidArgs, "%s is the overview: it is never a membership target", n.path)
		}
		if !seen[n.path] {
			seen[n.path] = true
			out = append(out, n)
		}
	}
	return out, nil
}

// ---- keys ----------------------------------------------------------------------

// nextKey is `<prefix>-<n>` with n = max(issues.seq, highest numeric key
// suffix of the book) + 1; used counts keys already minted in this plan.
func (b *book) nextKey(prefix string, used int) (key string, n int) {
	n = b.maxN
	if b.ctx.Projects != nil && b.ctx.Projects.Seq > n {
		n = b.ctx.Projects.Seq
	}
	n += 1 + used
	return prefix + "-" + strconv.Itoa(n), n
}

func (b *book) prefix() (string, *OpError) {
	p := b.ctx.issuePrefix()
	if !reProjectKey.MatchString(p) {
		return "", errf(ErrInvalidArgs, "issues.prefix %q is not valid (A-Z, 0-9, 2 to 10 characters)", p)
	}
	return p, nil
}

// ---- value helpers -------------------------------------------------------------

func normLabels(in []string) []string {
	out := []string{}
	for _, l := range in {
		l = strings.TrimPrefix(oneLine(l), "#")
		if l != "" && !containsFoldStr(out, l) {
			out = append(out, l)
		}
	}
	return out
}

func anyList(xs []string) []any {
	out := make([]any, len(xs))
	for i, x := range xs {
		out[i] = x
	}
	return out
}

func numberArg(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, x >= 0
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil && f >= 0 && reYAMLNum.MatchString(strings.TrimSpace(x))
	}
	return 0, false
}

type addRemoveArg struct {
	Add    []string `json:"add"`
	Remove []string `json:"remove"`
}

// listValue reads a set-valued field value: a full list, or {add, remove}.
func listValue(v any) (full []string, delta *addRemoveArg, ok bool) {
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			s, isStr := e.(string)
			if !isStr {
				return nil, nil, false
			}
			full = append(full, s)
		}
		if full == nil {
			full = []string{}
		}
		return full, nil, true
	case []string:
		return x, nil, true
	case map[string]any:
		raw, _ := json.Marshal(x)
		var d addRemoveArg
		if decodeArgs(raw, &d) != nil {
			return nil, nil, false
		}
		return nil, &d, true
	}
	return nil, nil, false
}

// ---- parent / type checks ------------------------------------------------------

// ancestors counts the valid ancestors of r.
func (r *issueRow) ancestors() int {
	n := 0
	for cur := r.treeParent; cur != nil && n < 16; cur = cur.treeParent {
		n++
	}
	return n
}

func (b *book) height(r *issueRow, ch map[*issueRow][]*issueRow, depth int) int {
	if depth > 8 {
		return 0
	}
	h := 0
	for _, c := range ch[r] {
		if x := 1 + b.height(c, ch, depth+1); x > h {
			h = x
		}
	}
	return h
}

// checkParent validates `child.parent = parent` against the current
// graph: strictly lower level, no cycle, at most 4 levels in all.
func (b *book) checkParent(child *issueRow, childLevel int, parent *issueRow) *OpError {
	if parent == child {
		return errf(ErrInvalidArgs, "an issue cannot be its own parent")
	}
	if parent.level >= childLevel {
		e := errf(ErrInvalidArgs, "the parent %s (%s) must be of a lower level than the child", parent.key, parent.typ)
		e.Details = map[string]any{"parent": parent.path}
		return e
	}
	seen := map[*issueRow]bool{}
	for cur, n := parent, 0; cur != nil && n < 16; n++ {
		if cur == child {
			return errf(ErrInvalidArgs, "%s is already a descendant of %s: that parent would close a cycle", parent.path, child.path)
		}
		if seen[cur] {
			break
		}
		seen[cur] = true
		if cur.parent == nil || cur.parent.Path == "" {
			break
		}
		cur = b.byPath[cur.parent.Path]
	}
	down := 0
	if child != nil && child.path != "" {
		down = b.height(child, b.children(), 0)
	}
	if parent.ancestors()+1+1+down > 4 {
		return errf(ErrInvalidArgs, "the hierarchy would be deeper than 4 levels")
	}
	return nil
}

// checkTypeChange validates a new level of r against its parent and children.
func (b *book) checkTypeChange(r *issueRow, newLevel int) *OpError {
	if r.parent != nil && r.parent.Path != "" {
		if p := b.byPath[r.parent.Path]; p != nil && p.level >= newLevel {
			e := errf(ErrConflict, "the parent %s would no longer be of a lower level", p.path)
			e.Details = map[string]any{"issue": p.path}
			return e
		}
	}
	for _, c := range b.rows {
		if c.parent != nil && c.parent.Path == r.path && c.level <= newLevel {
			e := errf(ErrConflict, "the child %s would no longer be of a higher level", c.path)
			e.Details = map[string]any{"issue": c.path}
			return e
		}
	}
	return nil
}

// ---- ranking -------------------------------------------------------------------

func rowRank(r *issueRow, assigned map[*issueRow]string) string {
	if v, ok := assigned[r]; ok {
		return v
	}
	return r.rank
}

// placeRank is the rank of an issue (jitter key jk) placed by the before /
// after anchors (§5). self is the moving issue, excluded from the order.
// Rank-less anchors are first ranked at the end of the ranked order; those
// patches are returned as steps. fallback gives the open bounds when no
// anchor is named.
func (b *book) placeRank(self *issueRow, jk, before, after string, fallback func(ord []*issueRow) (lo, hi string)) (string, []rawStep, *OpError) {
	var ord []*issueRow
	for _, r := range b.rows {
		if r != self {
			ord = append(ord, r)
		}
	}
	var extra []rawStep
	assigned := map[*issueRow]string{}
	var lo, hi string
	switch {
	case b.ctx.Neighbors != nil:
		lo, hi = b.ctx.Neighbors.AfterRank, b.ctx.Neighbors.BeforeRank
		if (lo != "" && !ValidRank(lo)) || (hi != "" && !ValidRank(hi)) {
			return "", nil, errf(ErrInvalidArgs, "ctx.neighbors holds an invalid rank")
		}
	case before != "" || after != "":
		var bRow, aRow *issueRow
		var err *OpError
		if before != "" {
			if bRow, err = b.findIssue(before); err != nil {
				return "", nil, err
			}
			if bRow == self {
				return "", nil, errf(ErrInvalidArgs, "an issue cannot be placed relative to itself")
			}
		}
		if after != "" {
			if aRow, err = b.findIssue(after); err != nil {
				return "", nil, err
			}
			if aRow == self {
				return "", nil, errf(ErrInvalidArgs, "an issue cannot be placed relative to itself")
			}
		}
		// rank the rank-less rows up to the farthest anchor
		last := -1
		for i, r := range ord {
			if r == bRow || r == aRow {
				last = i
			}
		}
		if last >= 0 && !ValidRank(ord[last].rank) {
			prev := ""
			first := len(ord)
			for i, r := range ord {
				if !ValidRank(r.rank) {
					first = i
					break
				}
				prev = r.rank
			}
			if last-first+1 > 500 {
				return "", nil, errf(ErrInvalidArgs, "more than 500 issues have no rank: run issue.rerank")
			}
			for i := first; i <= last; i++ {
				rk, rerr := RankBetween(prev, "", ord[i].key+"|"+ord[i].path)
				if rerr != nil {
					return "", nil, errf(ErrInvalidArgs, "no rank left after %s: run issue.rerank", prev)
				}
				assigned[ord[i]] = rk
				prev = rk
				pt := newPatch(ord[i].meta)
				pt.put("rank", rk)
				if st := b.patchStep(ord[i].path, pt); st != nil {
					extra = append(extra, *st)
				}
			}
		}
		idx := func(x *issueRow) int {
			for i, r := range ord {
				if r == x {
					return i
				}
			}
			return -1
		}
		rk := func(i int) string {
			if i < 0 || i >= len(ord) {
				return ""
			}
			if v := rowRank(ord[i], assigned); ValidRank(v) {
				return v
			}
			return ""
		}
		// equal ranks are harmless: the neighbour is the nearest strictly
		// lower / higher rank, so the issue lands next to the whole tie
		below := func(i int, than string) string {
			for j := i - 1; j >= 0; j-- {
				if v := rk(j); v != "" && (than == "" || v < than) {
					return v
				}
			}
			return ""
		}
		above := func(i int, than string) string {
			for j := i + 1; j < len(ord); j++ {
				if v := rk(j); v != "" && v > than {
					return v
				}
			}
			return ""
		}
		switch {
		case bRow != nil && aRow != nil:
			lo, hi = rk(idx(aRow)), rk(idx(bRow))
		case bRow != nil:
			i := idx(bRow)
			hi = rk(i)
			lo = below(i, hi)
		default:
			i := idx(aRow)
			lo = rk(i)
			hi = above(i, lo)
		}
	default:
		lo, hi = fallback(ord)
	}
	if lo != "" && hi != "" && lo >= hi {
		e := errf(ErrStaleAddress, "the anchors are no longer in that order (peers moved them)")
		var fresh []any
		for _, a := range []string{before, after} {
			if a != "" {
				if r, err := b.findIssue(a); err == nil {
					fresh = append(fresh, b.rowView(r))
				}
			}
		}
		e.Details = map[string]any{"fresh": fresh}
		return "", nil, e
	}
	rk, rerr := RankBetween(lo, hi, jk)
	if rerr != nil {
		return "", nil, errf(ErrInvalidArgs, "no rank fits between %q and %q: run issue.rerank", lo, hi)
	}
	return rk, extra, nil
}

// endOfView is the default rank bounds of a new issue: after the last
// issue of the same status category in the first project's view, before
// the next ranked issue of the book (the end of the order when the view
// is empty).
func endOfView(ord []*issueRow, projectPath, cat string) (lo, hi string) {
	idx := -1
	for pass := 0; pass < 2 && idx < 0; pass++ {
		for i, r := range ord {
			if !ValidRank(r.rank) {
				continue
			}
			in := false
			for _, p := range r.projects {
				if p == projectPath {
					in = true
				}
			}
			if in && (pass == 1 || r.category == cat) {
				idx = i
			}
		}
	}
	if idx < 0 {
		for i, r := range ord {
			if ValidRank(r.rank) {
				idx = i
			}
		}
	}
	if idx < 0 {
		return "", ""
	}
	lo = ord[idx].rank
	for _, r := range ord[idx+1:] {
		if ValidRank(r.rank) && r.rank > lo {
			hi = r.rank
			break
		}
	}
	return lo, hi
}

// ---- issue.create --------------------------------------------------------------

// refuseV1Args answers unsupported_model when a v1-only argument is present.
func refuseV1Args(raw json.RawMessage, names ...string) *OpError {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	for _, n := range names {
		if _, ok := m[n]; ok {
			e := errf(ErrUnsupportedModel, "the argument %q belongs to projects.model 1", n)
			e.Details = map[string]any{"arg": n}
			return e
		}
	}
	return nil
}

var rePriority0 = regexp.MustCompile(`^p[0-3]$`)

func closedAtPatch(pt *patch, cat, today string) {
	if CategoryClosed(cat) {
		if v, ok := pt.get("closed_at"); !ok || metaString(map[string]any{"v": v}, "v") == "" {
			pt.put("closed_at", today)
		}
		return
	}
	pt.put("closed_at", nil)
}

// createParams is everything issue creation needs: issue.create fills it
// from its arguments, card.promote on a model-2 book from the card.
type createParams struct {
	title, body, template, folder string
	projects                      []string // names, as given
	projectCtx                    string   // the call's project context
	explicit                      issueFields
	before, after                 string
	noRules                       bool
	vars                          func(np string, v *TemplateVars) // extra template variables (card.promote)
}

func planIssueCreate2(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	if err := refuseV1Args(raw, "board", "lane", "index", "card", "epic", "milestone", "sprint", "target"); err != nil {
		return nil, nil, err
	}
	var a struct {
		Project  string    `json:"project"`
		Projects []string  `json:"projects"`
		Title    string    `json:"title"`
		Type     string    `json:"type"`
		Parent   string    `json:"parent"`
		Status   string    `json:"status"`
		Priority string    `json:"priority"`
		Est      *any      `json:"est"`
		Assignee string    `json:"assignee"`
		Start    string    `json:"start"`
		Due      string    `json:"due"`
		Cycle    string    `json:"cycle"`
		Release  string    `json:"release"`
		Labels   *[]string `json:"labels"`
		Before   string    `json:"before"`
		After    string    `json:"after"`
		Body     string    `json:"body"`
		Template string    `json:"template"`
		Folder   string    `json:"folder"`
		Rules    *bool     `json:"rules"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	cp := createParams{title: a.Title, body: a.Body, template: a.Template, folder: a.Folder,
		projects: a.Projects, projectCtx: a.Project, before: a.Before, after: a.After,
		noRules: a.Rules != nil && !*a.Rules}
	cp.explicit = issueFields{typ: a.Type, status: a.Status, priority: a.Priority, assignee: a.Assignee,
		start: a.Start, due: a.Due, parent: a.Parent, cycle: a.Cycle, release: a.Release}
	if a.Est != nil {
		f, ok := numberArg(*a.Est)
		if !ok {
			return nil, nil, errf(ErrInvalidArgs, "est is a number ≥ 0")
		}
		cp.explicit.est = &f
	}
	if a.Labels != nil {
		ls := normLabels(*a.Labels)
		cp.explicit.labels = &ls
	}
	return b.createIssue(cp)
}

// createIssue plans one new issue note (SPEC-PROJECTS-V2 §3.5, §3.6, §7).
func (b *book) createIssue(cp createParams) ([]rawStep, any, *OpError) {
	in, ctx := b.in, b.ctx
	title := oneLine(cp.title)
	ft := fileTitle(title)
	if title == "" || ft == "" {
		return nil, nil, errf(ErrInvalidArgs, "title is empty")
	}
	ctxProject := cp.projectCtx
	if ctxProject == "" {
		ctxProject = ctx.Project
	}
	names := cp.projects
	if len(names) == 0 && ctxProject != "" {
		names = []string{ctxProject}
	}
	if len(names) == 0 {
		return nil, nil, errf(ErrInvalidArgs, "projects is required (at least one project)")
	}
	projects, err := b.projectTargets(names)
	if err != nil {
		return nil, nil, err
	}
	var warns []string
	// the creation project: the call's context when it is among the final
	// projects, else the first explicit one (§3.6); no other project counts
	ruleProject := projects[0]
	if ctxProject != "" {
		if n, e := b.findNote("project", ctxProject); e == nil {
			for _, p := range projects {
				if p.path == n.path {
					ruleProject = p
				}
			}
		}
	}
	var rules *projectRules
	if !cp.noRules {
		rules = rulesOf(ruleProject, &warns)
	}
	// explicit arguments, validated strictly
	ex := cp.explicit
	if ex.typ != "" {
		t, ok := b.reg.Type(ex.typ)
		if !ok {
			return nil, nil, errf(ErrInvalidArgs, "unknown type %q", ex.typ)
		}
		ex.typ = t.ID
	}
	if ex.status != "" {
		s, ok := b.reg.Status(ex.status)
		if !ok {
			return nil, nil, errf(ErrInvalidArgs, "unknown status %q", ex.status)
		}
		ex.status = s.ID
	}
	if ex.priority != "" && !rePriority0.MatchString(ex.priority) {
		return nil, nil, errf(ErrInvalidArgs, "priority is p0 to p3")
	}
	for _, d := range []struct{ n, v string }{{"start", ex.start}, {"due", ex.due}} {
		if e := optDate(d.n, d.v); e != nil {
			return nil, nil, e
		}
	}
	ex.assignee = strings.TrimPrefix(oneLine(ex.assignee), "@")
	for _, r := range []struct{ kind, arg string }{{"cycle", ex.cycle}, {"release", ex.release}} {
		if r.arg == "" {
			continue
		}
		if _, e := b.findNote(r.kind, r.arg); e != nil {
			return nil, nil, e
		}
	}
	prefix, err := b.prefix()
	if err != nil {
		return nil, nil, err
	}
	key, seq := b.nextKey(prefix, 0)
	// the folder: explicit > rule folder > the default shard (§3.5, §3.6)
	wall := ctx.wallOrToday()
	folder := ""
	switch {
	case cp.folder != "":
		f, ok := renderFolderPattern(cp.folder, ruleProject.stem, wall, ctx)
		if !ok {
			return nil, nil, errf(ErrInvalidArgs, "folder %q is not a valid book folder", cp.folder)
		}
		folder = f
	case rules != nil && rules.folder != "":
		if f, ok := renderFolderPattern(rules.folder, ruleProject.stem, wall, ctx); ok {
			folder = f
		} else {
			warns = append(warns, "folder_invalid:"+ruleProject.stem)
		}
	}
	if folder == "" {
		t, _ := ParseInstant(wall, ctx.TZ)
		folder = shardOf(ctx.folder("issue"), t)
	}
	np, perr := cleanPath(path.Join(folder, key+" "+ft), ".md")
	if perr != nil {
		return nil, nil, perr
	}
	if in.exists(np) {
		return nil, nil, errf(ErrConflict, "%s exists", np)
	}
	// the template: explicit > rule > the book folder rule of the folder (§3.6)
	body := bodyWith(title, cp.body)
	var tmplFields issueFields
	var tmplMeta map[string]any
	tplPath, ruleSource := "", ""
	loadTemplate := func(arg string, soft bool) (bool, *OpError) {
		tp, tn, terr := resolveTemplate(in, arg, ctx)
		if terr == nil && soft && !strings.HasPrefix(tp, ctx.templatesFolder()+"/") {
			warns = append(warns, "template_invalid:"+arg)
			return false, nil
		}
		if terr != nil {
			if soft {
				warns = append(warns, "template_missing:"+arg)
				return false, nil
			}
			return false, terr
		}
		tb, tmeta, tkind := templateParts(tp, tn, ctx)
		if tkind != "markdown" {
			if soft {
				warns = append(warns, "template_invalid:"+arg)
				return false, nil
			}
			return false, errf(ErrInvalidArgs, "the template %s is not a markdown note", tp)
		}
		vars := issueVars(ctx.templateVars(title, folder), key, pmTitle(ruleProject.path, ruleProject.meta))
		if cp.vars != nil {
			cp.vars(np, &vars)
		}
		rendered, cur := renderTemplate(normEOL(tb), vars)
		body = issueBody(rendered, cur, cp.body)
		tmplMeta = renderMeta(tmeta, vars)
		tplPath = tp
		return true, nil
	}
	switch {
	case cp.template != "":
		if _, terr := loadTemplate(cp.template, false); terr != nil {
			return nil, nil, terr
		}
	default:
		loaded := false
		if rules != nil && rules.template != "" {
			loaded, _ = loadTemplate(rules.template, true)
			if loaded {
				ruleSource = ruleProject.path
			}
		}
		if !loaded {
			if r := ctx.matchRule(folder); r != nil && r.Template != "" && (r.Kind == "" || r.Kind == "note") {
				if _, terr := loadTemplate(r.Template, false); terr != nil {
					return nil, nil, terr
				}
				ruleSource = folder
			}
		}
	}
	if tmplMeta != nil {
		tmplFields = b.layerFields(tmplMeta, "template", &warns)
	}
	var ruleFields issueFields
	if rules != nil && rules.defaults != nil {
		ruleFields = b.layerFields(rules.defaults, "default", &warns)
	}
	f := ex.overlay(ruleFields).overlay(tmplFields)
	typ := b.reg.DefaultType()
	if f.typ != "" {
		typ, _ = b.reg.Type(f.typ)
	}
	st := b.reg.DefaultStatus()
	if f.status != "" {
		st, _ = b.reg.Status(f.status)
	}
	var parent *issueRow
	if f.parent != "" {
		p, perr := b.findIssue(f.parent)
		if perr == nil {
			perr = b.checkParent(&issueRow{}, typ.Level, p)
		}
		switch {
		case perr == nil:
			parent = p
		case ex.parent != "":
			return nil, nil, perr
		default:
			warns = append(warns, "default_dropped:parent")
		}
	}
	meta := map[string]any{"lumi": "issue", "title": title, "key": key, "type": typ.ID, "status": st.ID}
	if stamp := ctx.createdAtStamp(); stamp != "" {
		meta["created_at"] = stamp
	}
	links := make([]any, len(projects))
	for i, p := range projects {
		links[i] = refPath(p.path)
	}
	meta["projects"] = links
	if parent != nil {
		meta["parent"] = refPath(parent.path)
	}
	if f.priority != "" {
		meta["priority"] = f.priority
	}
	if f.est != nil {
		meta["est"] = *f.est
	}
	if f.assignee != "" {
		meta["assignee"] = f.assignee
	}
	if f.start != "" {
		meta["start"] = f.start
	}
	if f.due != "" {
		meta["due"] = f.due
	}
	for _, r := range []struct{ field, kind, arg string }{{"cycle", "cycle", f.cycle}, {"release", "release", f.release}} {
		if r.arg == "" {
			continue
		}
		n, e := b.findNote(r.kind, r.arg)
		if e != nil {
			continue
		}
		meta[r.field] = refPath(n.path)
	}
	if f.labels != nil && len(*f.labels) > 0 {
		meta["labels"] = anyList(*f.labels)
	}
	if CategoryClosed(st.Category) {
		meta["closed_at"] = b.today
	}
	rank, extra, rerr := b.placeRank(nil, key, cp.before, cp.after, func(ord []*issueRow) (string, string) {
		return endOfView(ord, projects[0].path, st.Category)
	})
	if rerr != nil {
		return nil, nil, rerr
	}
	meta["rank"] = rank
	// the template's other keys: data, never structure (op-owned keys ignored)
	for k, v := range tmplMeta {
		if _, set := meta[k]; !set && MetaKeys[k] && !opOwnedKeys[k] && !structuredKeys[k] {
			meta[k] = v
		}
	}
	steps := append(extra, createStep(np, "markdown", body, meta, ctx))
	res := map[string]any{"path": np, "key": key, "rank": rank, "seq": seq, "status": st.ID, "type": typ.ID}
	if tplPath != "" {
		res["template"] = tplPath
	}
	if ruleSource != "" {
		res["rule"] = ruleSource
	}
	if len(warns) > 0 {
		res["rule_warnings"] = warns
	}
	return steps, res, nil
}

// structuredKeys are the fields issueFields resolves by precedence; a
// template's copy of them never lands as a plain key.
var structuredKeys = map[string]bool{"type": true, "status": true, "priority": true, "assignee": true,
	"start": true, "due": true, "est": true, "labels": true, "parent": true, "cycle": true,
	"release": true, "projects": true, "title": true}

// ---- issue.set -----------------------------------------------------------------

func planIssueSet2(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Issue string `json:"issue"`
		Field string `json:"field"`
		Value any    `json:"value"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	switch a.Field {
	case "epic", "milestone", "sprint", "target", "tags":
		e := errf(ErrUnsupportedModel, "the field %q belongs to projects.model 1", a.Field)
		e.Details = map[string]any{"field": a.Field}
		return nil, nil, e
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	r, err := b.findIssue(a.Issue)
	if err != nil {
		return nil, nil, err
	}
	pt := newPatch(r.meta)
	res := map[string]any{"issue": r.path, "field": a.Field}
	var created []rawStep
	if err := b.setField(r, a.Field, a.Value, pt, res, &created); err != nil {
		return nil, nil, err
	}
	var steps []rawStep
	if st := b.patchStep(r.path, pt); st != nil {
		steps = append(steps, *st)
	}
	res["changed"] = len(steps) > 0
	return steps, res, nil
}

// setField applies one issue.set field to pt.
func (b *book) setField(r *issueRow, field string, v any, pt *patch, res map[string]any, _ *[]rawStep) *OpError {
	str := func() (string, bool) { s, ok := v.(string); return oneLine(s), ok }
	switch field {
	case "title":
		s, ok := str()
		if !ok || s == "" {
			return errf(ErrInvalidArgs, "title is a non-empty string")
		}
		pt.put("title", s)
	case "type":
		s, ok := str()
		if !ok || s == "" {
			return errf(ErrInvalidArgs, "type is required (it cannot be unset)")
		}
		t, known := b.reg.Type(s)
		if !known {
			return errf(ErrInvalidArgs, "unknown type %q", s)
		}
		if err := b.checkTypeChange(r, t.Level); err != nil {
			return err
		}
		pt.put("type", t.ID)
	case "status":
		s, ok := str()
		if !ok || s == "" {
			return errf(ErrInvalidArgs, "status is required (it cannot be unset)")
		}
		st, known := b.reg.Status(s)
		if !known {
			return errf(ErrInvalidArgs, "unknown status %q", s)
		}
		// SPEC-QUADRO-VIVO §4.1/§5: flow_policy block and the trail
		if err := statusWrite(b.ctx, b.ctx.FlowPolicy, b.reg, r.meta, pt, r.status, st, b.today); err != nil {
			return err
		}
		res["status"] = st.ID
	case "priority":
		if v == nil {
			pt.put("priority", nil)
			break
		}
		s, ok := str()
		if !ok || !rePriority0.MatchString(s) {
			return errf(ErrInvalidArgs, "priority is p0 to p3")
		}
		pt.put("priority", s)
	case "est":
		if v == nil {
			pt.put("est", nil)
			break
		}
		f, ok := numberArg(v)
		if !ok {
			return errf(ErrInvalidArgs, "est is a number ≥ 0")
		}
		pt.put("est", f)
	case "assignee":
		if v == nil {
			pt.put("assignee", nil)
			break
		}
		s, ok := str()
		s = strings.TrimPrefix(s, "@")
		if !ok || s == "" {
			return errf(ErrInvalidArgs, "assignee is a username")
		}
		pt.put("assignee", s)
	case "start", "due":
		if v == nil {
			pt.put(field, nil)
			break
		}
		s, ok := str()
		if !ok || !isoDate(s) {
			return errf(ErrInvalidArgs, "%s must be YYYY-MM-DD", field)
		}
		pt.put(field, s)
	case "labels":
		if v == nil {
			pt.put("labels", nil)
			break
		}
		full, delta, ok := listValue(v)
		if !ok {
			return errf(ErrInvalidArgs, "labels is a list or {add, remove}")
		}
		var next []string
		if delta != nil {
			next = append(next, r.labels...)
			for _, l := range normLabels(delta.Remove) {
				var kept []string
				for _, x := range next {
					if foldName(x) != foldName(l) {
						kept = append(kept, x)
					}
				}
				next = kept
			}
			for _, l := range normLabels(delta.Add) {
				if !containsFoldStr(next, l) {
					next = append(next, l)
				}
			}
		} else {
			next = normLabels(full)
		}
		if len(next) == 0 {
			pt.put("labels", nil)
		} else {
			pt.put("labels", anyList(next))
		}
	case "cycle", "release":
		if v == nil {
			pt.put(field, nil)
			break
		}
		s, ok := str()
		if !ok || s == "" {
			return errf(ErrInvalidArgs, "%s is a note reference", field)
		}
		n, err := b.findNote(field, s)
		if err != nil {
			return err
		}
		b.putRef(pt, field, r.path, field, n.path)
	case "parent":
		if v == nil {
			pt.put("parent", nil)
			break
		}
		s, ok := str()
		if !ok || s == "" {
			return errf(ErrInvalidArgs, "parent is an issue reference")
		}
		p, err := b.findIssue(s)
		if err != nil {
			return err
		}
		if err := b.checkParent(r, r.level, p); err != nil {
			return err
		}
		b.putRef(pt, "issue", r.path, "parent", p.path)
	case "projects":
		full, delta, ok := listValue(v)
		if !ok {
			return errf(ErrInvalidArgs, "projects is a list or {add, remove}")
		}
		// current entries keep their raw text; membership is by resolved path
		type ent struct{ raw, path string }
		var cur []ent
		for _, raw := range r.projectsRaw {
			res := b.resolve("project", r.path, raw)
			cur = append(cur, ent{raw: raw, path: res.Path})
		}
		var next []ent
		if delta != nil {
			removeAt, err := b.projectPaths(delta.Remove, true)
			if err != nil {
				return err
			}
			for _, e := range cur {
				if e.path != "" && removeAt[e.path] {
					continue
				}
				next = append(next, e)
			}
			adds, err := b.projectTargets(delta.Add)
			if err != nil {
				return err
			}
			for _, n := range adds {
				dup := false
				for _, e := range next {
					if e.path == n.path {
						dup = true
					}
				}
				if !dup {
					next = append(next, ent{raw: refPath(n.path), path: n.path})
				}
			}
		} else {
			ts, err := b.projectTargets(full)
			if err != nil {
				return err
			}
			for _, n := range ts {
				raw := refPath(n.path)
				for _, e := range cur {
					if e.path == n.path {
						raw = e.raw
					}
				}
				next = append(next, ent{raw: raw, path: n.path})
			}
		}
		if len(next) == 0 {
			return errf(ErrInvalidArgs, "an issue keeps at least one project")
		}
		// the list is one value: when its membership changes, every
		// resolvable entry is written as the canonical path (§3.4);
		// unresolvable ones stay as written
		changed := len(next) != len(cur)
		for i := 0; !changed && i < len(next); i++ {
			changed = next[i].path != cur[i].path || next[i].raw != cur[i].raw
		}
		out := make([]any, len(next))
		for i, e := range next {
			out[i] = e.raw
			if changed && e.path != "" {
				out[i] = refPath(e.path)
			}
		}
		if !changed {
			for i, e := range cur {
				out[i] = e.raw
			}
		}
		pt.put("projects", out)
	case "key":
		if v != nil {
			return errf(ErrInvalidArgs, "key can only be unset (null) to get a fresh key")
		}
		prefix, err := b.prefix()
		if err != nil {
			return err
		}
		key, seq := b.nextKey(prefix, 0)
		pt.put("key", key)
		res["key"], res["seq"] = key, seq
	default:
		return errf(ErrInvalidArgs, "field %q cannot be set on an issue", field)
	}
	return nil
}

// projectPaths resolves project references for removal; a reference that
// does not resolve is ignored when lenient.
func (b *book) projectPaths(args []string, lenient bool) (map[string]bool, *OpError) {
	out := map[string]bool{}
	for _, a := range args {
		n, err := b.findNote("project", a)
		if err != nil {
			if lenient && (err.Code == ErrNotFound) {
				continue
			}
			return nil, err
		}
		out[n.path] = true
	}
	return out, nil
}

// ---- issue.move ----------------------------------------------------------------

func planIssueMove2(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	if err := refuseV1Args(raw, "card", "from", "board", "to_lane", "to_index"); err != nil {
		return nil, nil, err
	}
	var a struct {
		Issue  string `json:"issue"`
		Status string `json:"status"`
		Before string `json:"before"`
		After  string `json:"after"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if a.Status == "" && a.Before == "" && a.After == "" {
		return nil, nil, errf(ErrInvalidArgs, "issue.move needs a status or a before / after anchor")
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	r, err := b.findIssue(a.Issue)
	if err != nil {
		return nil, nil, err
	}
	pt := newPatch(r.meta)
	res := map[string]any{"issue": r.path, "key": r.key}
	var steps []rawStep
	if a.Status != "" {
		st, ok := b.reg.Status(a.Status)
		if !ok {
			return nil, nil, errf(ErrInvalidArgs, "unknown status %q", a.Status)
		}
		// SPEC-QUADRO-VIVO §4.1/§5: flow_policy block and the trail
		if err := statusWrite(ctx, ctx.FlowPolicy, b.reg, r.meta, pt, r.status, st, b.today); err != nil {
			return nil, nil, err
		}
		res["status"] = st.ID
	}
	if a.Before != "" || a.After != "" || ctx.Neighbors != nil {
		rank, extra, rerr := b.placeRank(r, r.key+"|"+r.path, a.Before, a.After, nil)
		if rerr != nil {
			return nil, nil, rerr
		}
		steps = append(steps, extra...)
		pt.put("rank", rank)
		res["rank"] = rank
	}
	if st := b.patchStep(r.path, pt); st != nil {
		steps = append(steps, *st)
	}
	res["changed"] = len(steps) > 0
	return steps, res, nil
}

// ---- issue.rerank --------------------------------------------------------------

const bulkLimit = 500

func planIssueRerank(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		After string `json:"after"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	rows := make([]RankRow, len(b.rows))
	for i, r := range b.rows {
		rows[i] = RankRow{Path: r.path, Key: r.key, Rank: r.rank}
	}
	start := 0
	if a.After != "" {
		start = len(rows)
		for i, r := range rows {
			if r.Path == a.After {
				start = i + 1
			}
		}
	}
	var steps []rawStep
	lastIdx := -1
	idxOf := map[string]int{}
	for i, r := range rows {
		idxOf[r.Path] = i
	}
	for _, w := range RerankPlan(rows, start, bulkLimit) {
		for i, p := range w.Paths {
			pt := newPatch(b.byPath[p].meta)
			pt.put("rank", w.Ranks[i])
			if st := b.patchStep(p, pt); st != nil {
				steps = append(steps, *st)
			}
			lastIdx = idxOf[p]
		}
	}
	res := map[string]any{"rewritten": len(steps)}
	if lastIdx >= 0 && len(RerankPlan(rows, lastIdx+1, 1)) > 0 {
		res["next"] = rows[lastIdx].Path
	}
	return steps, res, nil
}

// ---- issue.relink --------------------------------------------------------------

func planIssueRelink(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		After string `json:"after"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	paths := make([]string, 0, len(b.rows))
	for _, r := range b.rows {
		paths = append(paths, r.path)
	}
	sort.Strings(paths)
	var steps []rawStep
	rewrote, next := 0, ""
	for _, p := range paths {
		if a.After != "" && p <= a.After {
			continue
		}
		r := b.byPath[p]
		pt := newPatch(r.meta)
		b.relinkRow(r, pt)
		if st := b.patchStep(p, pt); st != nil {
			if rewrote == bulkLimit {
				next = steps[len(steps)-1].note
				break
			}
			steps = append(steps, *st)
			rewrote++
		}
	}
	res := map[string]any{"rewritten": rewrote}
	if next != "" {
		res["next"] = next
	}
	return steps, res, nil
}

// relinkRow rewrites the stale references of r to the canonical book-relative path (§3.4).
func (b *book) relinkRow(r *issueRow, pt *patch) {
	if len(r.projectsRaw) > 0 {
		out := make([]any, len(r.projectsRaw))
		changed := false
		for i, raw := range r.projectsRaw {
			out[i] = raw
			if res := b.resolve("project", r.path, raw); res.State == RefStale {
				out[i] = refPath(res.Path)
				changed = true
			}
		}
		if changed {
			pt.put("projects", out)
		}
	}
	for _, f := range []struct{ field, kind, raw string }{{"parent", "issue", r.parentRaw}, {"cycle", "cycle", r.cycleRaw}, {"release", "release", r.releaseRaw}} {
		if f.raw == "" {
			continue
		}
		if res := b.resolve(f.kind, r.path, f.raw); res.State == RefStale {
			pt.put(f.field, refPath(res.Path))
		}
	}
}

// ---- issue.remap ---------------------------------------------------------------

func planIssueRemap(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Field string `json:"field"`
		From  string `json:"from"`
		To    string `json:"to"`
		After string `json:"after"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if a.Field != "status" && a.Field != "type" {
		return nil, nil, errf(ErrInvalidArgs, "field is status or type")
	}
	if strings.TrimSpace(a.From) == "" {
		return nil, nil, errf(ErrInvalidArgs, "from is required")
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	var to string
	var toStatus IssueStatus
	if a.Field == "status" {
		s, ok := b.reg.Status(a.To)
		if !ok {
			return nil, nil, errf(ErrInvalidArgs, "unknown status %q", a.To)
		}
		to, toStatus = s.ID, s
	} else {
		t, ok := b.reg.Type(a.To)
		if !ok {
			return nil, nil, errf(ErrInvalidArgs, "unknown type %q", a.To)
		}
		to = t.ID
	}
	paths := make([]string, 0, len(b.rows))
	for _, r := range b.rows {
		paths = append(paths, r.path)
	}
	sort.Strings(paths)
	var steps []rawStep
	next := ""
	for _, p := range paths {
		if a.After != "" && p <= a.After {
			continue
		}
		r := b.byPath[p]
		cur := r.status
		if a.Field == "type" {
			cur = r.typ
		}
		if cur != a.From || cur == to {
			continue
		}
		if len(steps) == bulkLimit {
			next = steps[len(steps)-1].note
			break
		}
		pt := newPatch(r.meta)
		pt.put(a.Field, to)
		if a.Field == "status" {
			closedAtPatch(pt, toStatus.Category, b.today)
		}
		if st := b.patchStep(p, pt); st != nil {
			steps = append(steps, *st)
		}
	}
	res := map[string]any{"rewritten": len(steps), "field": a.Field, "from": a.From, "to": to}
	if next != "" {
		res["next"] = next
	}
	return steps, res, nil
}
