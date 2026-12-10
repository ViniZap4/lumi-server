package ops

// Project management (docs/SPEC-PROJECTS.md): milestones, epics and
// issues over plain markdown + frontmatter, and the project-wide reads
// (project.status, roadmap.read). Layout of a project folder:
//
//	<P>/project.md              lumi: project, key, status, owner, cadence, workflow, start, target
//	<P>/backlog.md              board (Ideias | Pronto | Refinar)
//	<P>/sprints/<name>.md       board, lumi: sprint, start, end, goal, capacity, status
//	<P>/milestones/<name>.md    lumi: milestone, due, status, goal
//	<P>/epicos/<name>.md        lumi: epic, status, milestone (link), owner, color, start, target
//	<P>/notas/<KEY>-<n> <t>.md  lumi: issue, status, assignee, est, due, epic, milestone, priority, labels
//
// Links between them are markdown links (or wikilinks) in frontmatter
// values, resolved with the shared resolver (links.go). An issue's sprint
// and lane are where its card is: the first card of a board whose first
// line links to the issue. Computed values are never written.

import (
	"encoding/json"
	"math"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Folders inside a project (SPEC-PROJECTS §1).
const (
	ProjectSprints    = "sprints"
	ProjectMilestones = "milestones"
	ProjectEpics      = "epicos"
	ProjectIssues     = "notas"
)

// closedWords are the frontmatter statuses that close a note: an issue,
// an epic, a milestone or any dated note of the agenda (SPEC-PROJECTS §1,
// SPEC-DATES §3.2). Compared folded (FoldStatus): case and accents do not
// matter, so "Concluída", "concluida" and "CONCLUÍDA" all close.
var closedWords = map[string]bool{
	"done": true, "closed": true, "feito": true, "feita": true,
	"concluido": true, "concluida": true, "fechado": true, "fechada": true,
	"resolvido": true, "resolvida": true,
	"cancelado": true, "cancelada": true, "canceled": true, "cancelled": true,
	"arquivado": true, "arquivada": true,
}

// FoldStatus is a status compared case- and accent-insensitively: the
// canonical decomposition (NFD) without its combining marks, lowercased,
// trimmed.
func FoldStatus(s string) string {
	d := NFDKey(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range d {
		if ccc(r) == 0 {
			b.WriteRune(r)
		}
	}
	return strings.ToLower(b.String())
}

// StatusCloses reports whether a note's frontmatter status closes it: one
// of closedWords, or the last (Complete) lane of its project's workflow
// (folded alike). The agenda and project.status share it.
func StatusCloses(status string, workflow []string) bool {
	f := FoldStatus(status)
	if f == "" {
		return false
	}
	if closedWords[f] {
		return true
	}
	return len(workflow) > 0 && FoldStatus(workflow[len(workflow)-1]) == f
}

// pmProject is a loaded project folder.
type pmProject struct {
	dir      string // "" for a project at the book root
	file     string // <dir>/project.md
	meta     map[string]any
	key      string
	workflow []string // the project's workflow lanes (the last one closes)
	// notes of the folder, by role (sorted paths)
	backlog    string
	sprints    []string
	milestones []string
	epics      []string
	issues     []string
	ix         *LinkIndex
}

func (p *pmProject) join(elem ...string) string {
	return path.Join(append([]string{p.dir}, elem...)...)
}

func projectDirArg(s string) string {
	s = strings.TrimSuffix(strings.TrimSpace(s), "/")
	if s == "project.md" {
		return ""
	}
	s = strings.TrimSuffix(s, "/project.md")
	if s == "." {
		return ""
	}
	return s
}

var reIssueFile = regexp.MustCompile(`^([A-Z][A-Z0-9]{1,9})-(\d+)(?: [^/]*)?\.md$`)

// loadProject indexes the project folder from the notes handed over.
func loadProject(in *MultiIn, arg string, ctx *Ctx) (*pmProject, *OpError) {
	dir := projectDirArg(arg)
	p := &pmProject{dir: dir, file: path.Join(dir, "project.md")}
	if dir == "" {
		p.file = "project.md"
	}
	pn, ok := in.Notes[p.file]
	if !ok {
		return nil, errf(ErrNotFound, "%s not found", p.file)
	}
	p.meta = noteMeta(pn, ctx)
	if v, _ := p.meta["lumi"].(string); v != "" && v != "project" {
		return nil, errf(ErrInvalidArgs, "%s is not a project (lumi: %s)", p.file, v)
	}
	p.key, _ = p.meta["key"].(string)
	p.workflow = stringList(p.meta["workflow"])
	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	keys := make([]string, 0, len(in.Notes))
	for k := range in.Notes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !strings.HasPrefix(k, prefix) || !strings.HasSuffix(k, ".md") {
			continue
		}
		rel := k[len(prefix):]
		top, rest, nested := strings.Cut(rel, "/")
		switch {
		case !nested && rel == "backlog.md":
			p.backlog = k
		case nested && top == ProjectSprints && !strings.Contains(rest, "/"):
			p.sprints = append(p.sprints, k)
		case nested && top == ProjectMilestones && !strings.Contains(rest, "/"):
			p.milestones = append(p.milestones, k)
		case nested && top == ProjectEpics && !strings.Contains(rest, "/"):
			p.epics = append(p.epics, k)
		case rel == "project.md":
		default:
			m := noteMeta(in.Notes[k], ctx)
			lumi, _ := m["lumi"].(string)
			if lumi == "issue" || (top == ProjectIssues && nested && p.key != "" && issueKeyOf(k) != "" && strings.HasPrefix(issueKeyOf(k), p.key+"-")) {
				p.issues = append(p.issues, k)
			}
		}
	}
	p.ix = NewLinkIndex(linkFiles(in))
	return p, nil
}

// issueKeyOf is `KEY-n` from an issue file name, or "".
func issueKeyOf(p string) string {
	if m := reIssueFile.FindStringSubmatch(path.Base(p)); m != nil {
		return m[1] + "-" + m[2]
	}
	return ""
}

func issueNumber(p string) int {
	if m := reIssueFile.FindStringSubmatch(path.Base(p)); m != nil {
		n, _ := strconv.Atoi(m[2])
		return n
	}
	return 0
}

// nextIssueNumber is the highest `<KEY>-<n>` of the book + 1.
func nextIssueNumber(in *MultiIn, key string) int {
	re := regexp.MustCompile(`(^|/)` + regexp.QuoteMeta(key) + `-(\d+)(?: [^/]*)?\.md$`)
	n := 0
	all := append([]string(nil), in.Paths...)
	for k := range in.Notes {
		all = append(all, k)
	}
	for _, p := range all {
		if m := re.FindStringSubmatch(p); m != nil {
			if v, _ := strconv.Atoi(m[2]); v > n {
				n = v
			}
		}
	}
	return n + 1
}

func stringList(v any) []string {
	switch x := v.(type) {
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	case []string:
		return x
	case string:
		if strings.TrimSpace(x) != "" {
			return []string{strings.TrimSpace(x)}
		}
	}
	return nil
}

func metaString(m map[string]any, k string) string {
	switch v := m[k].(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		return jsNumber(v)
	case int:
		return strconv.Itoa(v)
	}
	return ""
}

func metaNumber(m map[string]any, k string) (float64, bool) {
	switch v := m[k].(type) {
	case float64:
		return v, true
	case int:
		return float64(v), true
	case string:
		if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
			return f, true
		}
	}
	return 0, false
}

func pmTitle(p string, meta map[string]any) string {
	if t := metaString(meta, "title"); t != "" {
		return t
	}
	return linkStem(p)
}

var (
	reRefMD   = regexp.MustCompile(`^!?\[([^\]]*)\]\((.*)\)$`)
	reRefWiki = regexp.MustCompile(`^!?\[\[([^\]|#]+)(?:#[^\]|]*)?(?:\|[^\]]*)?\]\]$`)
)

// resolveRef resolves a frontmatter reference written in the note at from:
// a markdown link (exact), a wikilink (shortest path) or a bare name or
// path matched against candidates (file stem or title, case-insensitive).
func (p *pmProject) resolveRef(in *MultiIn, ctx *Ctx, from, v string, candidates []string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if m := reRefMD.FindStringSubmatch(v); m != nil {
		if r, ok := p.ix.ResolveMarkdown(from, m[2]); ok {
			return r
		}
		return ""
	}
	if m := reRefWiki.FindStringSubmatch(v); m != nil {
		if r, _, ok := p.ix.Resolve(from, m[1], nil); ok {
			return r
		}
		return ""
	}
	lv := strings.ToLower(strings.TrimSuffix(v, ".md"))
	for _, c := range candidates {
		if strings.ToLower(strings.TrimSuffix(c, ".md")) == lv || strings.ToLower(linkStem(c)) == lv {
			return c
		}
	}
	for _, c := range candidates {
		if strings.ToLower(pmTitle(c, noteMeta(in.Notes[c], ctx))) == lv {
			return c
		}
	}
	return ""
}

// ---- the project model ---------------------------------------------------------

// pmCard is where an issue's card sits.
type pmCard struct {
	board string
	lane  string
	addr  CardAddr
	done  bool
	card  *Card
	b     *Board
}

type pmIssue struct {
	path, key, title, status string
	meta                     map[string]any
	est                      float64
	done                     bool
	epic, milestone          string
	card                     *pmCard
}

type pmModel struct {
	p       *pmProject
	ctx     *Ctx
	today   string
	issues  []*pmIssue
	byPath  map[string]*pmIssue
	boards  map[string]*Board
	bmeta   map[string]map[string]any
	cardEst map[*Card]float64 // card → estimate, linked issue first
}

// buildModel reads every board, links cards to issues and resolves the
// issues' epics and milestones.
func buildModel(in *MultiIn, p *pmProject, ctx *Ctx) *pmModel {
	m := &pmModel{p: p, ctx: ctx, today: ctx.today(), byPath: map[string]*pmIssue{},
		boards: map[string]*Board{}, bmeta: map[string]map[string]any{}, cardEst: map[*Card]float64{}}
	for _, ip := range p.issues {
		n := in.Notes[ip]
		meta := noteMeta(n, ctx)
		is := &pmIssue{path: ip, key: issueKeyOf(ip), title: pmTitle(ip, meta), status: metaString(meta, "status"), meta: meta, est: 1}
		if e, ok := metaNumber(meta, "est"); ok {
			is.est = e
		}
		is.epic = p.resolveRef(in, ctx, ip, metaString(meta, "epic"), p.epics)
		is.milestone = p.resolveRef(in, ctx, ip, metaString(meta, "milestone"), p.milestones)
		m.issues = append(m.issues, is)
		m.byPath[ip] = is
	}
	boards := []string{}
	if p.backlog != "" {
		boards = append(boards, p.backlog)
	}
	boards = append(boards, p.sprints...)
	for _, bp := range boards {
		n := in.Notes[bp]
		b := ParseKanban(n.Text)
		m.boards[bp] = b
		m.bmeta[bp] = noteMeta(n, ctx)
		for _, l := range b.Lanes {
			for _, c := range l.Cards {
				est := cardEst(metaOf(firstLine(b, c)))
				if is := m.issueOfCard(bp, b, c); is != nil {
					est = is.est
					is.card = &pmCard{board: bp, lane: l.Title, addr: addrOf(b, c), done: l.Complete || ctx.cardDone(c), card: c, b: b}
				}
				m.cardEst[c] = est
			}
		}
	}
	for _, is := range m.issues {
		is.done = StatusCloses(is.status, m.p.workflow) || (is.card != nil && is.card.done)
	}
	return m
}

// issueOfCard is the issue the card's first line links to (first link).
func (m *pmModel) issueOfCard(board string, b *Board, c *Card) *pmIssue {
	if len(m.byPath) == 0 {
		return nil
	}
	first := firstLine(b, c)
	for _, l := range ScanLinks(first, 0) {
		var target string
		if l.Wiki {
			if r, _, ok := m.p.ix.Resolve(board, l.Target, nil); ok {
				target = r
			}
		} else if r, ok := m.p.ix.ResolveMarkdown(board, l.Dest); ok {
			target = r
		}
		if is := m.byPath[target]; is != nil {
			return is
		}
	}
	return nil
}

func percent(done, total float64) int {
	if total <= 0 {
		return 0
	}
	return int(math.Floor(done * 100 / total))
}

func round2(f float64) float64 { return math.Round(f*100) / 100 }

// progress sums issues: {issues, done, est, done_est, percent}.
func progress(is []*pmIssue) map[string]any {
	n, d := 0, 0
	est, dest := 0.0, 0.0
	for _, x := range is {
		n++
		est += x.est
		if x.done {
			d++
			dest += x.est
		}
	}
	return map[string]any{"issues": n, "done": d, "est": est, "done_est": dest, "percent": percent(dest, est)}
}

// stateOf is aberto | concluído | atrasado (computed, never written).
func (m *pmModel) stateOf(status, due string) string {
	if StatusCloses(status, m.p.workflow) {
		return "concluído"
	}
	if due != "" && due < m.today {
		return "atrasado"
	}
	return "aberto"
}

func (m *pmModel) epicIssues(ep string) []*pmIssue {
	var out []*pmIssue
	for _, is := range m.issues {
		if is.epic == ep {
			out = append(out, is)
		}
	}
	return out
}

func (m *pmModel) milestoneIssues(in *MultiIn, ms string) []*pmIssue {
	epicMs := map[string]string{}
	for _, ep := range m.p.epics {
		epicMs[ep] = m.p.resolveRef(in, m.ctx, ep, metaString(noteMeta(in.Notes[ep], m.ctx), "milestone"), m.p.milestones)
	}
	var out []*pmIssue
	for _, is := range m.issues {
		if is.milestone == ms || (is.milestone == "" && is.epic != "" && epicMs[is.epic] == ms) {
			out = append(out, is)
		}
	}
	return out
}

func (m *pmModel) milestoneView(in *MultiIn, ms string) map[string]any {
	n := in.Notes[ms]
	meta := noteMeta(n, m.ctx)
	status := metaString(meta, "status")
	if status == "" {
		status = "aberto"
	}
	due := metaString(meta, "due")
	v := map[string]any{"path": ms, "title": pmTitle(ms, meta), "status": status, "state": m.stateOf(status, due)}
	if due != "" {
		v["due"] = due
	}
	if g := metaString(meta, "goal"); g != "" {
		v["goal"] = g
	}
	pr := progress(m.milestoneIssues(in, ms))
	// the milestone's own checklist (body tasks)
	body := n.Text
	tasks, tdone := 0, 0
	for _, l := range scanMarkdown(body) {
		if isTask(l) {
			st := m.ctx.statuses().Of(l.status)
			if !st.IsTask() {
				continue
			}
			tasks++
			if st.Done() {
				tdone++
			}
		}
	}
	pr["tasks"], pr["tasks_done"] = tasks, tdone
	if pr["issues"].(int) == 0 && tasks > 0 {
		pr["percent"] = percent(float64(tdone), float64(tasks))
	}
	for k, x := range pr {
		v[k] = x
	}
	return v
}

func (m *pmModel) epicView(in *MultiIn, ep string) map[string]any {
	meta := noteMeta(in.Notes[ep], m.ctx)
	status := metaString(meta, "status")
	if status == "" {
		status = "aberto"
	}
	target := metaString(meta, "target")
	v := map[string]any{"path": ep, "title": pmTitle(ep, meta), "status": status, "state": m.stateOf(status, target)}
	for _, k := range []string{"owner", "color", "start", "target"} {
		if s := metaString(meta, k); s != "" {
			v[k] = s
		}
	}
	if ms := m.p.resolveRef(in, m.ctx, ep, metaString(meta, "milestone"), m.p.milestones); ms != "" {
		v["milestone"] = ms
	}
	for k, x := range progress(m.epicIssues(ep)) {
		v[k] = x
	}
	return v
}

func (m *pmModel) issueView(is *pmIssue) map[string]any {
	v := map[string]any{"path": is.path, "title": is.title, "done": is.done, "est": is.est}
	if is.key != "" {
		v["key"] = is.key
	}
	if is.status != "" {
		v["status"] = is.status
	}
	for _, k := range []string{"assignee", "due", "priority"} {
		if s := metaString(is.meta, k); s != "" {
			v[k] = s
		}
	}
	if ls := stringList(is.meta["labels"]); len(ls) > 0 {
		v["labels"] = ls
	}
	if is.epic != "" {
		v["epic"] = is.epic
	}
	if is.milestone != "" {
		v["milestone"] = is.milestone
	}
	if is.card != nil {
		v["board"] = is.card.board
		v["lane"] = is.card.lane
		if strings.Contains(is.card.board, "/"+ProjectSprints+"/") || strings.HasPrefix(is.card.board, ProjectSprints+"/") {
			v["sprint"] = is.card.board
		}
	}
	return v
}

// sprintDoneEst is Σ est of the finished cards of a sprint (linked
// issues' est first).
func (m *pmModel) sprintSums(sp string) (total, done, added float64) {
	b := m.boards[sp]
	start := metaString(m.bmeta[sp], "start")
	for _, l := range b.Lanes {
		for _, c := range l.Cards {
			e := m.cardEst[c]
			total += e
			if l.Complete || m.ctx.cardDone(c) {
				done += e
			}
			if cr := metaOf(firstLine(b, c)).Created; cr != "" && start != "" && cr > start {
				added += e
			}
		}
	}
	return
}

func sprintName(p string) string { return linkStem(p) }

// ---- project.status ------------------------------------------------------------

func planProjectStatus(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Project  string `json:"project"`
		Velocity *int   `json:"velocity"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	nv := 3
	if a.Velocity != nil {
		if *a.Velocity < 1 || *a.Velocity > 26 {
			return nil, nil, errf(ErrInvalidArgs, "velocity counts 1 to 26 sprints")
		}
		nv = *a.Velocity
	}
	p, err := loadProject(in, a.Project, ctx)
	if err != nil {
		return nil, nil, err
	}
	m := buildModel(in, p, ctx)
	today := m.today
	res := map[string]any{"project": p.file}
	for _, f := range []string{"key", "title", "status"} {
		if v, ok := p.meta[f]; ok {
			res[f] = v
		}
	}
	if p.backlog != "" {
		n := 0
		for _, l := range m.boards[p.backlog].Lanes {
			n += len(l.Cards)
		}
		res["backlog_cards"] = n
	}
	sprints := []map[string]any{}
	overdue := []map[string]any{}
	type closedSprint struct {
		path, end string
		done      float64
	}
	var closed []closedSprint
	for _, k := range p.sprints {
		meta := m.bmeta[k]
		st := sprintStatus(m.boards[k], meta, today, ctx)
		total, done, added := m.sprintSums(k)
		e := map[string]any{"path": k, "status": meta["status"], "start": meta["start"], "end": meta["end"], "total_est": total, "done_est": done}
		s, en := metaString(meta, "start"), metaString(meta, "end")
		if s != "" && s <= today && today <= en && meta["status"] != "closed" {
			res["current"] = k
			res["health"] = sprintHealth(k, s, en, today, total, done, added)
		}
		if meta["status"] == "closed" {
			closed = append(closed, closedSprint{k, en, done})
		}
		sprints = append(sprints, e)
		for _, ad := range st["overdue"].([]CardAddr) {
			overdue = append(overdue, map[string]any{"note": k, "card": ad})
		}
	}
	res["sprints"] = sprints
	res["overdue"] = overdue
	// velocity: the last N closed sprints by end date
	sort.SliceStable(closed, func(i, j int) bool {
		if closed[i].end != closed[j].end {
			return closed[i].end < closed[j].end
		}
		return closed[i].path < closed[j].path
	})
	if len(closed) > nv {
		closed = closed[len(closed)-nv:]
	}
	vs := []map[string]any{}
	sum := 0.0
	for _, c := range closed {
		vs = append(vs, map[string]any{"path": c.path, "name": sprintName(c.path), "done_est": c.done})
		sum += c.done
	}
	vel := map[string]any{"sprints": vs, "average": 0.0}
	if len(closed) > 0 {
		vel["average"] = round2(sum / float64(len(closed)))
	}
	res["velocity"] = vel
	// milestones, epics, issues
	ms := []map[string]any{}
	for _, x := range p.milestones {
		ms = append(ms, m.milestoneView(in, x))
	}
	sortByDate(ms, "due")
	res["milestones"] = ms
	eps := []map[string]any{}
	for _, x := range p.epics {
		eps = append(eps, m.epicView(in, x))
	}
	res["epics"] = eps
	open, done := 0, 0
	for _, is := range m.issues {
		if is.done {
			done++
		} else {
			open++
		}
	}
	res["issues"] = map[string]any{"total": len(m.issues), "open": open, "closed": done}
	recent := append([]*pmIssue(nil), m.issues...)
	sort.SliceStable(recent, func(i, j int) bool {
		ni, nj := issueNumber(recent[i].path), issueNumber(recent[j].path)
		if ni != nj {
			return ni > nj
		}
		return recent[i].path < recent[j].path
	})
	if len(recent) > 10 {
		recent = recent[:10]
	}
	rv := []map[string]any{}
	for _, is := range recent {
		rv = append(rv, m.issueView(is))
	}
	res["recent_issues"] = rv
	return nil, res, nil
}

// sprintHealth compares the done estimate with the ideal line.
func sprintHealth(sp, start, end, today string, total, done, added float64) map[string]any {
	h := map[string]any{"sprint": sp, "total_est": total, "done_est": done, "scope_added": added}
	st, e1 := time.Parse("2006-01-02", start)
	en, e2 := time.Parse("2006-01-02", end)
	td, e3 := time.Parse("2006-01-02", today)
	if e1 != nil || e2 != nil || e3 != nil || en.Before(st) {
		return h
	}
	days := int(en.Sub(st).Hours()/24) + 1
	elapsed := int(td.Sub(st).Hours()/24) + 1
	elapsed = max(0, min(days, elapsed))
	expected := round2(total * float64(elapsed) / float64(days))
	h["days"], h["elapsed"], h["days_left"] = days, elapsed, days-elapsed
	h["expected_est"] = expected
	switch {
	case done >= expected-0.1*total:
		h["state"] = "on_track"
	case done >= expected-0.25*total:
		h["state"] = "at_risk"
	default:
		h["state"] = "behind"
	}
	return h
}

// sortByDate sorts views by a date field (undated last), then path.
func sortByDate(vs []map[string]any, k string) {
	sort.SliceStable(vs, func(i, j int) bool {
		a, _ := vs[i][k].(string)
		b, _ := vs[j][k].(string)
		if (a == "") != (b == "") {
			return a != ""
		}
		if a != b {
			return a < b
		}
		return vs[i]["path"].(string) < vs[j]["path"].(string)
	})
}

// ---- roadmap.read --------------------------------------------------------------

func planRoadmapRead(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Project string `json:"project"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	p, err := loadProject(in, a.Project, ctx)
	if err != nil {
		return nil, nil, err
	}
	m := buildModel(in, p, ctx)
	res := map[string]any{"project": p.file, "today": m.today}
	for _, f := range []string{"key", "title", "start", "target"} {
		if s := metaString(p.meta, f); s != "" {
			res[f] = s
		}
	}
	var dates []string
	note := func(s string) {
		if isoDate(s) {
			dates = append(dates, s)
		}
	}
	note(metaString(p.meta, "start"))
	note(metaString(p.meta, "target"))
	sps := []map[string]any{}
	for _, k := range p.sprints {
		meta := m.bmeta[k]
		s, en := metaString(meta, "start"), metaString(meta, "end")
		v := map[string]any{"path": k, "name": sprintName(k)}
		for kk, x := range map[string]string{"start": s, "end": en, "status": metaString(meta, "status"), "goal": metaString(meta, "goal")} {
			if x != "" {
				v[kk] = x
			}
		}
		total, done, _ := m.sprintSums(k)
		v["total_est"], v["done_est"] = total, done
		if s != "" && s <= m.today && m.today <= en && metaString(meta, "status") != "closed" {
			v["current"] = true
		}
		note(s)
		note(en)
		sps = append(sps, v)
	}
	sortByDate(sps, "start")
	res["sprints"] = sps
	ms := []map[string]any{}
	for _, x := range p.milestones {
		v := m.milestoneView(in, x)
		note(metaString(v, "due"))
		ms = append(ms, v)
	}
	sortByDate(ms, "due")
	res["milestones"] = ms
	eps := []map[string]any{}
	for _, x := range p.epics {
		v := m.epicView(in, x)
		note(metaString(v, "start"))
		note(metaString(v, "target"))
		eps = append(eps, v)
	}
	sortByDate(eps, "start")
	res["epics"] = eps
	if len(dates) > 0 {
		sort.Strings(dates)
		res["from"], res["to"] = dates[0], dates[len(dates)-1]
	}
	return nil, res, nil
}

// ---- creates ---------------------------------------------------------------------

// reColor is the SPEC-CORES-TIPOS §2 tone grammar: hex and free tokens are refused on write.
var reColor = regexp.MustCompile(`^(ink|muted)$|^(primary|secondary|accent|success|warning|danger|info)(-strong)?$|^[1-6]$`)

// safeName is a title fit for a file name (card.promote's rule).
func safeName(s string) string {
	t := strings.TrimSpace(reFileUnsafe.ReplaceAllString(oneLine(s), " "))
	t = strings.Join(strings.Fields(t), " ")
	if r := []rune(t); len(r) > 80 {
		t = strings.TrimSpace(string(r[:80]))
	}
	return t
}

func optDate(name, v string) *OpError {
	if v != "" && !isoDate(v) {
		return errf(ErrInvalidArgs, "%s must be YYYY-MM-DD", name)
	}
	return nil
}

// refLink is a frontmatter reference (`epic`, `milestone`) from note
// `from` to `target`: its book-relative path, whatever ctx.link_style
// (SPEC-PROJECTS-V2 §3.4, owner decision 2026-12-08).
func refLink(_ *MultiIn, _ *Ctx, _, target string) string {
	return refPath(target)
}

func bodyWith(title, desc string) string {
	body := "# " + title + "\n"
	if d := strings.TrimSpace(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(desc)); d != "" {
		body += "\n" + d + "\n"
	}
	return body
}

func planMilestoneCreate(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Project     string `json:"project"`
		Name        string `json:"name"`
		Due         string `json:"due"`
		Goal        string `json:"goal"`
		Description string `json:"description"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	p, err := loadProject(in, a.Project, ctx)
	if err != nil {
		return nil, nil, err
	}
	name := safeName(a.Name)
	if name == "" {
		return nil, nil, errf(ErrInvalidArgs, "name is empty")
	}
	if err := optDate("due", a.Due); err != nil {
		return nil, nil, err
	}
	np, perr := cleanPath(p.join(ProjectMilestones, name), ".md")
	if perr != nil {
		return nil, nil, perr
	}
	if in.exists(np) {
		return nil, nil, errf(ErrConflict, "%s exists", np)
	}
	meta := map[string]any{"lumi": "milestone", "title": oneLine(a.Name), "status": "aberto"}
	if a.Due != "" {
		meta["due"] = a.Due
	}
	if g := oneLine(a.Goal); g != "" {
		meta["goal"] = g
	}
	return []rawStep{createStep(np, "markdown", bodyWith(oneLine(a.Name), a.Description), meta, ctx)}, map[string]any{"path": np}, nil
}

func planEpicCreate(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Project     string `json:"project"`
		Name        string `json:"name"`
		Milestone   string `json:"milestone"`
		Owner       string `json:"owner"`
		Color       string `json:"color"`
		Start       string `json:"start"`
		Target      string `json:"target"`
		Description string `json:"description"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	p, err := loadProject(in, a.Project, ctx)
	if err != nil {
		return nil, nil, err
	}
	name := safeName(a.Name)
	if name == "" {
		return nil, nil, errf(ErrInvalidArgs, "name is empty")
	}
	if err := optDate("start", a.Start); err != nil {
		return nil, nil, err
	}
	if err := optDate("target", a.Target); err != nil {
		return nil, nil, err
	}
	if a.Start != "" && a.Target != "" && a.Target < a.Start {
		return nil, nil, errf(ErrInvalidArgs, "target is before start")
	}
	if a.Color != "" && !reColor.MatchString(a.Color) {
		return nil, nil, errf(ErrInvalidArgs, "color is a tone name (SPEC-CORES-TIPOS §2) or 1 to 6")
	}
	np, perr := cleanPath(p.join(ProjectEpics, name), ".md")
	if perr != nil {
		return nil, nil, perr
	}
	if in.exists(np) {
		return nil, nil, errf(ErrConflict, "%s exists", np)
	}
	meta := map[string]any{"lumi": "epic", "title": oneLine(a.Name), "status": "aberto"}
	if a.Milestone != "" {
		ms := p.resolveRef(in, ctx, np, a.Milestone, p.milestones)
		if ms == "" {
			return nil, nil, errf(ErrNotFound, "milestone %q not found in %s", a.Milestone, p.file)
		}
		meta["milestone"] = refLink(in, ctx, np, ms)
	}
	for k, v := range map[string]string{"owner": strings.TrimPrefix(oneLine(a.Owner), "@"), "color": a.Color, "start": a.Start, "target": a.Target} {
		if v != "" {
			meta[k] = v
		}
	}
	return []rawStep{createStep(np, "markdown", bodyWith(oneLine(a.Name), a.Description), meta, ctx)}, map[string]any{"path": np}, nil
}

// issueFields validates the shared issue fields of issue.create/issue.set
// and returns the frontmatter value (nil = unset).
func issueField(in *MultiIn, ctx *Ctx, p *pmProject, from, field string, v any) (any, *OpError) {
	if v == nil {
		return nil, nil
	}
	str := func() (string, *OpError) {
		switch x := v.(type) {
		case string:
			return strings.TrimSpace(oneLine(x)), nil
		case float64:
			return jsNumber(x), nil
		}
		return "", errf(ErrInvalidArgs, "%s must be a string", field)
	}
	switch field {
	case "est":
		var f float64
		switch x := v.(type) {
		case float64:
			f = x
		case string:
			var err error
			if f, err = strconv.ParseFloat(strings.TrimSpace(x), 64); err != nil {
				return nil, errf(ErrInvalidArgs, "est must be a number")
			}
		default:
			return nil, errf(ErrInvalidArgs, "est must be a number")
		}
		if f < 0 || f > 1000 || math.IsNaN(f) {
			return nil, errf(ErrInvalidArgs, "est must be between 0 and 1000")
		}
		return f, nil
	case "labels", "tags":
		var out []any
		switch x := v.(type) {
		case string:
			for _, s := range strings.Split(x, ",") {
				if s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "#")); s != "" {
					out = append(out, s)
				}
			}
		case []any:
			for _, e := range x {
				s, ok := e.(string)
				if !ok {
					return nil, errf(ErrInvalidArgs, "%s are strings", field)
				}
				if s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "#")); s != "" {
					out = append(out, s)
				}
			}
		default:
			return nil, errf(ErrInvalidArgs, "%s is a list of strings", field)
		}
		if len(out) == 0 {
			return nil, nil
		}
		return out, nil
	}
	s, err := str()
	if err != nil {
		return nil, err
	}
	if s == "" {
		return nil, nil
	}
	switch field {
	case "due", "start", "target":
		if !isoDate(s) {
			return nil, errf(ErrInvalidArgs, "%s must be YYYY-MM-DD", field)
		}
	case "priority":
		if !rePriority.MatchString(s) {
			return nil, errf(ErrInvalidArgs, "priority must be p1, p2 or p3")
		}
	case "assignee":
		s = strings.TrimPrefix(s, "@")
		if !reUserValue.MatchString(s) {
			return nil, errf(ErrInvalidArgs, "invalid assignee %q", s)
		}
	case "epic", "milestone":
		cands := p.epics
		if field == "milestone" {
			cands = p.milestones
		}
		t := p.resolveRef(in, ctx, from, s, cands)
		if t == "" {
			return nil, errf(ErrNotFound, "%s %q not found in %s", field, s, p.file)
		}
		return refLink(in, ctx, from, t), nil
	}
	return s, nil
}

// issueSetFields are the fields issue.create takes and issue.set changes
// (frontmatter keys; sprint is derived from the card, never written).
var issueSetFields = map[string]bool{
	"title": true, "status": true, "assignee": true, "est": true, "due": true, "start": true, "target": true,
	"priority": true, "labels": true, "tags": true, "epic": true, "milestone": true, "sprint": true,
}

// findBoard resolves one of the project's boards: the backlog (its path,
// "backlog" or "backlog.md") or a sprint (findSprint).
func (p *pmProject) findBoard(in *MultiIn, ctx *Ctx, v string) string {
	v = strings.TrimSpace(v)
	if p.backlog != "" && (v == p.backlog || v == strings.TrimSuffix(p.backlog, ".md") || v == "backlog" || v == "backlog.md") {
		return p.backlog
	}
	if s := p.findSprint(in, ctx, v); s != "" {
		return s
	}
	// a sprint name a client completed into a path ("S1" → "S1.md")
	if t := strings.TrimSuffix(v, ".md"); t != v && !strings.Contains(t, "/") {
		return p.findSprint(in, ctx, t)
	}
	return ""
}

// insertCardAt plans inserting one card body at index of lane.
func insertCardAt(b *Board, lane *Lane, index int, body string) Edit {
	ins := cardInsertion(b, lane, index, nil)
	return Edit{ins.at, ins.at, ins.before + body + ins.after}
}

// findSprint resolves a sprint by path or name.
func (p *pmProject) findSprint(in *MultiIn, ctx *Ctx, v string) string {
	v = strings.TrimSpace(v)
	for _, s := range p.sprints {
		if s == v || strings.TrimSuffix(s, ".md") == v || sprintName(s) == v {
			return s
		}
	}
	return p.resolveRef(in, ctx, p.file, v, p.sprints)
}

func planIssueCreate(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Project   string  `json:"project"`
		Title     string  `json:"title"`
		Status    string  `json:"status"`
		Assignee  string  `json:"assignee"`
		Est       *any    `json:"est"`
		Due       string  `json:"due"`
		Start     string  `json:"start"`
		Target    string  `json:"target"`
		Priority  string  `json:"priority"`
		Labels    *any    `json:"labels"`
		Epic      string  `json:"epic"`
		Milestone string  `json:"milestone"`
		Sprint    string  `json:"sprint"`
		Board     string  `json:"board"`
		Lane      string  `json:"lane"`
		Index     *int    `json:"index"`
		Body      string  `json:"body"`
		Card      *bool   `json:"card"`
		Template  string  `json:"template"`
		Folder    *string `json:"folder"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	p, err := loadProject(in, a.Project, ctx)
	if err != nil {
		return nil, nil, err
	}
	if !reProjectKey.MatchString(p.key) {
		return nil, nil, errf(ErrInvalidArgs, "%s has no valid key", p.file)
	}
	title := safeName(a.Title)
	if title == "" {
		return nil, nil, errf(ErrInvalidArgs, "title is empty")
	}
	key := p.key + "-" + strconv.Itoa(nextIssueNumber(in, p.key))
	folder := p.join(ProjectIssues)
	if a.Folder != nil {
		folder = strings.Trim(*a.Folder, "/")
	}
	np, perr := cleanPath(path.Join(folder, key+" "+title), ".md")
	if perr != nil {
		return nil, nil, perr
	}
	if in.exists(np) {
		return nil, nil, errf(ErrConflict, "%s exists", np)
	}
	// the card's board and lane
	withCard := a.Card == nil || *a.Card
	board := p.backlog
	if a.Sprint != "" && a.Board != "" {
		return nil, nil, errf(ErrInvalidArgs, "pass sprint or board, not both")
	}
	if a.Index != nil && *a.Index < 0 {
		return nil, nil, errf(ErrInvalidArgs, "index must be ≥ 0")
	}
	if a.Sprint != "" {
		if board = p.findSprint(in, ctx, a.Sprint); board == "" {
			return nil, nil, errf(ErrNotFound, "sprint %q not found in %s", a.Sprint, p.file)
		}
	}
	if a.Board != "" {
		if board = p.findBoard(in, ctx, a.Board); board == "" {
			return nil, nil, errf(ErrNotFound, "board %q is not the backlog or a sprint of %s", a.Board, p.file)
		}
	}
	var b *Board
	var lane *Lane
	if withCard {
		if board == "" {
			return nil, nil, errf(ErrNotFound, "%s has no backlog.md; pass card: false or sprint", p.file)
		}
		bn := in.Notes[board]
		b = ParseKanban(bn.Text)
		if len(b.Lanes) == 0 {
			return nil, nil, errf(ErrInvalidArgs, "%s has no lanes", board)
		}
		lane = b.Lanes[0]
		if a.Lane != "" {
			l, lerr := resolveLane(b, noteCtx(ctx, board, bn), LaneRef{Title: a.Lane})
			if lerr != nil {
				return nil, nil, lerr
			}
			lane = l
		}
	}
	status := oneLine(a.Status)
	if status == "" {
		status = "A fazer"
		if lane != nil {
			status = lane.Title
		}
	}
	meta := map[string]any{"lumi": "issue", "title": oneLine(a.Title), "status": status}
	fields := []struct {
		k string
		v any
	}{{"assignee", a.Assignee}, {"due", a.Due}, {"start", a.Start}, {"target", a.Target}, {"priority", a.Priority}, {"epic", a.Epic}, {"milestone", a.Milestone}}
	if a.Est != nil {
		fields = append(fields, struct {
			k string
			v any
		}{"est", *a.Est})
	}
	if a.Labels != nil {
		fields = append(fields, struct {
			k string
			v any
		}{"labels", *a.Labels})
	}
	for _, f := range fields {
		if s, ok := f.v.(string); ok && s == "" {
			continue
		}
		v, ferr := issueField(in, ctx, p, np, f.k, f.v)
		if ferr != nil {
			return nil, nil, ferr
		}
		if v != nil {
			meta[f.k] = v
		}
	}
	body := bodyWith(oneLine(a.Title), a.Body)
	// The template (SPEC-TEMPLATES): the `template` arg, else the folder
	// rule of the issues folder. {{title}} is the issue title, {{key}} the
	// KEY-n; the template's frontmatter fills what the issue fields leave.
	tplArg, ruleTpl := a.Template, false
	if tplArg == "" {
		if r := ctx.matchRule(folder); r != nil && r.Template != "" && (r.Kind == "" || r.Kind == "note") {
			tplArg, ruleTpl = r.Template, true
		}
	}
	tplPath := ""
	if tplArg != "" {
		tp, tn, terr := resolveTemplate(in, tplArg, ctx)
		if terr != nil {
			return nil, nil, terr
		}
		tb, tmeta, tkind := templateParts(tp, tn, ctx)
		if tkind != "markdown" {
			return nil, nil, errf(ErrInvalidArgs, "the template %s is not a markdown note", tp)
		}
		vars := issueVars(ctx.templateVars(oneLine(a.Title), folder), key, pmTitle(p.file, p.meta))
		rendered, cur := renderTemplate(normEOL(tb), vars)
		body = issueBody(rendered, cur, a.Body)
		for k, v := range renderMeta(tmeta, vars) {
			if _, set := meta[k]; !set && MetaKeys[k] {
				meta[k] = v
			}
		}
		tplPath = tp
	}
	steps := []rawStep{createStep(np, "markdown", body, meta, ctx)}
	res := map[string]any{"path": np, "key": key}
	if tplPath != "" {
		res["template"] = tplPath
		if ruleTpl {
			res["rule"] = folder
		}
	}
	if withCard {
		bn := in.Notes[board]
		bctx := noteCtx(ctx, board, bn)
		bctx.idn = ctx.idn
		id := bctx.nextBlockID()
		ctx.idn = bctx.idn
		line := promoteLink(in, ctx, board, np, key+" "+title) + " ^" + id
		at := len(lane.Cards)
		if a.Index != nil {
			at = min(*a.Index, at)
		}
		ins := insertCardAt(b, lane, at, cardLines(line, false, b.Marker, b.Indent, b.EOL))
		steps = append(steps, rawStep{note: board, text: bn.Text, edits: []Edit{ins}})
		after := ParseKanban(Apply(bn.Text, []Edit{ins}))
		for _, l := range after.Lanes {
			if l.Index == lane.Index && at < len(l.Cards) {
				res["card"] = addrOf(after, l.Cards[at])
			}
		}
		res["board"] = board
	}
	return steps, res, nil
}

// issueVars are the template variables of a new issue (issue.create and
// card.promote into a project, SPEC-PROJECTS §3): {{key}} is the KEY-n,
// {{project}} the project's title.
func issueVars(v TemplateVars, key, project string) TemplateVars {
	v.Key, v.Project = key, project
	return v
}

// issueBody places issue.create's body in the rendered template
// (SPEC-PROJECTS §3): at the template's first {{cursor}}; else at the end
// of the first section headed "Descrição" (any level; case and accents
// ignored); else after the template, past a blank line.
func issueBody(tpl string, cursor int, body string) string {
	d := strings.Trim(normEOL(body), "\n")
	if strings.TrimSpace(d) == "" {
		return tpl
	}
	if cursor >= 0 {
		return tpl[:cursor] + d + tpl[cursor:]
	}
	ls := scanMarkdown(tpl)
	for _, l := range ls {
		if l.heading == 0 || l.inFence || FoldStatus(l.headingText) != "descricao" {
			continue
		}
		at, pre, err := sectionInsert(tpl, ls, l.headingText, false)
		if err != nil {
			break
		}
		eol := eolOf(tpl)
		ins := pre + d + eol
		if rest := tpl[at:]; strings.TrimSpace(rest) != "" && !strings.HasPrefix(strings.TrimLeft(rest, " \t"), "\n") && !strings.HasPrefix(strings.TrimLeft(rest, " \t"), "\r\n") {
			ins += eol
		}
		return tpl[:at] + ins + tpl[at:]
	}
	if strings.TrimSpace(tpl) == "" {
		return d + "\n"
	}
	return strings.TrimRight(tpl, "\n") + "\n\n" + d + "\n"
}

// ---- issue.set -------------------------------------------------------------------

func planIssueSet(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Issue string `json:"issue"`
		Field string `json:"field"`
		Value any    `json:"value"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if !issueSetFields[a.Field] {
		return nil, nil, errf(ErrInvalidArgs, "field %q cannot be set on an issue", a.Field)
	}
	ip := strings.TrimSpace(a.Issue)
	if !strings.HasSuffix(ip, ".md") {
		ip += ".md"
	}
	n, err := in.note(ip)
	if err != nil {
		return nil, nil, err
	}
	root := projectRoot(in, ip)
	if root == "" {
		return nil, nil, errf(ErrInvalidArgs, "%s is not inside a project", ip)
	}
	p, err := loadProject(in, root, ctx)
	if err != nil {
		return nil, nil, err
	}
	if !containsStr(p.issues, ip) {
		p.issues = append(p.issues, ip)
	}
	m := buildModel(in, p, ctx)
	is := m.byPath[ip]
	ictx := noteCtx(ctx, ip, n)
	cur := noteMeta(n, ictx)
	patch := MetaPatch{Set: map[string]any{}}
	res := map[string]any{"issue": ip, "field": a.Field}
	var before, after []rawStep // board inserts run before the issue step, deletes after

	setMeta := func(k string, v any) {
		if v == nil {
			if _, ok := cur[k]; ok {
				patch.Unset = append(patch.Unset, k)
			}
			return
		}
		if !sameMetaValue(cur[k], v) {
			patch.Set[k] = v
		}
	}

	switch a.Field {
	case "title":
		s, _ := a.Value.(string)
		if oneLine(s) == "" {
			return nil, nil, errf(ErrInvalidArgs, "title is empty")
		}
		setMeta("title", oneLine(s))
	case "status":
		s, ok := a.Value.(string)
		if !ok || oneLine(s) == "" {
			return nil, nil, errf(ErrInvalidArgs, "status is a non-empty string")
		}
		s = oneLine(s)
		// the card follows to the lane of that name on its board (and the
		// status takes the lane's spelling)
		if c := is.card; c != nil {
			for _, l := range c.b.Lanes {
				if strings.EqualFold(l.Title, s) {
					s = l.Title
				}
				if strings.EqualFold(l.Title, s) && l.Title != c.lane {
					bn := in.Notes[c.board]
					argsJSON, _ := json.Marshal(map[string]any{"card": c.addr, "to_lane": map[string]any{"title": l.Title, "i": l.Index}})
					plan, perr := planCardMove(bn.Text, argsJSON, noteCtx(ctx, c.board, bn))
					if perr != nil {
						return nil, nil, perr
					}
					after = append(after, rawStep{note: c.board, text: bn.Text, edits: plan.Edits})
					if r, ok := plan.Result.(map[string]any); ok {
						res["card"] = r["card"]
					}
					res["board"] = c.board
					break
				}
			}
		}
		setMeta("status", s)
	case "sprint":
		target := p.backlog
		if a.Value != nil {
			s, _ := a.Value.(string)
			if target = p.findSprint(in, ctx, s); target == "" {
				return nil, nil, errf(ErrNotFound, "sprint %v not found in %s", a.Value, p.file)
			}
		}
		if target == "" {
			return nil, nil, errf(ErrNotFound, "%s has no backlog.md", p.file)
		}
		res["board"] = target
		if is.card != nil && is.card.board == target {
			break // already there
		}
		tn := in.Notes[target]
		tb := m.boards[target]
		if len(tb.Lanes) == 0 {
			return nil, nil, errf(ErrInvalidArgs, "%s has no lanes", target)
		}
		var body string
		if is.card != nil {
			body, _ = withBlockID(is.card.b, is.card.card, ctx)
			body = relinkBody(p.ix, body, is.card.board, target)
			if fixed := stripStatusForLane(body); fixed != "" {
				body = fixed
			}
		} else {
			id := ctx.nextBlockID()
			body = cardLines(promoteLink(in, ctx, target, ip, linkLabel(is))+" ^"+id, false, tb.Marker, tb.Indent, tb.EOL)
		}
		ins := insertCards(tb, tb.Lanes[0], []string{body})
		before = append(before, rawStep{note: target, text: tn.Text, edits: []Edit{ins}})
		setMeta("status", tb.Lanes[0].Title)
		if is.card != nil {
			sn := in.Notes[is.card.board]
			after = append(after, rawStep{note: is.card.board, text: sn.Text, edits: deleteCards(is.card.b, []*Card{is.card.card})})
		}
		na := ParseKanban(Apply(tn.Text, []Edit{ins}))
		if l := na.Lanes[0]; len(l.Cards) > 0 {
			res["card"] = addrOf(na, l.Cards[len(l.Cards)-1])
		}
	default:
		v, ferr := issueField(in, ctx, p, ip, a.Field, a.Value)
		if ferr != nil {
			return nil, nil, ferr
		}
		setMeta(a.Field, v)
	}
	steps := before
	if !patch.empty() {
		if len(patch.Set) == 0 {
			patch.Set = nil
		}
		plan := &Plan{}
		withMeta(n.Text, ictx, plan, patch)
		steps = append(steps, rawStep{note: ip, text: n.Text, edits: plan.Edits, meta: plan.Meta, cur: cur})
	}
	steps = append(steps, after...)
	return steps, res, nil
}

func linkLabel(is *pmIssue) string {
	if is.key != "" {
		return strings.TrimSuffix(path.Base(is.path), ".md")
	}
	return is.title
}

// stripStatusForLane unchecks a carried card body (a done card that moves
// to another sprint starts open). "" = unchanged.
func stripStatusForLane(body string) string {
	n, _, box, boxLen, ok := itemMatch(body)
	_ = n
	if !ok || box < 0 {
		return ""
	}
	if defaultStatusSet.Of(body[box : box+boxLen]).Done() {
		return body[:box] + " " + body[box+boxLen:]
	}
	return ""
}

func containsStr(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// sameMetaValue compares a frontmatter value with a new one (JSON shapes).
func sameMetaValue(a, b any) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

// relinkBody rewrites the relative markdown links of a card body that
// moves from one board to another in a different folder, so they keep
// pointing at the same files (wikilinks and external links are left as
// they are). Used by sprint.plan, sprint.close and issue.set sprint.
func relinkBody(ix *LinkIndex, body, from, to string) string {
	if path.Dir(from) == path.Dir(to) {
		return body
	}
	ls := ScanLinks(body, 0)
	for k := len(ls) - 1; k >= 0; k-- {
		l := ls[k]
		if l.Wiki || !isInternalDest(l.Dest) {
			continue
		}
		target, ok := ix.ResolveMarkdown(from, l.Dest)
		if !ok {
			continue
		}
		_, frag, hasFrag := mdDestParts(l.Dest)
		body = body[:l.DestStart] + MarkdownDest(to, target, frag, hasFrag) + body[l.DestEnd:]
	}
	return body
}

// ---- issue.list ------------------------------------------------------------------

func planIssueList(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Project   string `json:"project"`
		Open      *bool  `json:"open"`
		Sprint    string `json:"sprint"`
		Assignee  string `json:"assignee"`
		Epic      string `json:"epic"`
		Milestone string `json:"milestone"`
		Label     string `json:"label"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	p, err := loadProject(in, a.Project, ctx)
	if err != nil {
		return nil, nil, err
	}
	m := buildModel(in, p, ctx)
	sprint := ""
	if a.Sprint != "" {
		if sprint = p.findSprint(in, ctx, a.Sprint); sprint == "" {
			return nil, nil, errf(ErrNotFound, "sprint %q not found in %s", a.Sprint, p.file)
		}
	}
	epic, ms := "", ""
	if a.Epic != "" {
		if epic = p.resolveRef(in, ctx, p.file, a.Epic, p.epics); epic == "" {
			return nil, nil, errf(ErrNotFound, "epic %q not found in %s", a.Epic, p.file)
		}
	}
	if a.Milestone != "" {
		if ms = p.resolveRef(in, ctx, p.file, a.Milestone, p.milestones); ms == "" {
			return nil, nil, errf(ErrNotFound, "milestone %q not found in %s", a.Milestone, p.file)
		}
	}
	who := strings.TrimPrefix(strings.TrimSpace(a.Assignee), "@")
	list := append([]*pmIssue(nil), m.issues...)
	sort.SliceStable(list, func(i, j int) bool {
		ni, nj := issueNumber(list[i].path), issueNumber(list[j].path)
		if ni != nj {
			return ni < nj
		}
		return list[i].path < list[j].path
	})
	out := []map[string]any{}
	for _, is := range list {
		if a.Open != nil && *a.Open == is.done {
			continue
		}
		if sprint != "" && (is.card == nil || is.card.board != sprint) {
			continue
		}
		if who != "" && !strings.EqualFold(metaString(is.meta, "assignee"), who) {
			continue
		}
		if epic != "" && is.epic != epic {
			continue
		}
		if ms != "" && is.milestone != ms {
			continue
		}
		if a.Label != "" && !containsFold(stringList(is.meta["labels"]), strings.TrimPrefix(a.Label, "#")) {
			continue
		}
		out = append(out, m.issueView(is))
	}
	return nil, map[string]any{"project": p.file, "issues": out}, nil
}

func containsFold(xs []string, x string) bool {
	for _, v := range xs {
		if strings.EqualFold(v, x) {
			return true
		}
	}
	return false
}
