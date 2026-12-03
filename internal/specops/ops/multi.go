package ops

// Multi-note ops (SPEC-OPS §4.4): creates and cross-note moves. A multi
// plan is an ordered list of single-note steps. Steps that insert come
// before steps that delete, so a crash between steps duplicates a card
// and never loses one; the executor runs them under one idempotency key.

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

// NoteIn is one note handed to a multi-note planner.
type NoteIn struct {
	Text string         `json:"text"`
	Kind string         `json:"kind,omitempty"`
	Meta map[string]any `json:"meta,omitempty"` // external mode frontmatter
}

// MultiIn is the input of a multi-note planner: the notes it reads and
// the paths that exist in the book (for create conflicts and numbering).
type MultiIn struct {
	Notes map[string]NoteIn `json:"notes,omitempty"`
	Paths []string          `json:"paths,omitempty"`
}

// Step is one note's part of a multi plan, in wire form.
type Step struct {
	Note   string `json:"note"`
	Create bool   `json:"create,omitempty"`
	// MoveTo renames the note's file to this path (note.move); the step's
	// edits apply to the note's text, whatever its path.
	MoveTo      string     `json:"move_to,omitempty"`
	Kind        string     `json:"kind,omitempty"`
	Edits       []WireEdit `json:"edits"`
	Inverse     []WireEdit `json:"inverse"`
	Meta        *MetaPatch `json:"meta,omitempty"`
	MetaInverse *MetaPatch `json:"meta_inverse,omitempty"`
}

// MultiOutput is a multi plan.
type MultiOutput struct {
	Steps  []Step `json:"steps"`
	Result any    `json:"result,omitempty"`
}

type rawStep struct {
	note   string
	create bool
	moveTo string
	kind   string
	text   string // the text the edits apply to ("" for a create)
	edits  []Edit
	meta   *MetaPatch
	cur    map[string]any // current meta, for the inverse
}

type multiPlanner func(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError)

func (in *MultiIn) exists(p string) bool {
	if _, ok := in.Notes[p]; ok {
		return true
	}
	for _, x := range in.Paths {
		if x == p {
			return true
		}
	}
	return false
}

func (in *MultiIn) note(p string) (NoteIn, *OpError) {
	n, ok := in.Notes[p]
	if !ok {
		return NoteIn{}, errf(ErrNotFound, "note %q not found", p)
	}
	return n, nil
}

func noteCtx(ctx *Ctx, p string, n NoteIn) *Ctx {
	c := *ctx
	c.Path = p
	c.Kind = n.Kind
	if c.Kind == "" {
		c.Kind = kindOfPath(p, n.Text)
	}
	c.Meta = n.Meta
	return &c
}

func kindOfPath(p, text string) string {
	if strings.HasSuffix(p, ".canvas") {
		return "canvas"
	}
	if IsKanbanText(text) {
		return "board"
	}
	return "markdown"
}

func noteMeta(n NoteIn, ctx *Ctx) map[string]any {
	if ctx.inline() {
		return ReadFrontmatter(n.Text)
	}
	return n.Meta
}

// createStep renders a new note: body text plus frontmatter meta,
// folded into the text in inline mode.
func createStep(p, kind, body string, meta map[string]any, ctx *Ctx) rawStep {
	st := rawStep{note: p, create: true, kind: kind}
	text := body
	if len(meta) > 0 && kind != "canvas" {
		if ctx.inline() {
			text = Apply(body, planMetaInline(body, MetaPatch{Set: meta}))
		} else {
			mp := MetaPatch{Set: meta}
			st.meta = &mp
		}
	}
	if text != "" {
		st.edits = []Edit{{0, 0, text}}
	}
	return st
}

// boardBody is a new board for a create: the whole BuildKanban file in
// inline mode, the text after its frontmatter in external mode.
func boardBody(lanes []string, complete map[string]bool, ctx *Ctx) string {
	full := BuildKanban(lanes, complete)
	if ctx.inline() {
		return full
	}
	b := findFrontmatter(full)
	return full[b.end:]
}

var reBadPath = regexp.MustCompile(`(^|/)\.\.?(/|$)|^/|\\`)

func cleanPath(p string, ext string) (string, *OpError) {
	p = strings.TrimSpace(p)
	if p == "" || reBadPath.MatchString(p) || strings.ContainsAny(p, "\x00") {
		return "", errf(ErrInvalidArgs, "invalid path %q", p)
	}
	if ext != "" && !strings.HasSuffix(p, ext) {
		p += ext
	}
	return p, nil
}

// ---- creates ------------------------------------------------------------

func planNoteCreate(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Path string         `json:"path"`
		Text string         `json:"text"`
		Meta map[string]any `json:"meta"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if strings.HasSuffix(strings.ToLower(strings.TrimSpace(a.Path)), ".canvas") {
		return nil, nil, errf(ErrInvalidArgs, "note.create makes markdown notes; use canvas.create for %q", a.Path)
	}
	p, err := cleanPath(a.Path, ".md")
	if err != nil {
		return nil, nil, err
	}
	if in.exists(p) {
		return nil, nil, errf(ErrConflict, "%s exists", p)
	}
	if len(a.Meta) > 0 {
		if err := validateMetaPatch(MetaPatch{Set: a.Meta}); err != nil {
			return nil, nil, err
		}
	}
	body := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(a.Text)
	if body != "" && !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	return []rawStep{createStep(p, "markdown", body, a.Meta, ctx)}, map[string]any{"path": p}, nil
}

func planBoardCreate(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Path     string   `json:"path"`
		Lanes    []string `json:"lanes"`
		Complete string   `json:"complete"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	p, err := cleanPath(a.Path, ".md")
	if err != nil {
		return nil, nil, err
	}
	if in.exists(p) {
		return nil, nil, errf(ErrConflict, "%s exists", p)
	}
	lanes := a.Lanes
	if len(lanes) == 0 {
		lanes = []string{"A fazer", "Fazendo", "Feito"}
	}
	for i := range lanes {
		lanes[i] = oneLine(lanes[i])
		if lanes[i] == "" {
			return nil, nil, errf(ErrInvalidArgs, "lane titles must not be empty")
		}
	}
	complete := map[string]bool{}
	if a.Complete != "" {
		complete[a.Complete] = true
	}
	meta := map[string]any(nil)
	if !ctx.inline() {
		meta = map[string]any{"kanban-plugin": "board"}
	}
	st := createStep(p, "board", boardBody(lanes, complete, ctx), meta, ctx)
	return []rawStep{st}, map[string]any{"path": p, "lanes": lanes}, nil
}

func planCanvasCreate(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Path  string            `json:"path"`
		Nodes []json.RawMessage `json:"nodes"`
		Edges []struct {
			ID       string `json:"id"`
			From     string `json:"from"`
			To       string `json:"to"`
			FromSide string `json:"from_side"`
			ToSide   string `json:"to_side"`
			Label    string `json:"label"`
		} `json:"edges"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	p, err := cleanPath(a.Path, ".canvas")
	if err != nil {
		return nil, nil, err
	}
	if in.exists(p) {
		return nil, nil, errf(ErrConflict, "%s exists", p)
	}
	var nodes, edges []*jval
	byID := map[string]*cnode{}
	for i, rn := range a.Nodes {
		var s nodeSpec
		if err := decodeArgs(rn, &s); err != nil {
			return nil, nil, err
		}
		if err := validateNodeSpec(&s); err != nil {
			return nil, nil, err
		}
		if s.ID == "" {
			s.ID = ctx.nextCanvasID()
		}
		if byID[s.ID] != nil {
			return nil, nil, errf(ErrInvalidArgs, "duplicate node id %q", s.ID)
		}
		w, h := 250.0, 60.0
		if s.Width != nil {
			w = *s.Width
		}
		if s.Height != nil {
			h = *s.Height
		}
		// default layout: a 4-column grid
		x, y := float64(i%4)*(250+canvasGap), float64(i/4)*(60+canvasGap)*2
		if s.X != nil {
			x = *s.X
		}
		if s.Y != nil {
			y = *s.Y
		}
		n := buildNode(s, x, y, w, h)
		byID[s.ID] = &cnode{id: s.ID, typ: s.Type, x: roundJS(x), y: roundJS(y), w: roundJS(w), h: roundJS(h), raw: n}
		if s.Type == "group" {
			nodes = append([]*jval{n}, nodes...)
		} else {
			nodes = append(nodes, n)
		}
	}
	for _, e := range a.Edges {
		f, t := byID[e.From], byID[e.To]
		if f == nil || t == nil {
			return nil, nil, errf(ErrInvalidArgs, "edge endpoint %q/%q is not a node", e.From, e.To)
		}
		id := e.ID
		if id == "" {
			id = ctx.nextCanvasID()
		}
		fs, ts := autoSides(f, t)
		if e.FromSide != "" {
			fs = e.FromSide
		}
		if e.ToSide != "" {
			ts = e.ToSide
		}
		if !canvasSides[fs] || !canvasSides[ts] {
			return nil, nil, errf(ErrInvalidArgs, "invalid edge side")
		}
		ev := &jval{kind: jObj, obj: []jkv{}}
		ev.set("id", jstr(id))
		ev.set("fromNode", jstr(e.From))
		ev.set("fromSide", jstr(fs))
		ev.set("toNode", jstr(e.To))
		ev.set("toSide", jstr(ts))
		if e.Label != "" {
			ev.set("label", jstr(e.Label))
		}
		edges = append(edges, ev)
	}
	st := createStep(p, "canvas", buildCanvasText(nodes, edges), nil, ctx)
	return []rawStep{st}, map[string]any{"path": p, "nodes": len(nodes), "edges": len(edges)}, nil
}

// ---- projects and sprints ------------------------------------------------------

var reProjectKey = regexp.MustCompile(`^[A-Z][A-Z0-9]{1,9}$`)

func planProjectCreate(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Path     string   `json:"path"`
		Key      string   `json:"key"`
		Name     string   `json:"name"`
		Owner    string   `json:"owner"`
		Cadence  string   `json:"cadence"`
		Workflow []string `json:"workflow"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	dir, err := cleanPath(strings.TrimSuffix(a.Path, "/"), "")
	if err != nil {
		return nil, nil, err
	}
	if !reProjectKey.MatchString(a.Key) {
		return nil, nil, errf(ErrInvalidArgs, "key must be 2-10 capitals/digits starting with a letter")
	}
	if a.Cadence == "" {
		a.Cadence = "2w"
	}
	if a.Cadence != "1w" && a.Cadence != "2w" && a.Cadence != "3w" && a.Cadence != "4w" {
		return nil, nil, errf(ErrInvalidArgs, "cadence is 1w, 2w, 3w or 4w")
	}
	name := oneLine(a.Name)
	if name == "" {
		name = path.Base(dir)
	}
	pm, bl := dir+"/project.md", dir+"/backlog.md"
	if in.exists(pm) || in.exists(bl) {
		return nil, nil, errf(ErrConflict, "%s already holds a project", dir)
	}
	meta := map[string]any{"lumi": "project", "key": a.Key, "status": "active", "cadence": a.Cadence, "title": name}
	if a.Owner != "" {
		meta["owner"] = a.Owner
	}
	if len(a.Workflow) > 0 {
		wf := make([]any, len(a.Workflow))
		for i, w := range a.Workflow {
			wf[i] = oneLine(w)
		}
		meta["workflow"] = wf
	}
	steps := []rawStep{createStep(pm, "markdown", "# "+name+"\n", meta, ctx)}
	var bmeta map[string]any
	if !ctx.inline() {
		bmeta = map[string]any{"kanban-plugin": "board"}
	}
	steps = append(steps, createStep(bl, "board", boardBody([]string{"Ideias", "Pronto", "Refinar"}, nil, ctx), bmeta, ctx))
	return steps, map[string]any{"project": pm, "backlog": bl}, nil
}

// projectRoot finds the folder holding project.md for a note path.
func projectRoot(in *MultiIn, p string) string {
	d := path.Dir(p)
	for i := 0; i < 3 && d != "." && d != "/"; i++ {
		if in.exists(d + "/project.md") {
			return d
		}
		d = path.Dir(d)
	}
	if in.exists("project.md") {
		return "."
	}
	return ""
}

func isoWeekName(d time.Time) string {
	y, w := d.ISOWeek()
	return strconv.Itoa(y) + "-S" + pad2(w)
}

func pad2(n int) string {
	if n < 10 {
		return "0" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}

func cadenceDays(c string) int {
	if len(c) == 2 && c[1] == 'w' && c[0] >= '1' && c[0] <= '4' {
		return int(c[0]-'0') * 7
	}
	return 14
}

func planSprintCreate(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Project  string   `json:"project"`
		Start    string   `json:"start"`
		End      string   `json:"end"`
		Name     string   `json:"name"`
		Goal     string   `json:"goal"`
		Capacity *float64 `json:"capacity"`
		Lanes    []string `json:"lanes"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	dir := strings.TrimSuffix(a.Project, "/")
	pm := dir + "/project.md"
	if dir == "" || dir == "." {
		pm = "project.md"
	}
	proj, ok := in.Notes[pm]
	if !ok {
		return nil, nil, errf(ErrNotFound, "%s not found", pm)
	}
	pmeta := noteMeta(proj, ctx)
	if a.Start == "" {
		a.Start = ctx.today()
	}
	st, perr := time.Parse("2006-01-02", a.Start)
	if perr != nil {
		return nil, nil, errf(ErrInvalidArgs, "start must be YYYY-MM-DD")
	}
	cad, _ := pmeta["cadence"].(string)
	if a.End == "" {
		a.End = st.AddDate(0, 0, cadenceDays(cad)-1).Format("2006-01-02")
	} else if en, err := time.Parse("2006-01-02", a.End); err != nil || en.Before(st) {
		return nil, nil, errf(ErrInvalidArgs, "end must be YYYY-MM-DD on or after start")
	}
	name := oneLine(a.Name)
	if name == "" {
		name = isoWeekName(st)
	}
	p, err := cleanPath(path.Join(dir, "sprints", name), ".md")
	if err != nil {
		return nil, nil, err
	}
	if in.exists(p) {
		return nil, nil, errf(ErrConflict, "%s exists", p)
	}
	lanes := a.Lanes
	if len(lanes) == 0 {
		if wf, ok := pmeta["workflow"].([]any); ok {
			for _, w := range wf {
				if s, ok := w.(string); ok && s != "" {
					lanes = append(lanes, s)
				}
			}
		}
	}
	if len(lanes) == 0 {
		lanes = []string{"A fazer", "Fazendo", "Revisão", "Feito"}
	}
	meta := map[string]any{"lumi": "sprint", "start": a.Start, "end": a.End, "status": "active", "kanban-plugin": "board"}
	if a.Goal != "" {
		meta["goal"] = oneLine(a.Goal)
	}
	if a.Capacity != nil {
		meta["capacity"] = *a.Capacity
	}
	body := boardBody(lanes, map[string]bool{lanes[len(lanes)-1]: true}, ctx)
	if ctx.inline() {
		delete(meta, "kanban-plugin") // already in the BuildKanban block
	}
	return []rawStep{createStep(p, "board", body, meta, ctx)}, map[string]any{"path": p, "name": name, "start": a.Start, "end": a.End}, nil
}

// withBlockID returns a card body whose first line carries a ^id.
func withBlockID(b *Board, c *Card, ctx *Ctx) (string, string) {
	body := cardBody(b, c)
	if id := cardID(b, c); id != "" {
		return body, id
	}
	id := ctx.nextBlockID()
	return appendIDFirstLine(body, id), id
}

func appendIDFirstLine(body, id string) string {
	first, rest, has := strings.Cut(body, "\n")
	cr := strings.HasSuffix(first, "\r")
	first = strings.TrimRight(strings.TrimSuffix(first, "\r"), " \t") + " ^" + id
	if cr {
		first += "\r"
	}
	if has {
		return first + "\n" + rest
	}
	return first
}

// insertCards plans inserting bodies at the end of lane (one edit).
func insertCards(b *Board, lane *Lane, bodies []string) Edit {
	ins := cardInsertion(b, lane, len(lane.Cards), nil)
	return Edit{ins.at, ins.at, ins.before + strings.Join(bodies, b.EOL) + ins.after}
}

func deleteCards(b *Board, cs []*Card) []Edit {
	var es []Edit
	for _, c := range cs {
		f, t := cardDeleteRange(b, c)
		es = append(es, Edit{f, t, ""})
	}
	return mergeTouching(b.Text, es)
}

func boardOf(in *MultiIn, p string, ctx *Ctx) (*Board, NoteIn, *Ctx, *OpError) {
	n, err := in.note(p)
	if err != nil {
		return nil, n, nil, err
	}
	c := noteCtx(ctx, p, n)
	if c.Kind != "board" {
		return nil, n, nil, errf(ErrWrongKind, "%s is not a board", p)
	}
	return ParseKanban(n.Text), n, c, nil
}

func planSprintPlan(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Sprint  string     `json:"sprint"`
		Backlog string     `json:"backlog"`
		Cards   []CardAddr `json:"cards"`
		Lane    *LaneRef   `json:"lane"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if len(a.Cards) == 0 {
		return nil, nil, errf(ErrInvalidArgs, "cards is empty")
	}
	if a.Backlog == "" {
		root := projectRoot(in, a.Sprint)
		if root == "" {
			return nil, nil, errf(ErrInvalidArgs, "backlog is required outside a project")
		}
		a.Backlog = path.Join(root, "backlog.md")
	}
	sb, sn, sctx, err := boardOf(in, a.Sprint, ctx)
	if err != nil {
		return nil, nil, err
	}
	bb, bn, bctx, err := boardOf(in, a.Backlog, ctx)
	if err != nil {
		return nil, nil, err
	}
	if len(sb.Lanes) == 0 {
		return nil, nil, errf(ErrInvalidArgs, "the sprint board has no lanes")
	}
	lane := sb.Lanes[0]
	if a.Lane != nil {
		if lane, err = resolveLane(sb, sctx, *a.Lane); err != nil {
			return nil, nil, err
		}
	}
	var src []*Card
	seen := map[*Card]bool{}
	var bodies []string
	for _, ad := range a.Cards {
		c, err := resolveCard(bb, bctx, ad)
		if err != nil {
			return nil, nil, err
		}
		if seen[c] {
			return nil, nil, errf(ErrInvalidArgs, "card listed twice")
		}
		seen[c] = true
		src = append(src, c)
		body, _ := withBlockID(bb, c, ctx)
		bodies = append(bodies, body)
	}
	ins := insertCards(sb, lane, bodies)
	steps := []rawStep{
		{note: a.Sprint, text: sn.Text, edits: []Edit{ins}},
		{note: a.Backlog, text: bn.Text, edits: deleteCards(bb, src)},
	}
	after := ParseKanban(Apply(sn.Text, []Edit{ins}))
	var addrs []CardAddr
	for _, l := range after.Lanes {
		if l.Index == lane.Index {
			for _, c := range l.Cards[len(l.Cards)-len(bodies):] {
				addrs = append(addrs, addrOf(after, c))
			}
		}
	}
	return steps, map[string]any{"cards": addrs}, nil
}

func planSprintClose(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Sprint  string `json:"sprint"`
		Carry   string `json:"carry"`
		Next    string `json:"next"`
		Backlog string `json:"backlog"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if a.Carry == "" {
		a.Carry = "backlog"
	}
	target := ""
	switch a.Carry {
	case "next":
		if a.Next == "" {
			return nil, nil, errf(ErrInvalidArgs, "carry=next needs next")
		}
		target = a.Next
	case "backlog":
		target = a.Backlog
		if target == "" {
			root := projectRoot(in, a.Sprint)
			if root == "" {
				return nil, nil, errf(ErrInvalidArgs, "backlog is required outside a project")
			}
			target = path.Join(root, "backlog.md")
		}
	default:
		return nil, nil, errf(ErrInvalidArgs, "carry is next or backlog")
	}
	sb, sn, sctx, err := boardOf(in, a.Sprint, ctx)
	if err != nil {
		return nil, nil, err
	}
	smeta := noteMeta(sn, sctx)
	if s, _ := smeta["status"].(string); s == "closed" {
		return []rawStep{}, map[string]any{"carried": 0, "to": target, "already_closed": true}, nil
	}
	var open []*Card
	var bodies []string
	for _, l := range sb.Lanes {
		if l.Complete {
			continue
		}
		for _, c := range l.Cards {
			if !c.Checked {
				open = append(open, c)
				body, _ := withBlockID(sb, c, ctx)
				bodies = append(bodies, body)
			}
		}
	}
	var steps []rawStep
	if len(open) > 0 {
		tb, tn, _, err := boardOf(in, target, ctx)
		if err != nil {
			return nil, nil, err
		}
		if len(tb.Lanes) == 0 {
			return nil, nil, errf(ErrInvalidArgs, "%s has no lanes", target)
		}
		steps = append(steps, rawStep{note: target, text: tn.Text, edits: []Edit{insertCards(tb, tb.Lanes[0], bodies)}})
	}
	ss := rawStep{note: a.Sprint, text: sn.Text, edits: deleteCards(sb, open), cur: smeta}
	plan := &Plan{Edits: ss.edits}
	withMeta(sn.Text, sctx, plan, MetaPatch{Set: map[string]any{"status": "closed"}})
	ss.edits, ss.meta = plan.Edits, plan.Meta
	steps = append(steps, ss)
	return steps, map[string]any{"carried": len(open), "to": target}, nil
}

// ---- reads ------------------------------------------------------------------

type burnPoint struct {
	Date      string  `json:"date"`
	Remaining float64 `json:"remaining"`
}

func cardEst(m CardMeta) float64 {
	if m.Est != nil {
		return *m.Est
	}
	return 1
}

func sprintStatus(b *Board, meta map[string]any, today string) map[string]any {
	res := map[string]any{}
	lanes := []map[string]any{}
	total, done := 0.0, 0.0
	type cm struct {
		m        CardMeta
		finished bool
	}
	var all []cm
	var overdue []CardAddr
	for _, l := range b.Lanes {
		est := 0.0
		for _, c := range l.Cards {
			m := metaOf(firstLine(b, c))
			e := cardEst(m)
			est += e
			total += e
			fin := l.Complete || c.Checked
			if fin {
				done += e
			}
			all = append(all, cm{m, fin})
			if !fin && m.Due != "" && m.Due < today {
				overdue = append(overdue, addrOf(b, c))
			}
		}
		lanes = append(lanes, map[string]any{"title": l.Title, "cards": len(l.Cards), "est": est, "complete": l.Complete})
	}
	res["lanes"] = lanes
	res["total_est"] = total
	res["done_est"] = done
	res["overdue"] = overdue
	if overdue == nil {
		res["overdue"] = []CardAddr{}
	}
	for _, k := range []string{"start", "end", "goal", "status"} {
		if v, ok := meta[k]; ok {
			res[k] = v
		}
	}
	start, _ := meta["start"].(string)
	end, _ := meta["end"].(string)
	st, e1 := time.Parse("2006-01-02", start)
	en, e2 := time.Parse("2006-01-02", end)
	if e1 == nil && e2 == nil && !en.Before(st) && en.Sub(st) < 120*24*time.Hour {
		var pts []burnPoint
		for d := st; !d.After(en); d = d.AddDate(0, 0, 1) {
			ds := d.Format("2006-01-02")
			rem := 0.0
			for _, c := range all {
				if c.m.Created != "" && c.m.Created > ds {
					continue
				}
				if c.m.Done != "" && c.m.Done <= ds {
					continue
				}
				if c.finished && c.m.Done == "" {
					continue // finished without a stamp: counted as done from the start
				}
				rem += cardEst(c.m)
			}
			pts = append(pts, burnPoint{ds, rem})
		}
		res["burndown"] = pts
		if t, err := time.Parse("2006-01-02", today); err == nil {
			left := int(math.Round(en.Sub(t).Hours()/24)) + 1
			res["days_left"] = max(0, left)
		}
	}
	return res
}

func planSprintStatus(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct{}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	b, err := needBoard(text, ctx)
	if err != nil {
		return nil, err
	}
	return &Plan{Result: sprintStatus(b, currentMeta(text, ctx), ctx.today())}, nil
}

func planProjectList(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct{}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	keys := make([]string, 0, len(in.Notes))
	for k := range in.Notes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := []map[string]any{}
	for _, k := range keys {
		m := noteMeta(in.Notes[k], ctx)
		if v, _ := m["lumi"].(string); v == "project" {
			e := map[string]any{"path": k}
			for _, f := range []string{"key", "title", "status", "owner", "cadence"} {
				if v, ok := m[f]; ok {
					e[f] = v
				}
			}
			out = append(out, e)
		}
	}
	return nil, map[string]any{"projects": out}, nil
}

func planProjectStatus(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Project string `json:"project"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	dir := strings.TrimSuffix(a.Project, "/")
	pm := path.Join(dir, "project.md")
	proj, err := in.note(pm)
	if err != nil {
		return nil, nil, err
	}
	pmeta := noteMeta(proj, ctx)
	today := ctx.today()
	res := map[string]any{"project": pm}
	for _, f := range []string{"key", "title", "status"} {
		if v, ok := pmeta[f]; ok {
			res[f] = v
		}
	}
	if bn, ok := in.Notes[path.Join(dir, "backlog.md")]; ok {
		bb := ParseKanban(bn.Text)
		n := 0
		for _, l := range bb.Lanes {
			n += len(l.Cards)
		}
		res["backlog_cards"] = n
	}
	keys := make([]string, 0)
	prefix := path.Join(dir, "sprints") + "/"
	for k := range in.Notes {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	sprints := []map[string]any{}
	overdue := []map[string]any{}
	for _, k := range keys {
		n := in.Notes[k]
		m := noteMeta(n, ctx)
		b := ParseKanban(n.Text)
		st := sprintStatus(b, m, today)
		e := map[string]any{"path": k, "status": m["status"], "start": m["start"], "end": m["end"], "total_est": st["total_est"], "done_est": st["done_est"]}
		s, _ := m["start"].(string)
		en, _ := m["end"].(string)
		if s != "" && s <= today && today <= en && m["status"] != "closed" {
			res["current"] = k
		}
		sprints = append(sprints, e)
		for _, ad := range st["overdue"].([]CardAddr) {
			overdue = append(overdue, map[string]any{"note": k, "card": ad})
		}
	}
	res["sprints"] = sprints
	res["overdue"] = overdue
	return nil, res, nil
}

// ---- card.promote -------------------------------------------------------------

// promoteLink is the card's link to the promoted note in ctx.link_style:
// `[<title>](<rel/path.md>)` (markdown, the default) or the shortest
// unambiguous `[[<KEY>-<n> <title>]]` (wiki).
func promoteLink(in *MultiIn, ctx *Ctx, board, np, title string) string {
	if ctx.LinkStyle == LinkStyleWiki {
		ix := NewLinkIndex(append(linkFiles(in), np))
		if t, ok := ix.ShortestWikiTarget(board, np); ok {
			return "[[" + t + "]]"
		}
	}
	return MarkdownLink(board, np, title, "", false)
}

var reFileUnsafe = regexp.MustCompile(`[\\/:*?"<>|\[\]#^]+`)

func planCardPromote(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Board  string   `json:"board"`
		Card   CardAddr `json:"card"`
		Title  string   `json:"title"`
		Folder string   `json:"folder"`
		Key    string   `json:"key"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	b, bn, bctx, err := boardOf(in, a.Board, ctx)
	if err != nil {
		return nil, nil, err
	}
	c, err := resolveCard(b, bctx, a.Card)
	if err != nil {
		return nil, nil, err
	}
	first := firstLine(b, c)
	content := first[c.TextStart-c.Start:]
	toks := ParseTokens(content)
	// title: the content without tokens
	var plain strings.Builder
	last := 0
	var kept []string
	for _, t := range toks {
		plain.WriteString(content[last:t.Start])
		last = t.End
		if t.Field != "id" {
			kept = append(kept, content[t.Start:t.End])
		}
	}
	plain.WriteString(content[last:])
	title := oneLine(a.Title)
	if title == "" {
		title = strings.Join(strings.Fields(plain.String()), " ")
	}
	title = strings.TrimSpace(reFileUnsafe.ReplaceAllString(title, " "))
	title = strings.Join(strings.Fields(title), " ")
	if r := []rune(title); len(r) > 80 {
		title = strings.TrimSpace(string(r[:80]))
	}
	if title == "" {
		return nil, nil, errf(ErrInvalidArgs, "the card has no title; pass title")
	}
	root := projectRoot(in, a.Board)
	key := a.Key
	if key == "" && root != "" {
		if pn, ok := in.Notes[path.Join(root, "project.md")]; ok {
			key, _ = noteMeta(pn, ctx)["key"].(string)
		}
	}
	folder := a.Folder
	if folder == "" {
		if root != "" {
			folder = path.Join(root, "notas")
		} else {
			folder = path.Dir(a.Board)
		}
	}
	name := title
	if key != "" {
		if !reProjectKey.MatchString(key) {
			return nil, nil, errf(ErrInvalidArgs, "invalid project key %q", key)
		}
		re := regexp.MustCompile(`(^|/)` + key + `-(\d+)(?: [^/]*)?\.md$`)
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
		name = key + "-" + strconv.Itoa(n+1) + " " + title
	}
	np, perr := cleanPath(path.Join(folder, name), ".md")
	if perr != nil {
		return nil, nil, perr
	}
	if in.exists(np) {
		return nil, nil, errf(ErrConflict, "%s exists", np)
	}
	// new note
	m := metaOf(content)
	meta := map[string]any{"title": title, "status": b.Lanes[c.Lane].Title}
	if m.Due != "" {
		meta["due"] = m.Due
	}
	if len(m.Assignees) > 0 {
		meta["assignee"] = m.Assignees[0]
	}
	body := "# " + title + "\n"
	if parts := strings.SplitN(c.Text, "\n", 2); len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
		body += "\n" + strings.TrimRight(parts[1], " \t\n") + "\n"
	}
	steps := []rawStep{createStep(np, "markdown", body, meta, ctx)}
	// the card becomes a link + its tokens + ^id
	id := cardID(b, c)
	if id == "" {
		id = bctx.nextBlockID()
		ctx.idn = bctx.idn
	}
	link := promoteLink(in, ctx, a.Board, np, title)
	repl := link
	if len(kept) > 0 {
		repl += " " + strings.Join(kept, " ")
	}
	repl += " ^" + id
	var es []Edit
	if e, ok := DiffRange(b.Text[c.TextStart:c.TextEnd], repl, c.TextStart); ok {
		es = append(es, e)
	}
	steps = append(steps, rawStep{note: a.Board, text: bn.Text, edits: es})
	return steps, map[string]any{"note": np, "link": link, "card": CardAddr{ID: id, Lane: b.Lanes[c.Lane].Title, H: Hash(b.Text[c.Start:c.TextStart] + repl), I: c.Index}}, nil
}
