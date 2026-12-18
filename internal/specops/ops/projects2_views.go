package ops

// Projects v2 reads and the project / cycle / release planners
// (SPEC-PROJECTS-V2 §7): issue.list, project.create/set/list/status,
// roadmap.read, cycle.create/set/plan/close, release.create/set.

import (
	"encoding/json"
	"math"
	"path"
	"sort"
	"strconv"
	"strings"
)

// ---- rows ----------------------------------------------------------------------

func (b *book) rowView(r *issueRow) map[string]any {
	v := map[string]any{"path": r.path, "key": r.key, "title": r.title, "type": r.typ, "status": r.status,
		"category": r.category, "rank": r.rank, "projects": append([]string{}, r.projects...)}
	set := func(k, s string) {
		if s != "" {
			v[k] = s
		}
	}
	set("priority", r.priority)
	set("assignee", r.assignee)
	set("start", r.start)
	set("due", r.due)
	if r.parent != nil && r.parent.Path != "" {
		v["parent"] = r.parent.Path
	}
	if r.cycle != nil && r.cycle.Path != "" {
		v["cycle"] = r.cycle.Path
	}
	if r.rel != nil && r.rel.Path != "" {
		v["release"] = r.rel.Path
	}
	if r.est != nil {
		v["est"] = *r.est
	}
	if len(r.labels) > 0 {
		v["labels"] = anyList(r.labels)
	}
	if CategoryClosed(r.category) {
		ca := r.closedAt
		if ca == "" {
			if u := metaString(r.meta, "updated_at"); len(u) >= 10 && isoDate(u[:10]) {
				ca = u[:10]
			}
		}
		set("closed_at", ca)
	}
	for k, on := range map[string]bool{"broken": r.broken, "stale": r.stale, "broken_parent": r.brokenParent,
		"duplicate_key": r.dupKey, "incomplete": r.incomplete} {
		if on {
			v[k] = true
		}
	}
	return v
}

func (r *issueRow) inProject(p string) bool {
	for _, x := range r.projects {
		if x == p {
			return true
		}
	}
	return false
}

// projectRows are the rows of one project's view (the overview, `all` or
// "" = every row), in the global order.
func (b *book) projectRows(arg string) ([]*issueRow, *lumiNote, *OpError) {
	if arg == "" || foldName(arg) == "all" {
		return b.rows, nil, nil
	}
	n, err := b.findNote("project", arg)
	if err != nil {
		return nil, nil, err
	}
	if n.overall {
		return b.rows, n, nil
	}
	var out []*issueRow
	for _, r := range b.rows {
		if r.inProject(n.path) {
			out = append(out, r)
		}
	}
	return out, n, nil
}

// ---- issue.list ----------------------------------------------------------------

func planIssueList2(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	if err := refuseV1Args(raw, "open", "sprint", "assignee", "epic", "milestone", "label"); err != nil {
		return nil, nil, err
	}
	var a struct {
		Project string `json:"project"`
		Query   string `json:"query"`
		Tree    bool   `json:"tree"`
		Limit   int    `json:"limit"`
		Cursor  string `json:"cursor"`
		Since   any    `json:"since"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if a.Since != nil {
		// the index delta needs the vault's change_seq, which only the executor has (ComputeIndexDelta is the contract)
		return nil, nil, errf(ErrInvalidArgs, "since is served by the executor's index, not by the planner")
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	scope, _, err := b.projectRows(a.Project)
	if err != nil {
		return nil, nil, err
	}
	limit := a.Limit
	if limit == 0 {
		limit = 200
	}
	if limit < 1 || limit > 1000 {
		return nil, nil, errf(ErrInvalidArgs, "limit is 1 to 1000")
	}
	off := 0
	if a.Cursor != "" {
		o, perr := strconv.Atoi(a.Cursor)
		if perr != nil || o < 0 {
			return nil, nil, errf(ErrInvalidArgs, "invalid cursor")
		}
		off = o
	}
	q := ParseQuery(a.Query)
	qc := b.queryCtx()
	var hit []*issueRow
	in2 := map[*issueRow]bool{}
	for _, r := range scope {
		if qc.matches(r, q) {
			hit = append(hit, r)
			in2[r] = true
		}
	}
	type line struct {
		r     *issueRow
		depth int
		ghost bool
	}
	var lines []line
	if a.Tree {
		show := map[*issueRow]bool{}
		for _, r := range hit {
			for cur := r; cur != nil && !show[cur]; cur = cur.treeParent {
				show[cur] = true
			}
		}
		ch := b.children()
		var walk func(r *issueRow, d int)
		walk = func(r *issueRow, d int) {
			lines = append(lines, line{r, d, !in2[r]})
			for _, c := range ch[r] {
				if show[c] {
					walk(c, d+1)
				}
			}
		}
		for _, r := range b.rows {
			if show[r] && r.treeParent == nil {
				walk(r, 0)
			}
		}
	} else {
		for _, r := range hit {
			lines = append(lines, line{r: r})
		}
	}
	total := len(lines)
	end := off + limit
	if off > total {
		off = total
	}
	if end > total {
		end = total
	}
	ch := b.children()
	rows := []map[string]any{}
	for _, l := range lines[off:end] {
		v := b.rowView(l.r)
		if a.Tree {
			v["depth"] = l.depth
			if l.ghost {
				v["ghost"] = true
			}
			if ru, ok := rollup(l.r, ch); ok {
				v["rollup"] = ru
			}
		}
		rows = append(rows, v)
	}
	res := map[string]any{"rows": rows, "total": total}
	if end < total {
		res["next"] = strconv.Itoa(end)
	}
	return nil, res, nil
}

// ---- projects ------------------------------------------------------------------

func projectView(n *lumiNote) map[string]any {
	v := map[string]any{"path": n.path, "title": n.title}
	st := foldName(metaString(n.meta, "status"))
	switch st {
	case "paused", "archived":
	default:
		st = "active"
	}
	v["status"] = st
	for _, k := range []string{"owner", "color", "start", "target", "filter"} {
		if s := metaString(n.meta, k); s != "" {
			v[k] = s
		}
	}
	if n.overall {
		v["overview"] = true
	}
	return v
}

func planProjectCreate2(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	if err := refuseV1Args(raw, "path", "key", "name", "cadence", "workflow"); err != nil {
		return nil, nil, err
	}
	var a struct {
		Title  string `json:"title"`
		Owner  string `json:"owner"`
		Color  string `json:"color"`
		Start  string `json:"start"`
		Target string `json:"target"`
		Filter string `json:"filter"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	title := oneLine(a.Title)
	ft := fileTitle(title)
	if title == "" || ft == "" {
		return nil, nil, errf(ErrInvalidArgs, "title is empty")
	}
	if a.Color != "" && !reColor.MatchString(a.Color) {
		return nil, nil, errf(ErrInvalidArgs, "invalid color")
	}
	for _, d := range []struct{ n, v string }{{"start", a.Start}, {"target", a.Target}} {
		if e := optDate(d.n, d.v); e != nil {
			return nil, nil, e
		}
	}
	if len(a.Filter) > 200 {
		return nil, nil, errf(ErrInvalidArgs, "filter is at most 200 characters")
	}
	np, perr := cleanPath(path.Join(ctx.folder("project"), ft), ".md")
	if perr != nil {
		return nil, nil, perr
	}
	if in.exists(np) {
		return nil, nil, errf(ErrConflict, "%s exists", np)
	}
	meta := map[string]any{"lumi": "project", "title": title, "status": "active"}
	for k, v := range map[string]string{"owner": strings.TrimPrefix(oneLine(a.Owner), "@"), "color": a.Color, "start": a.Start, "target": a.Target, "filter": oneLine(a.Filter)} {
		if v != "" {
			meta[k] = v
		}
	}
	return []rawStep{createStep(np, "markdown", "# "+title+"\n", meta, ctx)}, map[string]any{"path": np}, nil
}

func planProjectSet(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Project string `json:"project"`
		Field   string `json:"field"`
		Value   any    `json:"value"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	n, err := b.findNote("project", a.Project)
	if err != nil {
		return nil, nil, err
	}
	pt := newPatch(n.meta)
	switch a.Field {
	case "rules":
		// the whole object; null clears (§3.6)
		if a.Value == nil {
			pt.put("rules", nil)
		} else {
			norm, msg := NormalizeProjectRules(a.Value)
			if msg != "" {
				return nil, nil, errf(ErrInvalidArgs, "%s", msg)
			}
			if len(norm) == 0 {
				pt.put("rules", nil)
			} else {
				pt.put("rules", norm)
			}
		}
	case "scope":
		// `all` makes the project the overview (§3.2); null makes it an ordinary project
		if a.Value != nil {
			if s, ok := a.Value.(string); !ok || oneLine(s) != "all" {
				return nil, nil, errf(ErrInvalidArgs, "scope is \"all\" (or null to clear)")
			}
			pt.put("scope", "all")
		} else {
			pt.put("scope", nil)
		}
	default:
		if err := setNoteField(pt, "project", a.Field, a.Value, map[string]string{
			"title": "str!", "status": "enum:active,paused,archived!", "owner": "user", "color": "color",
			"start": "date", "target": "date", "filter": "text200"}); err != nil {
			return nil, nil, err
		}
	}
	var steps []rawStep
	if st := b.patchStep(n.path, pt); st != nil {
		steps = append(steps, *st)
	}
	return steps, map[string]any{"project": n.path, "field": a.Field, "changed": len(steps) > 0}, nil
}

// setNoteField applies one scalar field of a project / cycle / release
// note. spec maps a field to its type: `str` (non-empty one line),
// `enum:a,b`, `user`, `color`, `date`, `num`, `text200`; a trailing `!`
// means the field cannot be unset.
func setNoteField(pt *patch, kind, field string, v any, spec map[string]string) *OpError {
	sp, ok := spec[field]
	if !ok {
		return errf(ErrInvalidArgs, "field %q cannot be set on a %s", field, kind)
	}
	required := strings.HasSuffix(sp, "!")
	sp = strings.TrimSuffix(sp, "!")
	if v == nil {
		if required {
			return errf(ErrInvalidArgs, "%s cannot be unset", field)
		}
		pt.put(field, nil)
		return nil
	}
	s, isStr := v.(string)
	s = oneLine(s)
	bad := func(what string) *OpError { return errf(ErrInvalidArgs, "%s is %s", field, what) }
	switch {
	case sp == "str":
		if !isStr || s == "" {
			return bad("a non-empty string")
		}
		pt.put(field, s)
	case strings.HasPrefix(sp, "enum:"):
		if !isStr || !containsStr(strings.Split(strings.TrimPrefix(sp, "enum:"), ","), s) {
			return bad("one of " + strings.TrimPrefix(sp, "enum:"))
		}
		pt.put(field, s)
	case sp == "user":
		s = strings.TrimPrefix(s, "@")
		if !isStr || s == "" {
			return bad("a username")
		}
		pt.put(field, s)
	case sp == "color":
		if !isStr || !reColor.MatchString(s) {
			return bad("a tone name (SPEC-CORES-TIPOS §2) or 1 to 6")
		}
		pt.put(field, s)
	case sp == "date":
		if !isStr || !isoDate(s) {
			return bad("YYYY-MM-DD")
		}
		pt.put(field, s)
	case sp == "num":
		f, ok := numberArg(v)
		if !ok {
			return bad("a number ≥ 0")
		}
		pt.put(field, f)
	case sp == "text200":
		if !isStr || len(s) > 200 || s == "" {
			return bad("a text of at most 200 characters")
		}
		pt.put(field, s)
	}
	return nil
}

func planProjectList2(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	if err := decodeArgs(raw, &struct{}{}); err != nil {
		return nil, nil, err
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	out := []map[string]any{}
	for _, n := range b.kinds["project"].notes {
		v := projectView(n)
		total, open := 0, 0
		for _, r := range b.rows {
			if n.overall || r.inProject(n.path) {
				total++
				if CategoryOpen(r.category) {
					open++
				}
			}
		}
		v["issues"] = map[string]any{"total": total, "open": open}
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool {
		ti, tj := foldName(out[i]["title"].(string)), foldName(out[j]["title"].(string))
		if ti != tj {
			return ti < tj
		}
		return out[i]["path"].(string) < out[j]["path"].(string)
	})
	return nil, map[string]any{"projects": out}, nil
}

// ---- project.status ------------------------------------------------------------

func issueStats(rows []*issueRow) (stats map[string]any, byType map[string]int) {
	var total, open, backlog, active, done int
	byType = map[string]int{}
	for _, r := range rows {
		total++
		byType[r.typ]++
		switch r.category {
		case CatBacklog:
			backlog++
			open++
		case CatTodo:
			open++
		case CatActive:
			active++
			open++
		case CatDone:
			done++
		}
	}
	return map[string]any{"total": total, "open": open, "backlog": backlog, "active": active, "done": done}, byType
}

type cycleInfo struct{ path, title, start, end, status string }

func (b *book) cycleInfo(p string) cycleInfo {
	n := b.noteOf("cycle", p)
	if n == nil {
		return cycleInfo{path: p}
	}
	return cycleInfo{p, n.title, metaString(n.meta, "start"), metaString(n.meta, "end"), foldName(metaString(n.meta, "status"))}
}

func (b *book) projectStatus(rows []*issueRow, velocityN int) map[string]any {
	stats, byType := issueStats(rows)
	res := map[string]any{"issues": stats, "by_type": byType}
	if cur, _ := b.currentCycles(); cur != "" {
		ci := b.cycleInfo(cur)
		var n, d int
		var est, dest float64
		for _, r := range rows {
			if r.cycle != nil && r.cycle.Path == cur {
				n++
				est += r.leafEst()
				if r.category == CatDone {
					d++
					dest += r.leafEst()
				}
			}
		}
		cv := map[string]any{"path": cur, "title": ci.title, "start": ci.start, "end": ci.end, "issues": n, "done": d,
			"est": round2(est), "done_est": round2(dest), "percent": percent(dest, est)}
		res["cycle"] = cv
		h := sprintHealth(cur, ci.start, ci.end, b.today, est, dest, 0)
		if s, ok := h["state"].(string); ok {
			res["health"] = s
		} else {
			res["health"] = "none"
		}
	} else {
		res["health"] = "none"
	}
	// the next release: the open release with the earliest due among the view's issues
	type rel struct {
		path, due string
		n, done   int
	}
	rels := map[string]*rel{}
	for _, r := range rows {
		if r.rel != nil && r.rel.Path != "" {
			x := rels[r.rel.Path]
			if x == nil {
				x = &rel{path: r.rel.Path}
				rels[r.rel.Path] = x
			}
			x.n++
			if r.category == CatDone {
				x.done++
			}
		}
	}
	var best *rel
	for _, x := range rels {
		n := b.noteOf("release", x.path)
		if n == nil || foldName(metaString(n.meta, "status")) == "released" {
			continue
		}
		x.due = metaString(n.meta, "due")
		if best == nil || (x.due != "" && (best.due == "" || x.due < best.due)) || (x.due == best.due && x.path < best.path) {
			best = x
		}
	}
	if best != nil {
		n := b.noteOf("release", best.path)
		res["release"] = map[string]any{"path": best.path, "title": n.title, "due": best.due, "issues": best.n, "done": best.done,
			"percent": percent(float64(best.done), float64(best.n))}
	}
	// velocity over the last closed cycles
	var closed []cycleInfo
	for _, n := range b.kinds["cycle"].notes {
		if foldName(metaString(n.meta, "status")) == "closed" {
			closed = append(closed, b.cycleInfo(n.path))
		}
	}
	sort.SliceStable(closed, func(i, j int) bool {
		if closed[i].end != closed[j].end {
			return closed[i].end > closed[j].end
		}
		return closed[i].path < closed[j].path
	})
	if velocityN <= 0 {
		velocityN = 3
	}
	vel := []map[string]any{}
	sum := 0.0
	for _, c := range closed {
		if len(vel) == velocityN {
			break
		}
		pts, cnt := 0.0, 0
		for _, r := range rows {
			if r.cycle != nil && r.cycle.Path == c.path && r.category == CatDone && r.closedAt != "" && c.end != "" && r.closedAt <= c.end {
				pts += r.leafEst()
				cnt++
			}
		}
		vel = append(vel, map[string]any{"cycle": c.path, "title": c.title, "end": c.end, "points": round2(pts), "issues": cnt})
		sum += pts
	}
	avg := 0.0
	if len(vel) > 0 {
		avg = round2(sum / float64(len(vel)))
	}
	res["velocity"] = map[string]any{"cycles": vel, "average": avg}
	res["rerank_suggested"] = b.rerankSuggested()
	return res
}

func (b *book) rerankSuggested() bool {
	for _, r := range b.rows {
		if len(r.rank) > RankSuggestLen {
			return true
		}
	}
	return false
}

func planProjectStatus2(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Project  string `json:"project"`
		Velocity int    `json:"velocity"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	rows, n, err := b.projectRows(a.Project)
	if err != nil {
		return nil, nil, err
	}
	if n == nil || n.overall {
		// the overview: one status over every issue, then one per project
		res := b.projectStatus(rows, a.Velocity)
		per := []map[string]any{}
		for _, pn := range b.kinds["project"].notes {
			if pn.overall || foldName(metaString(pn.meta, "status")) == "archived" {
				continue
			}
			pr, _, _ := b.projectRows(pn.path)
			s := b.projectStatus(pr, a.Velocity)
			s["project"], s["title"] = pn.path, pn.title
			per = append(per, s)
		}
		sort.SliceStable(per, func(i, j int) bool { return per[i]["project"].(string) < per[j]["project"].(string) })
		res["all"] = true
		res["projects"] = per
		return nil, res, nil
	}
	res := b.projectStatus(rows, a.Velocity)
	res["project"] = n.path
	return nil, res, nil
}

// ---- roadmap.read --------------------------------------------------------------

func planRoadmapRead2(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Project string `json:"project"`
		Query   string `json:"query"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	rows, n, err := b.projectRows(a.Project)
	if err != nil {
		return nil, nil, err
	}
	q := ParseQuery(a.Query)
	qc := b.queryCtx()
	lo, hi := "", ""
	span := func(ds ...string) {
		for _, d := range ds {
			if !isoDate(d) {
				continue
			}
			if lo == "" || d < lo {
				lo = d
			}
			if hi == "" || d > hi {
				hi = d
			}
		}
	}
	issues := []map[string]any{}
	relUse := map[string]bool{}
	cycUse := map[string]bool{}
	for _, r := range rows {
		if r.cycle != nil && r.cycle.Path != "" {
			cycUse[r.cycle.Path] = true
		}
		if r.rel != nil && r.rel.Path != "" {
			relUse[r.rel.Path] = true
		}
		if (r.start == "" && r.due == "") || !qc.matches(r, q) {
			continue
		}
		v := b.rowView(r)
		issues = append(issues, map[string]any{"path": r.path, "key": r.key, "title": r.title, "type": r.typ, "status": r.status,
			"category": r.category, "start": v["start"], "due": v["due"], "parent": v["parent"]})
		span(r.start, r.due)
	}
	releases := []map[string]any{}
	for _, rn := range b.kinds["release"].notes {
		st := foldName(metaString(rn.meta, "status"))
		if st != "released" {
			st = "open"
		}
		due := metaString(rn.meta, "due")
		if n != nil && !n.overall && !relUse[rn.path] {
			continue
		}
		var tot, dn int
		for _, r := range rows {
			if r.rel != nil && r.rel.Path == rn.path {
				tot++
				if r.category == CatDone {
					dn++
				}
			}
		}
		releases = append(releases, map[string]any{"path": rn.path, "title": rn.title, "due": due, "status": st,
			"issues": tot, "done": dn, "percent": percent(float64(dn), float64(tot))})
		span(due)
	}
	cycles := []map[string]any{}
	for _, cn := range b.kinds["cycle"].notes {
		if n != nil && !n.overall && !cycUse[cn.path] {
			continue
		}
		ci := b.cycleInfo(cn.path)
		st := ci.status
		switch st {
		case "active", "closed":
		default:
			st = "planned"
		}
		cycles = append(cycles, map[string]any{"path": cn.path, "title": ci.title, "start": ci.start, "end": ci.end, "status": st})
		span(ci.start, ci.end)
	}
	byDue := func(vs []map[string]any, k string) {
		sort.SliceStable(vs, func(i, j int) bool {
			a, _ := vs[i][k].(string)
			b2, _ := vs[j][k].(string)
			if (a == "") != (b2 == "") {
				return a != ""
			}
			if a != b2 {
				return a < b2
			}
			return vs[i]["path"].(string) < vs[j]["path"].(string)
		})
	}
	byDue(releases, "due")
	byDue(cycles, "start")
	byDue(issues, "start")
	if n != nil && !n.overall {
		span(metaString(n.meta, "start"), metaString(n.meta, "target"))
	}
	res := map[string]any{"today": b.today, "releases": releases, "cycles": cycles, "issues": issues}
	if lo != "" {
		res["span"] = map[string]any{"start": lo, "end": hi}
	}
	if n != nil {
		res["project"] = n.path
	}
	return nil, res, nil
}

// ---- cycles --------------------------------------------------------------------

func planCycleCreate(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Title    string `json:"title"`
		Start    string `json:"start"`
		End      string `json:"end"`
		Goal     string `json:"goal"`
		Capacity *any   `json:"capacity"`
		Status   string `json:"status"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	title := oneLine(a.Title)
	ft := fileTitle(title)
	if title == "" || ft == "" {
		return nil, nil, errf(ErrInvalidArgs, "title is empty")
	}
	if !isoDate(a.Start) || !isoDate(a.End) || a.End < a.Start {
		return nil, nil, errf(ErrInvalidArgs, "start and end are dates, end not before start")
	}
	status := "planned"
	if a.Status != "" {
		if !containsStr([]string{"planned", "active", "closed"}, a.Status) {
			return nil, nil, errf(ErrInvalidArgs, "status is planned, active or closed")
		}
		status = a.Status
	}
	np, perr := cleanPath(path.Join(ctx.folder("cycle"), ft), ".md")
	if perr != nil {
		return nil, nil, perr
	}
	if in.exists(np) {
		return nil, nil, errf(ErrConflict, "%s exists", np)
	}
	meta := map[string]any{"lumi": "cycle", "title": title, "start": a.Start, "end": a.End, "status": status}
	if g := oneLine(a.Goal); g != "" {
		meta["goal"] = g
	}
	if a.Capacity != nil {
		f, ok := numberArg(*a.Capacity)
		if !ok {
			return nil, nil, errf(ErrInvalidArgs, "capacity is a number ≥ 0")
		}
		meta["capacity"] = f
	}
	_ = b
	return []rawStep{createStep(np, "markdown", "# "+title+"\n", meta, ctx)}, map[string]any{"path": np}, nil
}

func planCycleSet(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Cycle string `json:"cycle"`
		Field string `json:"field"`
		Value any    `json:"value"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	n, err := b.findNote("cycle", a.Cycle)
	if err != nil {
		return nil, nil, err
	}
	pt := newPatch(n.meta)
	if err := setNoteField(pt, "cycle", a.Field, a.Value, map[string]string{
		"title": "str!", "start": "date!", "end": "date!", "goal": "str", "capacity": "num",
		"status": "enum:planned,active,closed!"}); err != nil {
		return nil, nil, err
	}
	st, en := metaString(n.meta, "start"), metaString(n.meta, "end")
	if v, ok := pt.get("start"); ok {
		st, _ = v.(string)
	}
	if v, ok := pt.get("end"); ok {
		en, _ = v.(string)
	}
	if st != "" && en != "" && en < st {
		return nil, nil, errf(ErrInvalidArgs, "end is before start")
	}
	var steps []rawStep
	if s := b.patchStep(n.path, pt); s != nil {
		steps = append(steps, *s)
	}
	return steps, map[string]any{"cycle": n.path, "field": a.Field, "changed": len(steps) > 0}, nil
}

func planCyclePlan(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Cycle  string   `json:"cycle"`
		Issues []string `json:"issues"`
		Mode   string   `json:"mode"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if len(a.Issues) == 0 || len(a.Issues) > bulkLimit {
		return nil, nil, errf(ErrInvalidArgs, "issues has 1 to %d entries", bulkLimit)
	}
	if a.Mode != "" && a.Mode != "add" && a.Mode != "remove" {
		return nil, nil, errf(ErrInvalidArgs, "mode is add or remove")
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	cn, err := b.findNote("cycle", a.Cycle)
	if err != nil {
		return nil, nil, err
	}
	if a.Mode != "remove" && cycleState(cn) == "closed" {
		// 1.13.0: planning into a closed cycle is refused (issue.set {cycle} stays open for history repair)
		return nil, nil, &OpError{Code: ErrInvalidArgs, Message: cn.path + " is closed",
			Details: map[string]any{"reason": ReasonCycleClosed}}
	}
	var steps []rawStep
	seen := map[string]bool{}
	for _, ia := range a.Issues {
		r, err := b.findIssue(ia)
		if err != nil {
			return nil, nil, err
		}
		if seen[r.path] {
			continue
		}
		seen[r.path] = true
		pt := newPatch(r.meta)
		if a.Mode == "remove" {
			if r.cycle != nil && r.cycle.Path == cn.path {
				pt.put("cycle", nil)
			}
		} else {
			b.putRef(pt, "cycle", r.path, "cycle", cn.path)
		}
		if s := b.patchStep(r.path, pt); s != nil {
			steps = append(steps, *s)
		}
	}
	return steps, map[string]any{"cycle": cn.path, "planned": len(seen), "changed": len(steps)}, nil
}

func planCycleClose(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Cycle string `json:"cycle"`
		Carry string `json:"carry"`
		After string `json:"after"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	carry := a.Carry
	if carry == "" {
		carry = "next"
	}
	if carry != "next" && carry != "backlog" {
		return nil, nil, errf(ErrInvalidArgs, "carry is next or backlog")
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	cn, err := b.findNote("cycle", a.Cycle)
	if err != nil {
		return nil, nil, err
	}
	nextPath := ""
	if carry == "next" {
		cur, nx := b.currentCycles()
		if cur == cn.path {
			nextPath = nx
		} else {
			// closing a cycle that is not the current one: the first not-closed cycle starting after its end
			end := metaString(cn.meta, "end")
			for _, n := range b.kinds["cycle"].notes {
				if n.path != cn.path && foldName(metaString(n.meta, "status")) != "closed" && metaString(n.meta, "start") > end &&
					(nextPath == "" || metaString(n.meta, "start") < metaString(b.noteOf("cycle", nextPath).meta, "start")) {
					nextPath = n.path
				}
			}
		}
		if nextPath == "" {
			return nil, nil, errf(ErrInvalidArgs, "there is no next cycle to carry the open issues to (create one or use carry: backlog)")
		}
	}
	var steps []rawStep
	pt := newPatch(cn.meta)
	pt.put("status", "closed")
	if s := b.patchStep(cn.path, pt); s != nil {
		steps = append(steps, *s)
	}
	def := b.reg.DefaultStatus()
	carried, next := 0, ""
	paths := []string{}
	for _, r := range b.rows {
		if r.cycle != nil && r.cycle.Path == cn.path && CategoryOpen(r.category) {
			paths = append(paths, r.path)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		if a.After != "" && p <= a.After {
			continue
		}
		if carried == bulkLimit {
			next = paths[indexOf(paths, p)-1]
			break
		}
		r := b.byPath[p]
		ip := newPatch(r.meta)
		b.appendCarried(ip, r, cn.path) // 1.13.0: the plan of the closed cycle stays readable (§3.3)
		if carry == "next" {
			b.putRef(ip, "cycle", p, "cycle", nextPath)
		} else {
			ip.put("cycle", nil)
			if r.category != CatBacklog {
				ip.put("status", def.ID)
				closedAtPatch(ip, def.Category, b.today)
			}
		}
		if s := b.patchStep(p, ip); s != nil {
			steps = append(steps, *s)
		}
		carried++
	}
	res := map[string]any{"cycle": cn.path, "carried": carried, "carry": carry}
	if nextPath != "" {
		res["to"] = nextPath
	}
	if next != "" {
		res["next"] = next
	}
	return steps, res, nil
}

func indexOf(xs []string, x string) int {
	for i, v := range xs {
		if v == x {
			return i
		}
	}
	return -1
}

// ---- releases ------------------------------------------------------------------

func planReleaseCreate(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Title  string `json:"title"`
		Due    string `json:"due"`
		Goal   string `json:"goal"`
		Status string `json:"status"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	title := oneLine(a.Title)
	ft := fileTitle(title)
	if title == "" || ft == "" {
		return nil, nil, errf(ErrInvalidArgs, "title is empty")
	}
	if e := optDate("due", a.Due); e != nil {
		return nil, nil, e
	}
	status := "open"
	if a.Status != "" {
		if a.Status != "open" && a.Status != "released" {
			return nil, nil, errf(ErrInvalidArgs, "status is open or released")
		}
		status = a.Status
	}
	np, perr := cleanPath(path.Join(ctx.folder("release"), ft), ".md")
	if perr != nil {
		return nil, nil, perr
	}
	if in.exists(np) {
		return nil, nil, errf(ErrConflict, "%s exists", np)
	}
	meta := map[string]any{"lumi": "release", "title": title, "status": status}
	if a.Due != "" {
		meta["due"] = a.Due
	}
	if g := oneLine(a.Goal); g != "" {
		meta["goal"] = g
	}
	if status == "released" {
		meta["released_at"] = ctx.today()
	}
	return []rawStep{createStep(np, "markdown", "# "+title+"\n", meta, ctx)}, map[string]any{"path": np}, nil
}

func planReleaseSet(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Release string `json:"release"`
		Field   string `json:"field"`
		Value   any    `json:"value"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	n, err := b.findNote("release", a.Release)
	if err != nil {
		return nil, nil, err
	}
	pt := newPatch(n.meta)
	if err := setNoteField(pt, "release", a.Field, a.Value, map[string]string{
		"title": "str!", "due": "date", "goal": "str", "status": "enum:open,released!"}); err != nil {
		return nil, nil, err
	}
	if a.Field == "status" {
		if a.Value == "released" {
			if v, ok := pt.get("released_at"); !ok || v == nil || v == "" {
				pt.put("released_at", b.today)
			}
		} else {
			pt.put("released_at", nil)
		}
	}
	var steps []rawStep
	if s := b.patchStep(n.path, pt); s != nil {
		steps = append(steps, *s)
	}
	return steps, map[string]any{"release": n.path, "field": a.Field, "changed": len(steps) > 0}, nil
}

var _ = math.Floor
