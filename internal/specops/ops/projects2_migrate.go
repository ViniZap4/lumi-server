package ops

// project.migrate (SPEC-PROJECTS-V2 §9): the v1 → v2 conversion as a
// pure planner. Phase 1 converts one v1 project per call in place
// (issues stay where they are; only frontmatter, new release / cycle
// notes and promoted cards are written); phase 2 (`finish`) moves each
// project note into Projetos/ and flips the book. The plan is recomputed
// from the v1 data on every call, so a second run produces no edits.
// Reverting is the inverse of every step (SPEC-OPS §12), which the
// executor keeps as changesets.

import (
	"encoding/json"
	"path"
	"sort"
	"strings"
)

type migArgs struct {
	Project      string            `json:"project"`
	Map          map[string]string `json:"map"`
	PromoteCards *bool             `json:"promote_cards"`
	Finish       bool              `json:"finish"`
	DryRun       bool              `json:"dry_run"`
	After        string            `json:"after"`
}

type migCreate struct {
	path string
	meta map[string]any
	body string
}

// migState accumulates what a plan touches, keyed by note path.
type migState struct {
	b        *book
	patches  map[string]*patch
	appends  map[string][]string // sections appended to existing notes
	boards   map[string][]Edit   // card rewrites
	creates  map[string]*migCreate
	newPaths []string
	used     int // keys minted so far

	merges, conflicts, needs, promoted, unlinked []any
}

func (s *migState) patchFor(p string) *patch {
	pt := s.patches[p]
	if pt == nil {
		pt = newPatch(noteMeta(s.b.in.Notes[p], s.b.ctx))
		s.patches[p] = pt
	}
	return pt
}

func (s *migState) conflict(kind, p, msg string) {
	s.conflicts = append(s.conflicts, map[string]any{"kind": kind, "path": p, "message": msg})
}

// statusTarget maps a wanted id to the registry: the id itself, else the
// first entry of its category.
func (r *IssueRegistry) target(id, cat string) (string, bool) {
	if s, ok := r.Status(id); ok && s.ID == id {
		return id, true
	}
	if s, ok := r.FirstOf(cat); ok {
		return s.ID, true
	}
	return "", false
}

// migStatus is the §9 status mapping; ok is false for needs_mapping.
func (r *IssueRegistry) migStatus(raw string, workflow []string, laneComplete bool, override map[string]string) (string, bool) {
	f := FoldStatus(raw)
	if f == "" {
		if laneComplete {
			return r.target("done", CatDone)
		}
		return r.DefaultStatus().ID, true
	}
	for k, v := range override {
		if FoldStatus(k) == f {
			if s, ok := r.Status(v); ok {
				return s.ID, true
			}
			return "", false
		}
	}
	if s, ok := r.Status(raw); ok {
		return s.ID, true
	}
	switch f {
	case "ideias", "refinar", "backlog":
		return r.DefaultStatus().ID, true
	case "pronto", "a fazer", "aberto", "aberta", "open":
		return r.target("todo", CatTodo)
	case "fazendo", "em andamento":
		return r.target("doing", CatActive)
	case "revisao":
		return r.target("review", CatActive)
	}
	if StatusCloses(raw, workflow) {
		switch f {
		case "cancelado", "cancelada", "canceled", "cancelled", "arquivado", "arquivada":
			return r.target("canceled", CatCanceled)
		}
		return r.target("done", CatDone)
	}
	if laneComplete {
		return r.target("done", CatDone)
	}
	return "", false
}

// isV1ProjectNote: a v1 project is a `project.md` with `lumi: project` that
// heads its own folder. Only a direct child of the v2 projects folder
// (`Projetos/project.md`, a v2 project titled "project") is excluded; a v1
// project folder nested inside it (`Projetos/Lumi App/project.md`) is still
// v1 (LUMI-287).
func isV1ProjectNote(p string, meta map[string]any, projectsFolder string) bool {
	if v, _ := meta["lumi"].(string); v != "project" {
		return false
	}
	if path.Base(p) != "project.md" {
		return false
	}
	return path.Dir(p) != projectsFolder
}

func planProjectMigrate(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a migArgs
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if ctx.model2() {
		return nil, nil, errf(ErrUnsupportedModel, "the book is already on projects.model 2")
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	pf := ctx.folder("project")
	var v1 []string
	for p, n := range in.Notes {
		if isV1ProjectNote(p, noteMeta(n, ctx), pf) {
			v1 = append(v1, p)
		}
	}
	sort.Strings(v1)
	if a.Finish {
		return b.migFinish(a, v1)
	}
	promote := a.PromoteCards == nil || *a.PromoteCards
	if a.Project == "" {
		// the dry-run plan of every project; keys minted by one project are not reused by the next
		var all []any
		used := 0
		needs := []any{}
		for _, pp := range v1 {
			s := &migState{b: b, patches: map[string]*patch{}, appends: map[string][]string{}, boards: map[string][]Edit{},
				creates: map[string]*migCreate{}, used: used}
			if err := s.convert(pp, a, promote); err != nil {
				return nil, nil, err
			}
			used = s.used
			res := s.result(true, "")
			needs = append(needs, s.needs...)
			all = append(all, res)
		}
		return nil, map[string]any{"dry_run": true, "projects": all, "needs_mapping": needs, "prefix": b.migPrefix(v1)}, nil
	}
	pp := mdPath(strings.TrimSuffix(strings.TrimSpace(a.Project), "/") + "/project.md")
	if strings.HasSuffix(a.Project, "project.md") {
		pp = a.Project
	}
	pp = strings.TrimPrefix(strings.TrimPrefix(pp, "/"), "./")
	if strings.HasPrefix(pp, "/project.md") || pp == "/project.md" {
		pp = "project.md"
	}
	found := false
	for _, x := range v1 {
		if x == pp {
			found = true
		}
	}
	if !found {
		return nil, nil, errf(ErrNotFound, "%s is not a v1 project", pp)
	}
	s := &migState{b: b, patches: map[string]*patch{}, appends: map[string][]string{}, boards: map[string][]Edit{}, creates: map[string]*migCreate{}}
	if err := s.convert(pp, a, promote); err != nil {
		return nil, nil, err
	}
	if a.DryRun {
		return nil, s.result(true, ""), nil
	}
	if len(s.needs) > 0 {
		e := errf(ErrConflict, "%d issue(s) need a status mapping (pass map)", len(s.needs))
		e.Details = map[string]any{"needs_mapping": s.needs}
		return nil, nil, e
	}
	steps, next := s.steps(a.After)
	return steps, s.result(false, next), nil
}

// migPrefix: the book's issues.prefix, else the single v1 project's key, else ISS.
func (b *book) migPrefix(v1 []string) string {
	if b.ctx.Projects != nil && b.ctx.Projects.Prefix != "" {
		return b.ctx.Projects.Prefix
	}
	if len(v1) == 1 {
		if k := metaString(noteMeta(b.in.Notes[v1[0]], b.ctx), "key"); reProjectKey.MatchString(k) {
			return k
		}
	}
	return defaultIssuePrefix
}

func (s *migState) result(dry bool, next string) map[string]any {
	nz := func(x []any) []any {
		if x == nil {
			return []any{}
		}
		return x
	}
	paths := func(m map[string]bool) []any {
		out := []any{}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out = append(out, k)
		}
		return out
	}
	edited := map[string]bool{}
	for p, pt := range s.patches {
		if !pt.empty() {
			edited[p] = true
		}
	}
	for p := range s.appends {
		edited[p] = true
	}
	for p, es := range s.boards {
		if len(es) > 0 {
			edited[p] = true
		}
	}
	created := map[string]bool{}
	for p := range s.creates {
		created[p] = true
	}
	res := map[string]any{"dry_run": dry, "edits": paths(edited), "creates": paths(created), "merges": nz(s.merges),
		"moves": []any{}, "conflicts": nz(s.conflicts), "needs_mapping": nz(s.needs), "promoted_cards": nz(s.promoted),
		"unlinked_cards": nz(s.unlinked), "seq": s.b.nextSeq(s.used)}
	if next != "" {
		res["next"] = next
	}
	return res
}

// nextSeq is the issues.seq after `used` more keys.
func (b *book) nextSeq(used int) int {
	n := b.maxN
	if b.ctx.Projects != nil && b.ctx.Projects.Seq > n {
		n = b.ctx.Projects.Seq
	}
	return n + used
}

// steps lowers the plan into rawSteps, at most bulkLimit notes after the cursor.
func (s *migState) steps(after string) ([]rawStep, string) {
	seen := map[string]bool{}
	var order []string
	for p, pt := range s.patches {
		if !pt.empty() {
			seen[p] = true
		}
	}
	for p := range s.appends {
		seen[p] = true
	}
	for p, es := range s.boards {
		if len(es) > 0 {
			seen[p] = true
		}
	}
	for p := range s.creates {
		seen[p] = true
	}
	for p := range seen {
		order = append(order, p)
	}
	sort.Strings(order)
	var steps []rawStep
	next := ""
	n := 0
	for _, p := range order {
		if after != "" && p <= after {
			continue
		}
		if n == bulkLimit {
			next = order[indexOf(order, p)-1]
			break
		}
		n++
		if c, ok := s.creates[p]; ok {
			steps = append(steps, createStep(c.path, "markdown", c.body, c.meta, s.b.ctx))
			continue
		}
		note := s.b.in.Notes[p]
		var es []Edit
		nctx := noteCtx(s.b.ctx, p, note)
		plan := &Plan{}
		if pt := s.patches[p]; pt != nil && !pt.empty() {
			withMeta(note.Text, nctx, plan, pt.meta())
		}
		es = append(es, plan.Edits...)
		es = append(es, s.boards[p]...)
		for _, sec := range s.appends[p] {
			es = append(es, Edit{len(note.Text), len(note.Text), sec})
		}
		st := rawStep{note: p, text: note.Text, edits: es, meta: plan.Meta}
		if pt := s.patches[p]; pt != nil {
			st.cur = pt.cur
		}
		steps = append(steps, st)
	}
	return steps, next
}

// section is the text appended to a merged note for one source project.
func section(text, heading, body string) (string, bool) {
	for _, l := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(l) == "## "+heading {
			return "", false
		}
	}
	sep := "\n"
	if text != "" && !strings.HasSuffix(text, "\n") {
		sep = "\n\n"
	}
	out := sep + "## " + heading + "\n"
	if body = strings.TrimSpace(body); body != "" {
		out += "\n" + body + "\n"
	}
	return out, true
}

func stripH1(text string) string {
	t := strings.TrimLeft(text, "\n")
	if strings.HasPrefix(t, "# ") {
		if i := strings.IndexByte(t, '\n'); i >= 0 {
			return strings.TrimSpace(t[i+1:])
		}
		return ""
	}
	return strings.TrimSpace(t)
}

func bodyOf(n NoteIn, ctx *Ctx) string {
	t := n.Text
	if ctx.inline() {
		if fm := findFrontmatter(t); fm.ok {
			t = t[fm.end:]
		}
	}
	return stripH1(t)
}

type migItem struct {
	path     string
	existing bool
	spec     *migPromote
}

type migPromote struct {
	board, title, np, key, status, cycle string
	lane                                 string
	card                                 *Card
	b                                    *Board
	meta                                 CardMeta
	body, id                             string
}

// convert plans phase 1 of one v1 project into s.
func (s *migState) convert(projFile string, a migArgs, promote bool) *OpError {
	b := s.b
	ctx := b.ctx
	dir := path.Dir(projFile)
	if dir == "." {
		dir = ""
	}
	p, err := loadProject(b.in, dir, ctx)
	if err != nil {
		return err
	}
	m := buildModel(b.in, p, ctx)
	title := pmTitle(p.file, p.meta)
	ft := fileTitle(title)
	if ft == "" {
		return errf(ErrInvalidArgs, "%s has no usable title", p.file)
	}
	finalProject := path.Join(ctx.folder("project"), ft+".md")
	projLink := refPath(finalProject) // §3.4: references are paths, never wikilinks
	prefix := b.ctx.issuePrefix()
	if ctx.Projects == nil || ctx.Projects.Prefix == "" {
		var v1 []string
		for pp, n := range b.in.Notes {
			if isV1ProjectNote(pp, noteMeta(n, ctx), ctx.folder("project")) {
				v1 = append(v1, pp)
			}
		}
		prefix = b.migPrefix(v1)
	}
	if !reProjectKey.MatchString(prefix) {
		return errf(ErrInvalidArgs, "issues.prefix %q is not valid", prefix)
	}
	// ---- releases from milestones (merged by name across projects)
	relPath := map[string]string{} // milestone path → release path
	for _, mp := range p.milestones {
		mn := b.in.Notes[mp]
		mm := noteMeta(mn, ctx)
		name := fileTitle(pmTitle(mp, mm))
		if name == "" {
			continue
		}
		rp := path.Join(ctx.folder("release"), name+".md")
		relPath[mp] = rp
		open := !StatusCloses(metaString(mm, "status"), nil)
		due, goal := metaString(mm, "due"), metaString(mm, "goal")
		bodyText := bodyOf(mn, ctx)
		if c, ok := s.creates[rp]; ok {
			s.mergeRelease(c.meta, due, open)
			s.merges = append(s.merges, map[string]any{"into": rp, "from": mp, "kind": "release"})
			c.body += secOrEmpty(c.body, ft, bodyText)
		} else if rn, ok := b.in.Notes[rp]; ok {
			rm := noteMeta(rn, ctx)
			if k, _ := rm["lumi"].(string); k != "release" {
				s.conflict("release_path", rp, "exists and is not a release")
			} else {
				pt := s.patchFor(rp)
				if due != "" {
					if cur := metaString(rm, "due"); cur == "" || due < cur {
						pt.put("due", due)
						if cur != "" {
							s.conflict("release_due", rp, "due dates differ; the earliest is kept")
						}
					} else if due != cur {
						s.conflict("release_due", rp, "due dates differ; the earliest is kept")
					}
				}
				if open && foldName(metaString(rm, "status")) == "released" {
					pt.put("status", "open")
					pt.put("released_at", nil)
				}
				fresh := false
				if sec, ok := section(rn.Text, ft, bodyText); ok {
					s.appends[rp] = append(s.appends[rp], sec)
					fresh = true
				}
				// a merge is reported only when it writes, like a cycle's: a
				// re-run over a release that already holds this project's
				// section and dates reports nothing (§9 phase 1 is idempotent)
				if fresh || !pt.empty() {
					s.merges = append(s.merges, map[string]any{"into": rp, "from": mp, "kind": "release"})
				}
			}
		} else {
			meta := map[string]any{"lumi": "release", "title": name, "status": map[bool]string{true: "open", false: "released"}[open]}
			if due != "" {
				meta["due"] = due
			}
			if goal != "" {
				meta["goal"] = goal
			}
			sec, _ := section("# "+name+"\n", ft, bodyText)
			s.creates[rp] = &migCreate{path: rp, meta: meta, body: "# " + name + "\n" + sec}
			s.newPaths = append(s.newPaths, rp)
		}
	}
	// ---- cycles from sprints
	cyclePath := map[string]string{}
	for _, sp := range p.sprints {
		sn := b.in.Notes[sp]
		sm := noteMeta(sn, ctx)
		name := fileTitle(pmTitle(sp, sm))
		if name == "" {
			continue
		}
		start, end := metaString(sm, "start"), metaString(sm, "end")
		cp := path.Join(ctx.folder("cycle"), name+".md")
		if ex, ok := b.in.Notes[cp]; ok {
			em := noteMeta(ex, ctx)
			if metaString(em, "start") != start || metaString(em, "end") != end {
				cp = path.Join(ctx.folder("cycle"), name+" ("+ft+").md")
				s.conflict("cycle_dates", cp, "same name, different dates: kept apart")
			}
		} else if c, ok := s.creates[cp]; ok {
			if metaString(c.meta, "start") != start || metaString(c.meta, "end") != end {
				cp = path.Join(ctx.folder("cycle"), name+" ("+ft+").md")
				s.conflict("cycle_dates", cp, "same name, different dates: kept apart")
			}
		}
		cyclePath[sp] = cp
		goal := metaString(sm, "goal")
		status := cycleStatusOf(metaString(sm, "status"))
		capacity, hasCap := metaNumber(sm, "capacity")
		if c, ok := s.creates[cp]; ok {
			if _, has := section(c.body, ft, ""); has {
				s.addCapacity(c.meta, capacity, hasCap)
				c.body += secOrEmpty(c.body, ft, goal)
			}
			s.merges = append(s.merges, map[string]any{"into": cp, "from": sp, "kind": "cycle"})
		} else if ex, ok := b.in.Notes[cp]; ok {
			em := noteMeta(ex, ctx)
			if sec, fresh := section(ex.Text, ft, goal); fresh {
				pt := s.patchFor(cp)
				if hasCap {
					pt.put("capacity", round2(metaNumberOr(em, "capacity")+capacity))
				}
				pt.put("status", mergeCycleStatus(foldName(metaString(em, "status")), status))
				s.appends[cp] = append(s.appends[cp], sec)
				s.merges = append(s.merges, map[string]any{"into": cp, "from": sp, "kind": "cycle"})
			}
		} else {
			meta := map[string]any{"lumi": "cycle", "title": name, "status": status}
			if start != "" {
				meta["start"] = start
			}
			if end != "" {
				meta["end"] = end
			}
			if hasCap {
				meta["capacity"] = capacity
			}
			sec, _ := section("# "+name+"\n", ft, goal)
			s.creates[cp] = &migCreate{path: cp, meta: meta, body: "# " + name + "\n" + sec}
			s.newPaths = append(s.newPaths, cp)
		}
	}
	reg := b.reg
	override := a.Map
	// ---- the order D, promoted cards and the issues' derived values
	var items []migItem
	seen := map[string]bool{}
	cardCycle := func(board string) string { return cyclePath[board] }
	boards := []string{}
	if p.backlog != "" {
		boards = append(boards, p.backlog)
	}
	boards = append(boards, p.sprints...)
	labelsBug := func(meta map[string]any, extra []string) bool {
		for _, l := range append(stringList(meta["labels"]), extra...) {
			if foldName(l) == "bug" {
				return true
			}
		}
		return false
	}
	typeID := func(id string) string {
		if t, ok := reg.Type(id); ok {
			return t.ID
		}
		return reg.DefaultType().ID
	}
	// epics first need keys (parents of issues): path order
	epicKey := map[string]string{}
	for _, ep := range p.epics {
		em := noteMeta(b.in.Notes[ep], ctx)
		if k := metaString(em, "key"); k != "" {
			epicKey[ep] = k
			continue
		}
		k, _ := b.nextKey(prefix, s.used)
		s.used++
		epicKey[ep] = k
	}
	for _, bp := range boards {
		bd := m.boards[bp]
		for _, l := range bd.Lanes {
			for _, c := range l.Cards {
				if is := m.issueOfCard(bp, bd, c); is != nil {
					if !seen[is.path] {
						seen[is.path] = true
						items = append(items, migItem{path: is.path, existing: true})
					}
					continue
				}
				first := firstLine(bd, c)
				linksNote := false
				for _, lk := range ScanLinks(first, 0) {
					var t string
					if lk.Wiki {
						t, _, _ = p.ix.Resolve(bp, lk.Target, nil)
					} else {
						t, _ = p.ix.ResolveMarkdown(bp, lk.Dest)
					}
					if t != "" {
						linksNote = true
					}
				}
				content := first[c.TextStart-c.Start:]
				if linksNote {
					// a card promoted by an earlier run now links an issue under the issues folder: keep it in the order
					if t := b.linkedIssue(p, bp, first); t != "" {
						if !seen[t] {
							seen[t] = true
							items = append(items, migItem{path: t, existing: true})
						}
						continue
					}
					s.conflict("card_non_issue", bp, "a card links a note that is not an issue; left as it is")
					continue
				}
				if !promote {
					s.unlinked = append(s.unlinked, map[string]any{"board": bp, "text": strings.TrimSpace(content)})
					continue
				}
				pr := s.promoteCard(bp, bd, l, c, content, prefix, cardCycle(bp), override, p, ft)
				if pr == nil {
					continue
				}
				items = append(items, migItem{path: pr.np, spec: pr})
			}
		}
	}
	// issues without a card, by key
	var rest []*pmIssue
	for _, is := range m.issues {
		if !seen[is.path] {
			rest = append(rest, is)
		}
	}
	sort.SliceStable(rest, func(i, j int) bool {
		ki, kj := metaOr(rest[i].meta, "key", rest[i].key), metaOr(rest[j].meta, "key", rest[j].key)
		if c := CompareKeys(ki, kj); c != 0 {
			return c < 0
		}
		return rest[i].path < rest[j].path
	})
	for _, is := range rest {
		items = append(items, migItem{path: is.path, existing: true})
	}
	for _, ep := range p.epics {
		items = append(items, migItem{path: ep, existing: true})
	}
	// ---- the link index of the converted book
	refTo := func(_, target string) string { return refPath(target) }
	epicMs := map[string]string{}
	for _, ep := range p.epics {
		epicMs[ep] = p.resolveRef(b.in, ctx, ep, metaString(noteMeta(b.in.Notes[ep], ctx), "milestone"), p.milestones)
	}
	alreadyMember := func(from string, raws []string) bool {
		for _, raw := range raws {
			r := b.resolve("project", from, raw)
			if r.Path == p.file || r.Path == finalProject {
				return true
			}
		}
		return false
	}
	// ---- every issue
	for _, is := range m.issues {
		meta := is.meta
		pt := s.patchFor(is.path)
		if metaString(meta, "key") == "" {
			if k := issueKeyOf(is.path); k != "" {
				pt.put("key", k)
			}
		}
		raw := metaString(meta, "status")
		complete := false
		if raw == "" && is.card != nil {
			raw, complete = is.card.lane, is.card.done
		}
		if st, ok := reg.migStatus(raw, p.workflow, complete, override); ok {
			pt.put("status", st)
		} else {
			s.needs = append(s.needs, map[string]any{"path": is.path, "value": raw})
		}
		if metaString(meta, "type") == "" {
			t := reg.DefaultType().ID
			if labelsBug(meta, nil) {
				t = "bug"
			}
			pt.put("type", typeID(t))
		}
		projs := stringList(meta["projects"])
		if !alreadyMember(is.path, projs) {
			projs = append(projs, projLink)
		}
		pl := make([]any, len(projs))
		for i, x := range projs {
			pl[i] = x
		}
		pt.put("projects", pl)
		if is.epic != "" {
			pt.put("parent", refTo(is.path, is.epic))
		}
		ms := is.milestone
		if ms == "" && is.epic != "" {
			ms = epicMs[is.epic]
		}
		if rp, ok := relPath[ms]; ok && ms != "" {
			pt.put("release", refTo(is.path, rp))
		}
		if is.card != nil {
			if cp, ok := cyclePath[is.card.board]; ok {
				pt.put("cycle", refTo(is.path, cp))
			}
			cm := metaOf(firstLine(is.card.b, is.card.card))
			if cm.Est != nil && meta["est"] == nil {
				pt.put("est", *cm.Est)
			}
			if cm.Due != "" && meta["due"] == nil && meta["target"] == nil {
				pt.put("due", cm.Due)
			}
			if cm.Priority != "" && meta["priority"] == nil {
				pt.put("priority", cm.Priority)
			}
			if len(cm.Assignees) > 0 && meta["assignee"] == nil {
				pt.put("assignee", cm.Assignees[0])
			}
			if len(cm.Tags) > 0 && meta["labels"] == nil {
				pt.put("labels", anyList(cm.Tags))
			}
		}
		if tg := metaString(meta, "target"); tg != "" && metaString(meta, "due") == "" {
			if _, set := pt.set["due"]; !set {
				pt.put("due", tg)
				pt.put("target", nil)
			}
		}
		for _, k := range []string{"epic", "milestone", "sprint"} {
			if _, ok := meta[k]; ok {
				pt.put(k, nil)
			}
		}
	}
	// ---- epics become issues of type epic
	for _, ep := range p.epics {
		en := b.in.Notes[ep]
		em := noteMeta(en, ctx)
		pt := s.patchFor(ep)
		pt.put("lumi", "issue")
		pt.put("type", typeID("epic"))
		pt.put("key", epicKey[ep])
		raw := metaString(em, "status")
		if st, ok := reg.migStatus(raw, nil, false, override); ok {
			pt.put("status", st)
		} else {
			s.needs = append(s.needs, map[string]any{"path": ep, "value": raw})
		}
		projs := stringList(em["projects"])
		if !alreadyMember(ep, projs) {
			projs = append(projs, projLink)
		}
		pl := make([]any, len(projs))
		for i, x := range projs {
			pl[i] = x
		}
		pt.put("projects", pl)
		if tg := metaString(em, "target"); tg != "" && metaString(em, "due") == "" {
			pt.put("due", tg)
			pt.put("target", nil)
		}
		if ms := epicMs[ep]; ms != "" {
			if rp, ok := relPath[ms]; ok {
				pt.put("release", refTo(ep, rp))
			}
		}
		if _, ok := em["milestone"]; ok {
			pt.put("milestone", nil)
		}
	}
	// milestone notes keep a link to their release
	for mp, rp := range relPath {
		pt := s.patchFor(mp)
		pt.put("legacy", "release")
		pt.put("release", refTo(mp, rp))
	}
	// ---- promoted cards: notes and board rewrites
	for _, it := range items {
		if it.spec == nil {
			continue
		}
		sp := it.spec
		meta := map[string]any{"lumi": "issue", "title": sp.title, "key": sp.key, "type": typeID(map[bool]string{true: "bug", false: reg.DefaultType().ID}[labelsBug(nil, sp.meta.Tags)]),
			"status": sp.status, "projects": []any{projLink}}
		if sp.cycle != "" {
			meta["cycle"] = refTo(sp.np, sp.cycle)
		}
		if sp.meta.Est != nil {
			meta["est"] = *sp.meta.Est
		}
		if sp.meta.Due != "" {
			meta["due"] = sp.meta.Due
		}
		if sp.meta.Priority != "" {
			meta["priority"] = sp.meta.Priority
		}
		if len(sp.meta.Assignees) > 0 {
			meta["assignee"] = sp.meta.Assignees[0]
		}
		if len(sp.meta.Tags) > 0 {
			meta["labels"] = anyList(sp.meta.Tags)
		}
		s.creates[sp.np] = &migCreate{path: sp.np, meta: meta, body: sp.body}
		s.promoted = append(s.promoted, map[string]any{"board": sp.board, "path": sp.np, "key": sp.key, "title": sp.title})
	}
	// ---- ranks
	s.assignRanks(items, refTo)
	return nil
}

func secOrEmpty(text, heading, body string) string {
	if sec, ok := section(text, heading, body); ok {
		return sec
	}
	return ""
}

func metaOr(m map[string]any, k, def string) string {
	if v := metaString(m, k); v != "" {
		return v
	}
	return def
}

func metaNumberOr(m map[string]any, k string) float64 {
	v, _ := metaNumber(m, k)
	return v
}

func cycleStatusOf(s string) string {
	f := foldName(s)
	switch {
	case strings.Contains(f, "activ") || strings.Contains(f, "ativ"):
		return "active"
	case strings.Contains(f, "clos") || strings.Contains(f, "encerr") || strings.Contains(f, "conclu") || strings.Contains(f, "fechad"):
		return "closed"
	}
	return "planned"
}

func mergeCycleStatus(a, b2 string) string {
	if a == "active" || b2 == "active" {
		return "active"
	}
	if a == "closed" && b2 == "closed" {
		return "closed"
	}
	return "planned"
}

func (s *migState) mergeRelease(meta map[string]any, due string, open bool) {
	if cur := metaString(meta, "due"); due != "" && (cur == "" || due < cur) {
		if cur != "" {
			s.conflict("release_due", "", "due dates differ; the earliest is kept")
		}
		meta["due"] = due
	}
	if open {
		meta["status"] = "open"
	}
}

func (s *migState) addCapacity(meta map[string]any, c float64, has bool) {
	if has {
		meta["capacity"] = round2(metaNumberOr(meta, "capacity") + c)
	}
}

// promoteCard plans the v2 issue of a legacy card.
func (s *migState) promoteCard(bp string, bd *Board, l *Lane, c *Card, content, prefix, cycle string, override map[string]string, p *pmProject, ft string) *migPromote {
	b := s.b
	toks := ParseTokens(content)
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
	title := oneLine(strings.Join(strings.Fields(plain.String()), " "))
	fname := fileTitle(title)
	if fname == "" {
		return nil
	}
	st, ok := b.reg.migStatus(l.Title, p.workflow, l.Complete, override)
	if !ok {
		s.needs = append(s.needs, map[string]any{"path": bp, "value": l.Title, "card": title})
		return nil
	}
	key, _ := b.nextKey(prefix, s.used)
	s.used++
	np := path.Join(b.ctx.folder("issue"), key+" "+fname+".md")
	if b.in.exists(np) {
		s.conflict("exists", np, "the promoted issue path exists")
		return nil
	}
	body := "# " + title + "\n"
	if parts := strings.SplitN(c.Text, "\n", 2); len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
		body += "\n" + strings.TrimRight(parts[1], " \t\n") + "\n"
	}
	id := cardID(bd, c)
	if id == "" {
		id = BlockID(b.ctx.Seed+"|"+bp+"|"+key, 1)
	}
	pr := &migPromote{board: bp, title: title, np: np, key: key, status: st, cycle: cycle, card: c, b: bd, lane: l.Title,
		meta: metaOf(content), body: body, id: id}
	s.newPaths = append(s.newPaths, np)
	link := MarkdownLink(bp, np, title, "", false)
	if b.ctx.LinkStyle == LinkStyleWiki {
		if t, ok := NewLinkIndex(append(linkFiles(b.in), s.newPaths...)).ShortestWikiTarget(bp, np); ok {
			link = "[[" + t + "]]"
		}
	}
	repl := link
	if len(kept) > 0 {
		repl += " " + strings.Join(kept, " ")
	}
	repl += " ^" + id
	if e, ok := DiffRange(bd.Text[c.TextStart:c.TextEnd], repl, c.TextStart); ok {
		s.boards[bp] = append(s.boards[bp], e)
	}
	return pr
}

// assignRanks gives the converted issues their ranks (§9): along the
// order D, after every issue outside it, only when the current ranks do
// not already follow D (a later project's conversion ranks after these,
// so an earlier project's plan stays empty).
func (s *migState) assignRanks(items []migItem, wiki func(string, string) string) {
	b := s.b
	inD := map[string]bool{}
	for _, it := range items {
		inD[it.path] = true
	}
	lo := ""
	for _, r := range b.rows {
		if !inD[r.path] && ValidRank(r.rank) && r.rank > lo {
			lo = r.rank
		}
	}
	ordered := true
	prev := ""
	for _, it := range items {
		if it.spec != nil {
			ordered = false
			break
		}
		var cur string
		if n, ok := b.in.Notes[it.path]; ok {
			if rk := metaString(noteMeta(n, b.ctx), "rank"); ValidRank(rk) {
				cur = rk
			}
		}
		if cur == "" || cur <= prev {
			ordered = false
			break
		}
		prev = cur
	}
	if ordered || len(items) == 0 {
		return
	}
	ranks, ok := RankRespace(len(items), lo, "")
	if !ok {
		s.conflict("rank_space", "", "no room to rank the converted issues: run issue.rerank first")
		return
	}
	for i, it := range items {
		if it.spec != nil {
			s.creates[it.path].meta["rank"] = ranks[i]
			continue
		}
		s.patchFor(it.path).put("rank", ranks[i])
	}
}

// ---- phase 2 -------------------------------------------------------------------

func (b *book) migFinish(a migArgs, v1 []string) ([]rawStep, any, *OpError) {
	ctx := b.ctx
	var targets []string
	for _, pp := range v1 {
		if a.Project != "" {
			want := mdPath(strings.TrimSuffix(a.Project, "/") + "/project.md")
			if a.Project == "project.md" || a.Project == "." {
				want = "project.md"
			}
			if pp != want && pp != a.Project {
				continue
			}
		}
		targets = append(targets, pp)
	}
	if len(targets) == 0 {
		return nil, nil, errf(ErrNotFound, "no v1 project to finish")
	}
	// every project must be converted: phase 1 would write nothing more
	blockers := []any{}
	for _, pp := range v1 {
		s := &migState{b: b, patches: map[string]*patch{}, appends: map[string][]string{}, boards: map[string][]Edit{}, creates: map[string]*migCreate{}}
		if err := s.convert(pp, migArgs{Map: a.Map}, a.PromoteCards == nil || *a.PromoteCards); err != nil {
			return nil, nil, err
		}
		if len(s.needs) > 0 {
			blockers = append(blockers, map[string]any{"project": pp, "reason": "needs_mapping", "needs_mapping": s.needs})
		}
		if len(s.patches)+len(s.creates)+len(s.appends)+len(s.boards) > 0 {
			pending := false
			for _, pt := range s.patches {
				if !pt.empty() {
					pending = true
				}
			}
			if pending || len(s.creates) > 0 || len(s.appends) > 0 || len(s.boards) > 0 {
				blockers = append(blockers, map[string]any{"project": pp, "reason": "unconverted"})
			}
		}
	}
	if len(blockers) > 0 {
		e := errf(ErrConflict, "convert every project first (project.migrate per project), then finish")
		e.Details = map[string]any{"blockers": blockers}
		return nil, nil, e
	}
	merged := map[string]*rawStep{}
	var order []string
	moves := []any{}
	taken := map[string]string{}
	for _, pp := range targets {
		pn := b.in.Notes[pp]
		pm := noteMeta(pn, ctx)
		ft := fileTitle(pmTitle(pp, pm))
		if ft == "" {
			return nil, nil, errf(ErrInvalidArgs, "%s has no usable title", pp)
		}
		to := path.Join(ctx.folder("project"), ft+".md")
		if other, dup := taken[to]; dup {
			e := errf(ErrConflict, "%s and %s would both move to %s", other, pp, to)
			return nil, nil, e
		}
		taken[to] = pp
		raw, _ := json.Marshal(map[string]string{"path": pp, "to": to})
		steps, _, err := planNoteMove(b.in, raw, ctx)
		if err != nil {
			return nil, nil, err
		}
		for _, st := range steps {
			st := st
			if st.note == pp {
				pt := newPatch(pm)
				if k := metaString(pm, "key"); k != "" {
					pt.put("legacy_key", k)
					pt.put("key", nil)
				}
				if wf, ok := pm["workflow"]; ok {
					pt.put("legacy_workflow", wf)
					pt.put("workflow", nil)
				}
				pt.put("status", projectStatusOf(metaString(pm, "status")))
				if !pt.empty() {
					plan := &Plan{}
					withMeta(pn.Text, noteCtx(ctx, pp, pn), plan, pt.meta())
					st.edits = append(st.edits, plan.Edits...)
					st.meta, st.cur = plan.Meta, pm
				}
			}
			if ex, ok := merged[st.note]; ok {
				ex.edits = append(ex.edits, st.edits...)
				if st.moveTo != "" {
					ex.moveTo = st.moveTo
				}
				if st.meta != nil {
					ex.meta, ex.cur = st.meta, st.cur
				}
			} else {
				merged[st.note] = &st
				order = append(order, st.note)
			}
		}
		moves = append(moves, map[string]any{"from": pp, "to": to})
	}
	sort.Strings(order)
	var out []rawStep
	for _, p := range order {
		st := merged[p]
		if _, nerr := Normalize(st.text, st.edits); nerr != nil {
			return nil, nil, errf(ErrConflict, "the link rewrites of several moves overlap in %s: finish one project at a time", p)
		}
		out = append(out, *st)
	}
	return out, map[string]any{"dry_run": false, "moves": moves, "settings": map[string]any{"projects.model": 2}, "model": 2}, nil
}

func projectStatusOf(s string) string {
	switch foldName(s) {
	case "arquivado", "arquivada", "archived":
		return "archived"
	case "pausado", "pausada", "paused":
		return "paused"
	}
	return "active"
}

// linkedIssue is the path of a `lumi: issue` note under the issues folder
// that the first line of a card links, or "".
func (b *book) linkedIssue(p *pmProject, board, first string) string {
	for _, lk := range ScanLinks(first, 0) {
		var t string
		if lk.Wiki {
			t, _, _ = p.ix.Resolve(board, lk.Target, nil)
		} else {
			t, _ = p.ix.ResolveMarkdown(board, lk.Dest)
		}
		if t == "" || !strings.HasPrefix(t, b.ctx.folder("issue")+"/") {
			continue
		}
		if k, _ := noteMeta(b.in.Notes[t], b.ctx)["lumi"].(string); k == "issue" {
			return t
		}
	}
	return ""
}
