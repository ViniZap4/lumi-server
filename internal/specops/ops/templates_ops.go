package ops

// Template ops (docs/SPEC-TEMPLATES.md §4): note.create with templates,
// kinds and folder rules; template.insert; template.list; task.promote.
// card.promote and daily.open use the same create path (multi.go,
// datesops.go).

import (
	"encoding/json"
	"path"
	"sort"
	"strings"
	"unicode/utf8"
)

func normEOL(s string) string { return strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(s) }

// ---- note.create ---------------------------------------------------------------

func planNoteCreate(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Path     string         `json:"path"`
		Text     string         `json:"text"`
		Meta     map[string]any `json:"meta"`
		Template string         `json:"template"`
		Kind     string         `json:"kind"`
		Rules    *bool          `json:"rules"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	kind, err := argKind(a.Kind)
	if err != nil {
		return nil, nil, err
	}
	rawPath := strings.TrimSpace(a.Path)
	ext, stem := "", rawPath
	switch {
	case strings.HasSuffix(strings.ToLower(rawPath), ".canvas"):
		ext, stem = ".canvas", rawPath[:len(rawPath)-len(".canvas")]
	case strings.HasSuffix(rawPath, ".md"):
		ext, stem = ".md", rawPath[:len(rawPath)-len(".md")]
	}
	if stem == "" || strings.HasSuffix(stem, "/") {
		return nil, nil, errf(ErrInvalidArgs, "invalid path %q", a.Path)
	}
	if _, err := cleanPath(stem+".md", ""); err != nil {
		return nil, nil, err
	}
	dir, typed := dirOfPath(stem), path.Base(stem)

	var rule *FolderRule
	if a.Rules == nil || *a.Rules {
		rule = ctx.matchRule(dir)
	}
	ruleApplied := false
	// The rule's template and kind apply when the call names neither and
	// the typed extension (if any) agrees with the rule's kind.
	ruleKind, ruleTpl := "", ""
	if rule != nil && a.Template == "" && kind == "" {
		rk, _ := argKind(rule.Kind)
		if rk == "" && strings.HasSuffix(strings.ToLower(rule.Template), ".canvas") {
			rk = "canvas"
		}
		eff := rk
		if eff == "" {
			eff = "markdown"
		}
		if !(ext == ".canvas" && eff != "canvas") && !(ext == ".md" && eff == "canvas") {
			ruleKind, ruleTpl = rk, rule.Template
		}
	}
	var tpl *NoteIn
	tplPath, tplKind := "", ""
	if arg := a.Template; arg != "" || ruleTpl != "" {
		if arg == "" {
			arg = ruleTpl
			ruleApplied = true
		}
		p, n, err := resolveTemplate(in, arg, ctx)
		if err != nil {
			return nil, nil, err
		}
		tpl, tplPath = &n, p
		_, _, tplKind = templateParts(p, n, ctx)
	}
	switch {
	case kind != "":
		if tpl != nil && (kind == "canvas") != (tplKind == "canvas") {
			return nil, nil, errf(ErrInvalidArgs, "the template %s does not make a %s", tplPath, a.Kind)
		}
	case tpl != nil:
		kind = tplKind
	case ruleKind != "":
		kind, ruleApplied = ruleKind, true
	case ext == ".canvas":
		return nil, nil, errf(ErrInvalidArgs, "note.create makes markdown notes; use canvas.create (or kind canvas) for %q", a.Path)
	default:
		kind = "markdown"
	}
	if (ext == ".canvas") != (kind == "canvas") && ext != "" {
		return nil, nil, errf(ErrInvalidArgs, "the extension of %q does not match the kind %s", a.Path, kind)
	}
	if kind == "canvas" && (a.Text != "" || len(a.Meta) > 0) {
		return nil, nil, errf(ErrInvalidArgs, "a canvas takes no text or meta")
	}
	if kind == "board" && a.Text != "" {
		return nil, nil, errf(ErrInvalidArgs, "a board takes no text; use card.add")
	}
	if len(a.Meta) > 0 {
		if err := validateMetaPatch(MetaPatch{Set: a.Meta}); err != nil {
			return nil, nil, err
		}
	}
	vars := ctx.templateVars(typed, dir)
	base := typed
	if rule != nil && rule.Name != "" {
		base, ruleApplied = RuleFileName(rule.Name, vars), true
	}
	p, perr := cleanPath(path.Join(dir, base)+extKind(kind), "")
	if perr != nil {
		return nil, nil, perr
	}
	if in.exists(p) {
		return nil, nil, errf(ErrConflict, "%s exists", p)
	}
	text := normEOL(a.Text)
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	c := tplCreate{path: p, kind: kind, tplPath: tplPath, tpl: tpl, vars: vars, own: a.Meta, needBoard: kind == "board"}
	switch kind {
	case "markdown":
		c.fallback = text
		if tpl != nil {
			c.extra = text
		}
	case "board":
		c.fallback = boardBody([]string{"A fazer", "Fazendo", "Feito"}, nil, ctx)
	case "canvas":
		c.fallback = EmptyCanvas
	}
	st, cur, oerr := c.build(ctx)
	if oerr != nil {
		return nil, nil, oerr
	}
	res := map[string]any{"path": p}
	if kind != "markdown" {
		res["kind"] = kind
	}
	if tplPath != "" {
		res["template"] = tplPath
	}
	if cur >= 0 {
		res["cursor"] = cur
	}
	if ruleApplied {
		res["rule"] = rule.Folder
	}
	return []rawStep{st}, res, nil
}

// ---- template.insert -----------------------------------------------------------

func planTemplateInsert(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Template string `json:"template"`
		At       *struct {
			Line   *int `json:"line"`
			Cursor *int `json:"cursor"`
		} `json:"at"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if ctx.Kind == "canvas" || ctx.Kind == "board" {
		return nil, errf(ErrWrongKind, "templates are inserted into markdown notes")
	}
	cands, err := TemplateCandidates(a.Template, *ctx)
	if err != nil {
		return nil, err
	}
	if ctx.Template == nil || !contains(cands, ctx.Template.Path) {
		e := errf(ErrNotFound, "template %q not found", a.Template)
		e.Details = map[string]any{"template": a.Template}
		return nil, e
	}
	tn := NoteIn{Text: ctx.Template.Text, Kind: ctx.Template.Kind, Meta: ctx.Template.Meta}
	body, tmeta, tkind := templateParts(ctx.Template.Path, tn, ctx)
	if tkind != "markdown" {
		return nil, errf(ErrInvalidArgs, "only markdown templates can be inserted (%s is a %s)", ctx.Template.Path, tkind)
	}
	cur := currentMeta(text, ctx)
	title, _ := cur["title"].(string)
	if strings.TrimSpace(title) == "" && ctx.Path != "" {
		title = linkStem(path.Base(ctx.Path))
	}
	vars := ctx.templateVars(strings.TrimSpace(title), dirOfPath(ctx.Path))
	rendered, cb := renderTemplate(normEOL(body), vars)
	eol := eolOf(text)
	if eol != "\n" {
		if cb >= 0 {
			cb += strings.Count(rendered[:cb], "\n")
		}
		rendered = strings.ReplaceAll(rendered, "\n", eol)
	}
	fmEnd := 0
	if ctx.inline() {
		if b := findFrontmatter(text); b.ok {
			fmEnd = b.end
		}
	}
	var at int
	pre := ""
	ins := rendered
	switch {
	case a.At != nil && a.At.Line != nil && a.At.Cursor != nil:
		return nil, errf(ErrInvalidArgs, "at takes line or cursor, not both")
	case a.At != nil && a.At.Cursor != nil:
		off, ok := ByteOffset(text, *a.At.Cursor)
		if !ok || *a.At.Cursor < 0 {
			return nil, errf(ErrInvalidArgs, "cursor %d is outside the note", *a.At.Cursor)
		}
		at = max(off, fmEnd)
	case a.At != nil && a.At.Line != nil:
		ls := splitLinesK(text)
		n := *a.At.Line
		if n < 1 || n > len(ls)+1 {
			return nil, errf(ErrInvalidArgs, "line %d is outside the note (1..%d)", n, len(ls)+1)
		}
		at = len(text)
		if n <= len(ls) {
			at = ls[n-1].start
		}
		at = max(at, fmEnd)
		if at == len(text) && at > 0 && text[at-1] != '\n' {
			pre = eol
		}
		if ins != "" && !strings.HasSuffix(ins, "\n") {
			ins += eol
		}
	default:
		lead := len(ins) - len(strings.TrimLeft(ins, "\r\n"))
		ins = strings.TrimRight(ins[lead:], "\r\n")
		if cb >= 0 {
			cb = min(max(cb-lead, 0), len(ins))
		}
		if ins != "" {
			ins += eol
			var serr *OpError
			at, pre, serr = sectionInsert(text, scanMarkdown(text), "", false)
			if serr != nil {
				return nil, serr
			}
		} else {
			at = len(text)
		}
	}
	// frontmatter: keys the note lacks are added; tags are merged
	set := map[string]any{}
	for k, v := range renderMeta(tmeta, vars) {
		if k == "tags" {
			if cv, ok := cur["tags"]; ok {
				if u := unionList(cv, v); len(u) != len(asList(cv)) {
					set["tags"] = u
				}
				continue
			}
		}
		if _, ok := cur[k]; !ok {
			set[k] = v
		}
	}
	if err := checkTemplateMeta(set); err != nil {
		return nil, err
	}
	plan := &Plan{}
	var metaEdits []Edit
	if len(set) > 0 {
		if ctx.inline() {
			metaEdits = planMetaInline(text, MetaPatch{Set: set})
		} else {
			plan.Meta = &MetaPatch{Set: set}
		}
	}
	insStart := 0 // byte offset of the rendered text in the new text
	if ins != "" {
		ie := Edit{at, at, pre + ins}
		shiftBy := 0
		var keep []Edit
		for _, e := range metaEdits {
			if e.From == at && e.To == at {
				ie.Insert = e.Insert + ie.Insert
				shiftBy += len(e.Insert)
				continue
			}
			if e.From < at {
				shiftBy += len(e.Insert) - (e.To - e.From)
			}
			keep = append(keep, e)
		}
		plan.Edits = append(keep, ie)
		insStart = at + shiftBy + len(pre)
	} else {
		plan.Edits = metaEdits
	}
	res := map[string]any{"template": ctx.Template.Path}
	if ins != "" {
		next := Apply(text, sortEdits(plan.Edits))
		res["from"] = Utf16Len(next[:insStart])
		res["to"] = Utf16Len(next[:insStart+len(ins)])
		if cb >= 0 {
			res["cursor"] = Utf16Len(next[:insStart+cb])
		}
	}
	plan.Result = res
	return plan, nil
}

func sortEdits(es []Edit) []Edit {
	out := append([]Edit(nil), es...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].From < out[j].From })
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ---- template.list --------------------------------------------------------------

const maxTemplatesListed = 200

func templatePreview(body string) string {
	body = strings.TrimLeft(normEOL(body), "\n")
	lines := strings.SplitN(body, "\n", 9)
	if len(lines) > 8 {
		lines = lines[:8]
	}
	s := strings.TrimRight(strings.Join(lines, "\n"), "\n \t")
	if utf8.RuneCountInString(s) > 400 {
		s = string([]rune(s)[:400])
	}
	return s
}

func planTemplateList(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Folder string `json:"folder"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	folder := ctx.templatesFolder()
	if f := strings.Trim(strings.TrimSpace(a.Folder), "/"); f != "" {
		if !ValidBookFolder(f) {
			return nil, nil, errf(ErrInvalidArgs, "invalid folder %q", a.Folder)
		}
		folder = f
	}
	prefix := folder + "/"
	items := []map[string]any{}
	truncated := false
	for _, p := range sortedKeys(in.Notes) {
		if !strings.HasPrefix(p, prefix) || !ValidBookFolder(p) {
			continue
		}
		low := strings.ToLower(p)
		ext := ""
		switch {
		case strings.HasSuffix(low, ".md"):
			ext = ".md"
		case strings.HasSuffix(low, ".canvas"):
			ext = ".canvas"
		default:
			continue
		}
		if len(items) >= maxTemplatesListed {
			truncated = true
			break
		}
		body, _, kind := templateParts(p, in.Notes[p], ctx)
		it := map[string]any{"path": p, "name": strings.TrimSuffix(p[len(prefix):], p[len(p)-len(ext):]), "kind": kind}
		if kind != "canvas" {
			it["preview"] = templatePreview(body)
		}
		items = append(items, it)
	}
	res := map[string]any{"folder": folder, "templates": items}
	if truncated {
		res["truncated"] = true
	}
	return nil, res, nil
}

// ---- task.promote ---------------------------------------------------------------

// keptTokens is every token of a line (dates and SPEC-OPS §5.4 metadata)
// except the `^id`, in line order, as written.
func keptTokens(content string) []string {
	type span struct{ s, e int }
	var sp []span
	for _, t := range ParseDateTokens(content) {
		sp = append(sp, span{t.Start, t.End})
	}
	for _, t := range ParseTokens(content) {
		if t.Field != "id" {
			sp = append(sp, span{t.Start, t.End})
		}
	}
	sort.SliceStable(sp, func(i, j int) bool { return sp[i].s < sp[j].s })
	var out []string
	last := -1
	for _, x := range sp {
		if x.s < last {
			continue
		}
		out = append(out, content[x.s:x.e])
		last = x.e
	}
	return out
}

// promoteTitle is a file-safe title: card.promote's rule (unsafe
// characters to spaces, collapsed, at most 80 characters).
func promoteTitle(s string) string {
	s = strings.TrimSpace(reFileUnsafe.ReplaceAllString(oneLine(s), " "))
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 80 {
		s = strings.TrimSpace(string(r[:80]))
	}
	return s
}

// sourceLink is {{source}}: a link from the new note to the item it was
// promoted from (`#^id`), in ctx.link_style.
func sourceLink(in *MultiIn, ctx *Ctx, from, target, label, id string) string {
	if ctx.LinkStyle == LinkStyleWiki {
		ix := NewLinkIndex(append(linkFiles(in), from))
		if s, ok := ix.WikiLink(from, target, "", "^"+id, true); ok {
			return s
		}
	}
	return MarkdownLink(from, target, label, "^"+id, true)
}

// datesMeta is a promoted item's frontmatter from its tokens.
func datesMeta(d Dates, tags []string) map[string]any {
	m := map[string]any{}
	if d.Due != "" {
		m["due"] = d.Due
		if d.Time != "" {
			m["due"] = d.Due + "T" + d.Time
		}
	}
	if d.Scheduled != "" {
		m["scheduled"] = d.Scheduled
	}
	if d.Start != "" {
		m["start"] = d.Start
	}
	if d.Remind != "" {
		m["remind"] = strings.Replace(d.Remind, " ", "T", 1)
	}
	if d.Recurrence != "" {
		m["recurrence"] = d.Recurrence
	}
	if len(tags) > 0 {
		t := make([]any, len(tags))
		for i := range tags {
			t[i] = tags[i]
		}
		m["tags"] = t
	}
	return m
}

// promoteTemplate picks the template of a promoted note: the argument,
// else the rule of the target folder (markdown templates only).
func promoteTemplate(in *MultiIn, ctx *Ctx, arg string, rule *FolderRule) (string, *NoteIn, *OpError) {
	if arg == "" && rule != nil && rule.Template != "" && rule.Kind != "board" && rule.Kind != "canvas" &&
		!strings.HasSuffix(strings.ToLower(rule.Template), ".canvas") {
		arg = rule.Template
	}
	if arg == "" {
		return "", nil, nil
	}
	p, n, err := resolveTemplate(in, arg, ctx)
	if err != nil {
		return "", nil, err
	}
	if _, _, k := templateParts(p, n, ctx); k != "markdown" {
		return "", nil, errf(ErrInvalidArgs, "a promoted item becomes a markdown note; %s is a %s", p, k)
	}
	return p, &n, nil
}

func planTaskPromote(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Note     string   `json:"note"`
		Task     LineAddr `json:"task"`
		Title    string   `json:"title"`
		Folder   string   `json:"folder"`
		Template string   `json:"template"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	n, err := in.note(a.Note)
	if err != nil {
		return nil, nil, err
	}
	nctx := noteCtx(ctx, a.Note, n)
	if nctx.Kind != "markdown" {
		return nil, nil, errf(ErrWrongKind, "%s is a %s; task.promote works on markdown notes (card.promote for cards)", a.Note, nctx.Kind)
	}
	text := n.Text
	ls := scanMarkdown(text)
	i, err := resolveLine(text, ls, a.Task, isTask, nctx)
	if err != nil {
		return nil, nil, err
	}
	l := ls[i]
	content := text[l.contentStart:l.cEnd]
	plain, tags, _ := agendaTitle(content)
	title := promoteTitle(a.Title)
	if title == "" {
		title = promoteTitle(plain)
	}
	if title == "" {
		return nil, nil, errf(ErrInvalidArgs, "the task has no title; pass title")
	}
	folder := strings.Trim(strings.TrimSpace(a.Folder), "/")
	if folder == "" {
		if k := PromoteRule(ctx.Rules); k >= 0 {
			folder = ruleFolder(ctx.Rules[k].Folder)
		} else {
			folder = dirOfPath(a.Note)
		}
	}
	if folder != "" && !ValidBookFolder(folder) {
		return nil, nil, errf(ErrInvalidArgs, "invalid folder %q", a.Folder)
	}
	rule := ctx.matchRule(folder)
	tplPath, tpl, err := promoteTemplate(in, ctx, a.Template, rule)
	if err != nil {
		return nil, nil, err
	}
	vars := ctx.templateVars(title, folder)
	vars.Task = plain
	base := title
	if rule != nil && rule.Name != "" {
		base = RuleFileName(rule.Name, vars)
	}
	np, perr := cleanPath(path.Join(folder, base), ".md")
	if perr != nil {
		return nil, nil, perr
	}
	if in.exists(np) {
		return nil, nil, errf(ErrConflict, "%s exists", np)
	}
	id := lineID(l.s)
	if id == "" {
		id = ctx.nextBlockID()
	}
	vars.Source = sourceLink(in, ctx, np, a.Note, agendaNoteTitle(a.Note, noteMeta(n, nctx)), id)

	// nested lines move into the note, dedented
	end := subtreeEnd(ls, i)
	for end > i+1 && strings.TrimSpace(ls[end-1].s) == "" {
		end--
	}
	nested := ""
	if end > i+1 {
		w := -1
		for _, x := range ls[i+1 : end] {
			if strings.TrimSpace(x.s) != "" && (w < 0 || indentWidth(x.s) < w) {
				w = indentWidth(x.s)
			}
		}
		var b strings.Builder
		for _, x := range ls[i+1 : end] {
			b.WriteString(dedent(x.s, w) + "\n")
		}
		nested = b.String()
	}
	meta := datesMeta(DatesOf(content), tags)
	meta["title"] = title
	c := tplCreate{path: np, kind: "markdown", tplPath: tplPath, tpl: tpl, vars: vars, own: meta}
	if tpl != nil {
		c.extra = nested
	} else {
		c.fallback = "# " + title + "\n"
		if nested != "" {
			c.fallback += "\n" + nested
		}
	}
	st, cur, oerr := c.build(ctx)
	if oerr != nil {
		return nil, nil, oerr
	}
	steps := []rawStep{st}

	// the task becomes a link + its tokens + ^id
	link := promoteLink(in, ctx, a.Note, np, title)
	repl := link
	if kept := keptTokens(content); len(kept) > 0 {
		repl += " " + strings.Join(kept, " ")
	}
	repl += " ^" + id
	regionEnd := l.cEnd
	if end > i+1 {
		regionEnd = ls[end-1].cEnd
	}
	var es []Edit
	if e, ok := DiffRange(text[l.contentStart:regionEnd], repl, l.contentStart); ok {
		es = append(es, e)
	}
	steps = append(steps, rawStep{note: a.Note, text: text, edits: es})
	after := scanMarkdown(Apply(text, es))
	res := map[string]any{"note": np, "link": link, "task": lineAddrOf(after, i, isTask)}
	if tplPath != "" {
		res["template"] = tplPath
	}
	if cur >= 0 {
		res["cursor"] = cur
	}
	return steps, res, nil
}

// dedent removes w columns of leading whitespace (a tab counts 4).
func dedent(s string, w int) string {
	col, k := 0, 0
	for k < len(s) && col < w {
		switch s[k] {
		case ' ':
			col++
		case '\t':
			col += 4
		default:
			return s[k:]
		}
		k++
	}
	return s[k:]
}
