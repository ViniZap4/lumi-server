package ops

// Markdown ops: task.*, outline.*, note.* (SPEC-OPS §7.1, §7.6, §7.7).

import (
	"encoding/json"
	"regexp"
	"strings"
)

type mdLine struct {
	kline
	idx     int
	inFence bool // inside (or delimiting) a fenced code block, or frontmatter
	indent  string
	// list item fields (item == true)
	item              bool
	marker            string
	contentStart      int // byte offset (absolute) of the item content (after marker / checkbox)
	task              bool
	box, boxLen       int // absolute offset of the checkbox (status) char
	status, mod       string
	checked           bool // done under the default registry (DONE / CANCELLED)
	heading           int  // heading level (0 when not a heading)
	headingText       string
	headingTextOffset int
}

var (
	reListItem = regexp.MustCompile(`^([ \t]*)([-*+]|\d{1,9}[.)])([ \t]+|$)`)
	reHeading  = regexp.MustCompile(`^(#{1,6})[ \t]+(.*?)[ \t]*#*[ \t]*$`)
)

func scanMarkdown(t string) []mdLine {
	ls := splitLinesK(t)
	out := make([]mdLine, len(ls))
	fm := findFrontmatter(t)
	fence := ""
	for i, l := range ls {
		ml := mdLine{kline: l, idx: i, box: -1}
		if fm.ok && l.start < fm.end {
			ml.inFence = true
			out[i] = ml
			continue
		}
		trim := strings.TrimLeft(l.s, " \t")
		if fence != "" {
			ml.inFence = true
			if strings.HasPrefix(trim, fence) {
				fence = ""
			}
			out[i] = ml
			continue
		}
		if strings.HasPrefix(trim, "```") || strings.HasPrefix(trim, "~~~") {
			fence = trim[:3]
			ml.inFence = true
			out[i] = ml
			continue
		}
		k := 0
		for k < len(l.s) && (l.s[k] == ' ' || l.s[k] == '\t') {
			k++
		}
		ml.indent = l.s[:k]
		if m := reHeading.FindStringSubmatchIndex(l.s); m != nil && k == 0 {
			ml.heading = m[3] - m[2]
			ml.headingText = l.s[m[4]:m[5]]
			ml.headingTextOffset = l.start + m[4]
		} else if m := reListItem.FindStringSubmatchIndex(l.s); m != nil {
			ml.item = true
			ml.marker = l.s[m[4]:m[5]]
			cs := m[1]
			rest := l.s[cs:]
			if cb, ok := ParseCheckbox(rest, 0); ok {
				ml.task = true
				ml.box = l.start + cs + cb.Box
				ml.boxLen = cb.BoxLen
				ml.status, ml.mod = cb.Symbol, cb.Modifier
				ml.checked = defaultStatusSet.Of(cb.Symbol).Done()
				cs += cb.End
				if cs < len(l.s) && (l.s[cs] == ' ' || l.s[cs] == '\t') {
					cs++
				}
			}
			ml.contentStart = l.start + cs
		}
		out[i] = ml
	}
	return out
}

// LineAddr addresses a task or list item (SPEC-OPS §5.2).
type LineAddr struct {
	ID string `json:"id,omitempty"` // `^id` at the end of the line
	H  string `json:"h,omitempty"`  // FNV-1a 32 hex of the whole line without its EOL
	N  int    `json:"n"`            // occurrence among matching lines (0-based)
}

func lineID(s string) string {
	if m := reTokID.FindStringSubmatch(maskCode(s)); m != nil {
		return m[1]
	}
	return ""
}

func lineAddrOf(ls []mdLine, i int, want func(mdLine) bool) LineAddr {
	h := Hash(ls[i].s)
	n := 0
	for j := 0; j < i; j++ {
		if want(ls[j]) && Hash(ls[j].s) == h {
			n++
		}
	}
	return LineAddr{ID: lineID(ls[i].s), H: h, N: n}
}

func isTask(l mdLine) bool { return l.task && !l.inFence }
func isItem(l mdLine) bool { return l.item && !l.inFence }

func resolveLine(t string, ls []mdLine, a LineAddr, want func(mdLine) bool, ctx *Ctx) (int, *OpError) {
	stale := func(msg string) *OpError {
		e := errf(ErrStaleAddress, "%s", msg)
		e.Details = map[string]any{"fresh": readOutline(t, ctx)}
		return e
	}
	if a.ID != "" {
		hit := -1
		for i, l := range ls {
			if want(l) && lineID(l.s) == a.ID {
				if hit >= 0 {
					e := errf(ErrAmbiguous, "two lines carry ^%s", a.ID)
					e.Details = map[string]any{"fresh": readOutline(t, ctx)}
					return -1, e
				}
				hit = i
			}
		}
		if hit < 0 {
			return -1, stale("no line carries ^" + a.ID)
		}
		return hit, nil
	}
	if a.H == "" {
		return -1, errf(ErrInvalidArgs, "address needs id or h")
	}
	n := 0
	for i, l := range ls {
		if want(l) && Hash(l.s) == a.H {
			if n == a.N {
				return i, nil
			}
			n++
		}
	}
	return -1, stale("no line matches the address")
}

// subtreeEnd is the line index just past item i's nested lines.
func subtreeEnd(ls []mdLine, i int) int {
	base := len(expandTabs(ls[i].indent))
	j := i + 1
	for j < len(ls) {
		l := ls[j]
		if strings.TrimSpace(l.s) == "" {
			k := j
			for k < len(ls) && strings.TrimSpace(ls[k].s) == "" {
				k++
			}
			if k < len(ls) && indentWidth(ls[k].s) > base {
				j = k
				continue
			}
			break
		}
		if indentWidth(l.s) <= base {
			break
		}
		j++
	}
	return j
}

func expandTabs(s string) string { return strings.ReplaceAll(s, "\t", "    ") }

func indentWidth(s string) int {
	w := 0
	for _, c := range s {
		switch c {
		case ' ':
			w++
		case '\t':
			w += 4
		default:
			return w
		}
	}
	return w
}

func lineEnd(t string, ls []mdLine, j int) int {
	if j >= len(ls) {
		return len(t)
	}
	return ls[j].start
}

func needMarkdown(ctx *Ctx) *OpError {
	if ctx.Kind == "canvas" {
		return errf(ErrWrongKind, "op applies to markdown notes")
	}
	return nil
}

// ---- tasks ---------------------------------------------------------------

func taskResult(t string, ctx *Ctx, lineIdx int) map[string]any {
	ls := scanMarkdown(t)
	if lineIdx < len(ls) && isTask(ls[lineIdx]) {
		l := ls[lineIdx]
		set := ctx.statuses()
		res := map[string]any{"task": lineAddrOf(ls, lineIdx, isTask), "checked": set.Of(l.status).Done()}
		if v := statusView(set, l.status, l.mod); v != nil {
			res["status"] = v
		}
		return res
	}
	return map[string]any{}
}

func planTaskToggle(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Task    LineAddr `json:"task"`
		Checked *bool    `json:"checked"`
		followArg
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := needMarkdown(ctx); err != nil {
		return nil, err
	}
	ls := scanMarkdown(text)
	i, err := resolveLine(text, ls, a.Task, isTask, ctx)
	if err != nil {
		return nil, err
	}
	set := ctx.statuses()
	cur := set.Of(ls[i].status)
	if !cur.IsTask() {
		return nil, errf(ErrInvalidArgs, "[%s] is not a task status; use task.setStatus", cur.Symbol)
	}
	want := !cur.Done()
	if a.Checked != nil {
		want = *a.Checked
	}
	sym := cur.Symbol
	if want != cur.Done() {
		sym = set.TodoSymbol()
		if want {
			sym = set.DoneSymbol()
		}
	}
	return withTaskFollow(text, ls, i, ctx, a.followArg)(planTaskStatusChange(text, ls, i, sym, nil, ctx))
}

// planTaskStatusChange rewrites task i's status character (and modifier
// when mod != nil), stamps ✅/❌ when ctx.stamp, and inserts the next
// occurrence of a recurring task that enters DONE (SPEC-DATES §3.4).
func planTaskStatusChange(text string, ls []mdLine, i int, sym string, mod *string, ctx *Ctx) (*Plan, *OpError) {
	l := ls[i]
	set := ctx.statuses()
	from, to := set.Of(l.status), set.Of(sym)
	var nx []string
	recurs := false
	if to.Type == StatusDone && !from.Done() {
		nx, recurs = nextOccurrenceLines([]string{l.s}, ctx.today())
	}
	sctx := ctx
	if recurs {
		sctx = ctx.stamped() // the completed occurrence keeps its ✅
	}
	es := statusEdits(l.s, l.start, l.box-l.start, l.boxLen, l.status, l.mod, sym, mod, from, to, sctx)
	at := i
	var next []string
	if recurs {
		rel := l.box - l.start
		c := nx[0]
		c = c[:rel] + set.TodoSymbol() + c[rel+l.boxLen:]
		es = append(es, Edit{l.start, l.start, c + eolOf(text)})
		next = nx
		at = i + 1
	}
	plan := &Plan{Edits: es}
	after := Apply(text, mustNorm(text, es))
	res := taskResult(after, ctx, at)
	if next != nil {
		if r := taskResult(after, ctx, i); r["task"] != nil {
			res["next"] = r["task"]
		}
	}
	plan.Result = res
	return plan, nil
}

// sectionInsert is where a new block goes at the end of the section under
// heading (or the document when heading is ""), and the separator needed.
func sectionInsert(t string, ls []mdLine, heading string, wantList bool) (int, string, *OpError) {
	from, to := 0, len(ls)
	headLine := -1
	if heading != "" {
		for i, l := range ls {
			if l.heading > 0 && !l.inFence && l.headingText == heading {
				headLine = i
				from = i + 1
				for j := i + 1; j < len(ls); j++ {
					if ls[j].heading > 0 && !ls[j].inFence && ls[j].heading <= l.heading {
						to = j
						break
					}
				}
				break
			}
		}
		if headLine < 0 {
			return 0, "", errf(ErrStaleAddress, "heading %q not found", heading)
		}
	}
	last := -1
	for j := from; j < to; j++ {
		if strings.TrimSpace(ls[j].s) != "" {
			last = j
		}
	}
	eol := eolOf(t)
	var at int
	switch {
	case last >= 0:
		at = ls[last].end
	case headLine >= 0:
		at = ls[headLine].end
	default:
		at = len(t)
		// document of only blank lines: insert at its end
	}
	pre := ""
	if at > 0 && t[at-1] != '\n' {
		pre = eol
	}
	prevIsList := last >= 0 && (isItem(ls[last]) || (indentWidth(ls[last].s) > 0 && !ls[last].inFence))
	if last >= 0 && !(wantList && prevIsList) {
		pre += eol
	} else if last < 0 && headLine >= 0 {
		pre += eol
	}
	if at == 0 {
		pre = ""
	}
	return at, pre, nil
}

func planTaskAdd(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Text    string    `json:"text"`
		After   *LineAddr `json:"after"`
		Heading string    `json:"heading"`
		Checked bool      `json:"checked"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := needMarkdown(ctx); err != nil {
		return nil, err
	}
	body := oneLine(a.Text)
	if body == "" {
		return nil, errf(ErrInvalidArgs, "text is empty")
	}
	if a.After != nil && a.Heading != "" {
		return nil, errf(ErrInvalidArgs, "pass after or heading, not both")
	}
	if ctx.stamp() {
		body = appendTokenFirstLine(body, tokenText("created", ctx.today()))
	}
	box := " "
	if a.Checked {
		box = "x"
	}
	ls := scanMarkdown(text)
	eol := eolOf(text)
	var at int
	var pre, line string
	if a.After != nil {
		i, err := resolveLine(text, ls, *a.After, isTask, ctx)
		if err != nil {
			return nil, err
		}
		end := subtreeEnd(ls, i)
		// drop trailing blank lines of the subtree
		for end > i+1 && strings.TrimSpace(ls[end-1].s) == "" {
			end--
		}
		at = ls[end-1].end
		if at > 0 && text[at-1] != '\n' {
			pre = eol
		}
		line = ls[i].indent + ls[i].marker + " [" + box + "] " + body
	} else {
		var err *OpError
		at, pre, err = sectionInsert(text, ls, a.Heading, true)
		if err != nil {
			err.Details = map[string]any{"fresh": readOutline(text, ctx)}
			return nil, err
		}
		line = "- [" + box + "] " + body
	}
	ins := pre + line + eol
	after := Apply(text, []Edit{{at, at, ins}})
	idx := strings.Count(after[:at+len(pre)], "\n")
	return &Plan{Edits: []Edit{{at, at, ins}}, Result: taskResult(after, ctx, idx)}, nil
}

func planTaskEdit(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Task LineAddr `json:"task"`
		Text string   `json:"text"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := needMarkdown(ctx); err != nil {
		return nil, err
	}
	ls := scanMarkdown(text)
	i, err := resolveLine(text, ls, a.Task, isTask, ctx)
	if err != nil {
		return nil, err
	}
	l := ls[i]
	next := oneLine(a.Text)
	if next == "" {
		return nil, errf(ErrInvalidArgs, "text is empty; use task.delete")
	}
	if id := lineID(l.s); id != "" && lineID(" "+next) == "" {
		next += " ^" + id
	}
	plan := &Plan{}
	if e, ok := DiffRange(text[l.contentStart:l.cEnd], next, l.contentStart); ok {
		plan.Edits = []Edit{e}
	}
	plan.Result = taskResult(Apply(text, plan.Edits), ctx, i)
	return plan, nil
}

func planTaskDelete(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Task LineAddr `json:"task"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := needMarkdown(ctx); err != nil {
		return nil, err
	}
	ls := scanMarkdown(text)
	i, err := resolveLine(text, ls, a.Task, isTask, ctx)
	if err != nil {
		return nil, err
	}
	end := subtreeEnd(ls, i)
	for end > i+1 && strings.TrimSpace(ls[end-1].s) == "" {
		end--
	}
	from, to := ls[i].start, ls[end-1].end
	if to == len(text) && !strings.HasSuffix(text, "\n") && from > 0 {
		// last line without a break: eat the previous break instead
		from--
		if from > 0 && text[from-1] == '\r' {
			from--
		}
	}
	return &Plan{Edits: []Edit{{from, to, ""}}, Result: map[string]any{"deleted": lineAddrOf(ls, i, isTask), "lines": end - i}}, nil
}

// ---- outline (mind map) -------------------------------------------------

func indentUnit(ls []mdLine) string {
	best := ""
	for _, l := range ls {
		if !isItem(l) || l.indent == "" {
			continue
		}
		if strings.HasPrefix(l.indent, "\t") {
			return "\t"
		}
		if best == "" || len(l.indent) < len(best) {
			best = l.indent
		}
	}
	if best == "" {
		return "  "
	}
	return best
}

func prevSibling(ls []mdLine, i int) int {
	w := indentWidth(ls[i].s)
	for j := i - 1; j >= 0; j-- {
		l := ls[j]
		if strings.TrimSpace(l.s) == "" {
			continue
		}
		if !isItem(l) && indentWidth(l.s) <= w {
			return -1
		}
		lw := indentWidth(l.s)
		if isItem(l) && lw == w {
			return j
		}
		if lw < w {
			return -1
		}
	}
	return -1
}

func nextSibling(ls []mdLine, i int) int {
	j := subtreeEnd(ls, i)
	for j < len(ls) && strings.TrimSpace(ls[j].s) == "" {
		j++
	}
	if j < len(ls) && isItem(ls[j]) && indentWidth(ls[j].s) == indentWidth(ls[i].s) {
		return j
	}
	return -1
}

func itemResult(t string, i int) map[string]any {
	ls := scanMarkdown(t)
	if i >= 0 && i < len(ls) && isItem(ls[i]) {
		return map[string]any{"item": lineAddrOf(ls, i, isItem)}
	}
	return map[string]any{}
}

func planOutlineAdd(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Text   string    `json:"text"`
		After  *LineAddr `json:"after"`
		Parent *LineAddr `json:"parent"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := needMarkdown(ctx); err != nil {
		return nil, err
	}
	body := oneLine(a.Text)
	if body == "" {
		return nil, errf(ErrInvalidArgs, "text is empty")
	}
	if a.After != nil && a.Parent != nil {
		return nil, errf(ErrInvalidArgs, "pass after or parent, not both")
	}
	ls := scanMarkdown(text)
	eol := eolOf(text)
	var at int
	var pre, line string
	place := func(i int, indent, marker string) {
		end := subtreeEnd(ls, i)
		for end > i+1 && strings.TrimSpace(ls[end-1].s) == "" {
			end--
		}
		at = ls[end-1].end
		if at > 0 && text[at-1] != '\n' {
			pre = eol
		}
		line = indent + marker + " " + body
	}
	switch {
	case a.After != nil:
		i, err := resolveLine(text, ls, *a.After, isItem, ctx)
		if err != nil {
			return nil, err
		}
		place(i, ls[i].indent, listMarker(ls[i].marker))
	case a.Parent != nil:
		i, err := resolveLine(text, ls, *a.Parent, isItem, ctx)
		if err != nil {
			return nil, err
		}
		place(i, ls[i].indent+indentUnit(ls), listMarker(ls[i].marker))
	default:
		var err *OpError
		at, pre, err = sectionInsert(text, ls, "", true)
		if err != nil {
			return nil, err
		}
		line = "- " + body
	}
	ins := pre + line + eol
	after := Apply(text, []Edit{{at, at, ins}})
	idx := strings.Count(after[:at+len(pre)], "\n")
	return &Plan{Edits: []Edit{{at, at, ins}}, Result: itemResult(after, idx)}, nil
}

// listMarker keeps bullets; ordered items continue as "1." (renderers renumber).
func listMarker(m string) string {
	if m == "-" || m == "*" || m == "+" {
		return m
	}
	return "1" + m[len(m)-1:]
}

func planOutlineIndent(text string, raw json.RawMessage, ctx *Ctx, outdent bool) (*Plan, *OpError) {
	var a struct {
		Item LineAddr `json:"item"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := needMarkdown(ctx); err != nil {
		return nil, err
	}
	ls := scanMarkdown(text)
	i, err := resolveLine(text, ls, a.Item, isItem, ctx)
	if err != nil {
		return nil, err
	}
	unit := indentUnit(ls)
	end := subtreeEnd(ls, i)
	var es []Edit
	if !outdent {
		if prevSibling(ls, i) < 0 {
			return nil, errf(ErrInvalidArgs, "the first item of a list cannot be indented")
		}
		for j := i; j < end; j++ {
			if strings.TrimSpace(ls[j].s) != "" {
				es = append(es, Edit{ls[j].start, ls[j].start, unit})
			}
		}
	} else {
		if ls[i].indent == "" {
			return nil, errf(ErrInvalidArgs, "a top-level item cannot be outdented")
		}
		for j := i; j < end; j++ {
			s := ls[j].s
			if strings.TrimSpace(s) == "" {
				continue
			}
			n := 0
			if strings.HasPrefix(s, unit) {
				n = len(unit)
			} else if strings.HasPrefix(s, "\t") {
				n = 1
			} else {
				for n < len(s) && n < len(expandTabs(unit)) && s[n] == ' ' {
					n++
				}
			}
			if n > 0 {
				es = append(es, Edit{ls[j].start, ls[j].start + n, ""})
			}
		}
	}
	after := Apply(text, es)
	return &Plan{Edits: es, Result: itemResult(after, i)}, nil
}

func planOutlineMove(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Item LineAddr `json:"item"`
		Dir  string   `json:"dir"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Dir != "up" && a.Dir != "down" {
		return nil, errf(ErrInvalidArgs, "dir must be up or down")
	}
	if err := needMarkdown(ctx); err != nil {
		return nil, err
	}
	ls := scanMarkdown(text)
	i, err := resolveLine(text, ls, a.Item, isItem, ctx)
	if err != nil {
		return nil, err
	}
	eol := eolOf(text)
	block := func(k int) (int, int) {
		e := subtreeEnd(ls, k)
		for e > k+1 && strings.TrimSpace(ls[e-1].s) == "" {
			e--
		}
		return ls[k].start, ls[e-1].end
	}
	withEOL := func(s string) string {
		if strings.HasSuffix(s, "\n") {
			return s
		}
		return s + eol
	}
	var es []Edit
	var newLine int
	if a.Dir == "up" {
		p := prevSibling(ls, i)
		if p < 0 {
			return &Plan{Result: itemResult(text, i)}, nil
		}
		f, t := block(i)
		src := text[f:t]
		if !strings.HasSuffix(src, "\n") {
			// moving the last line of a file without a trailing break
			f2 := f
			if f2 > 0 && text[f2-1] == '\n' {
				f2--
				if f2 > 0 && text[f2-1] == '\r' {
					f2--
				}
			}
			es = []Edit{{ls[p].start, ls[p].start, withEOL(src)}, {f2, t, ""}}
		} else {
			es = []Edit{{ls[p].start, ls[p].start, src}, {f, t, ""}}
		}
		newLine = p
	} else {
		n := nextSibling(ls, i)
		if n < 0 {
			return &Plan{Result: itemResult(text, i)}, nil
		}
		f, t := block(i)
		_, nt := block(n)
		src := text[f:t]
		ins := src
		if !strings.HasSuffix(text[:nt], "\n") {
			ins = eol + strings.TrimSuffix(strings.TrimSuffix(src, "\n"), "\r")
		}
		es = []Edit{{f, t, ""}, {nt, nt, ins}}
		newLine = i + (subtreeEndTrim(ls, n) - subtreeEndTrim(ls, i))
	}
	after := Apply(text, mustNorm(text, es))
	return &Plan{Edits: es, Result: itemResult(after, newLine)}, nil
}

func subtreeEndTrim(ls []mdLine, k int) int {
	e := subtreeEnd(ls, k)
	for e > k+1 && strings.TrimSpace(ls[e-1].s) == "" {
		e--
	}
	return e
}

// ---- note ops -------------------------------------------------------------

func planNoteRead(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Lines *struct {
			From int `json:"from"`
			To   int `json:"to"`
		} `json:"lines"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	ls := splitLinesK(text)
	res := map[string]any{"kind": kindOr(ctx), "lines": len(ls), "length": Utf16Len(text), "hash": Hash(text)}
	if a.Lines != nil {
		from, to := max(1, a.Lines.From), min(len(ls), a.Lines.To)
		if from > to {
			res["text"] = ""
		} else {
			res["text"] = text[ls[from-1].start:ls[to-1].end]
		}
		res["range"] = []int{from, to}
	} else {
		res["text"] = text
	}
	if m := currentMeta(text, ctx); len(m) > 0 && !ctx.inline() {
		res["meta"] = m
	}
	return &Plan{Result: res}, nil
}

func kindOr(ctx *Ctx) string {
	if ctx.Kind == "" {
		return "markdown"
	}
	return ctx.Kind
}

type outlineView struct {
	Headings []map[string]any `json:"headings"`
	Tasks    []map[string]any `json:"tasks"`
	Links    []map[string]any `json:"links"`
	Callouts []map[string]any `json:"callouts"`
}

var (
	reWikiLink = regexp.MustCompile(`!?\[\[([^\]|#]+)(?:#[^\]|]*)?(?:\|[^\]]*)?\]\]`)
	reMdLink   = regexp.MustCompile(`\[[^\]]*\]\(([^)\s]+)\)`)
	reCallout  = regexp.MustCompile(`^>[ \t]*\[!([A-Za-z-]+)\]([+-]?)[ \t]*(.*)$`)
)

func readOutline(t string, ctx *Ctx) outlineView {
	ls := scanMarkdown(t)
	occ := map[string]int{} // task hash → occurrences so far (O(n) addressing)
	v := outlineView{Headings: []map[string]any{}, Tasks: []map[string]any{}, Links: []map[string]any{}, Callouts: []map[string]any{}}
	for i, l := range ls {
		if l.inFence {
			continue
		}
		switch {
		case l.heading > 0:
			v.Headings = append(v.Headings, map[string]any{"level": l.heading, "text": l.headingText, "line": i + 1})
		case l.task:
			h := Hash(l.s)
			addr := LineAddr{ID: lineID(l.s), H: h, N: occ[h]}
			occ[h]++
			tk := map[string]any{"addr": addr, "text": t[l.contentStart:l.cEnd], "checked": ctx.statuses().Of(l.status).Done(), "line": i + 1, "depth": indentWidth(l.s) / 2}
			if sv := statusView(ctx.statuses(), l.status, l.mod); sv != nil {
				tk["status"] = sv
			}
			if m := metaOf(l.s); !m.isZero() {
				tk["meta"] = m
			}
			v.Tasks = append(v.Tasks, tk)
		}
		if m := reCallout.FindStringSubmatch(l.s); m != nil {
			v.Callouts = append(v.Callouts, map[string]any{"kind": strings.ToLower(m[1]), "title": m[3], "fold": m[2], "line": i + 1})
		}
		masked := maskCode(l.s)
		for _, m := range reWikiLink.FindAllStringSubmatchIndex(masked, -1) {
			v.Links = append(v.Links, map[string]any{"target": strings.TrimSpace(l.s[m[2]:m[3]]), "kind": "wiki", "line": i + 1})
		}
		for _, m := range reMdLink.FindAllStringSubmatchIndex(masked, -1) {
			v.Links = append(v.Links, map[string]any{"target": l.s[m[2]:m[3]], "kind": "md", "line": i + 1})
		}
	}
	return v
}

func planNoteOutline(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct{}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := needMarkdown(ctx); err != nil {
		return nil, err
	}
	return &Plan{Result: readOutline(text, ctx)}, nil
}

func planNoteAppend(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Text    string `json:"text"`
		Heading string `json:"heading"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := needMarkdown(ctx); err != nil {
		return nil, err
	}
	body := strings.Trim(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(a.Text), "\n")
	if strings.TrimSpace(body) == "" {
		return nil, errf(ErrInvalidArgs, "text is empty")
	}
	eol := eolOf(text)
	body = strings.ReplaceAll(body, "\n", eol)
	ls := scanMarkdown(text)
	at, pre, err := sectionInsert(text, ls, a.Heading, false)
	if err != nil {
		err.Details = map[string]any{"fresh": readOutline(text, ctx)}
		return nil, err
	}
	ins := pre + body + eol
	return &Plan{Edits: []Edit{{at, at, ins}}, Result: map[string]any{"line": strings.Count(text[:at]+pre, "\n") + 1}}, nil
}

func planNoteEdit(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Edits []struct {
			Old        string `json:"old_text"`
			New        string `json:"new_text"`
			Occurrence int    `json:"occurrence"`
		} `json:"edits"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if len(a.Edits) == 0 || len(a.Edits) > 50 {
		return nil, errf(ErrInvalidArgs, "1 to 50 edits")
	}
	var es []Edit
	for k, e := range a.Edits {
		if e.Old == "" {
			return nil, errf(ErrInvalidArgs, "edit %d: old_text is empty", k)
		}
		var hits []int
		for i := 0; ; {
			j := strings.Index(text[i:], e.Old)
			if j < 0 {
				break
			}
			hits = append(hits, i+j)
			i += j + 1
		}
		fresh := map[string]any{"hash": Hash(text), "length": Utf16Len(text)}
		if len(hits) == 0 {
			x := errf(ErrStaleAddress, "edit %d: old_text not found", k)
			x.Details = map[string]any{"fresh": fresh}
			return nil, x
		}
		pos := hits[0]
		if e.Occurrence > 0 {
			if e.Occurrence > len(hits) {
				x := errf(ErrStaleAddress, "edit %d: occurrence %d not found", k, e.Occurrence)
				x.Details = map[string]any{"fresh": fresh}
				return nil, x
			}
			pos = hits[e.Occurrence-1]
		} else if len(hits) > 1 {
			return nil, &OpError{Code: ErrAmbiguous, Message: "old_text occurs more than once; pass occurrence",
				Details: map[string]any{"edit": k, "occurrences": len(hits), "fresh": fresh}}
		}
		if d, ok := DiffRange(e.Old, e.New, pos); ok {
			es = append(es, d)
		}
	}
	n, err := Normalize(text, es)
	if err != nil {
		return nil, errf(ErrInvalidArgs, "edits overlap")
	}
	return &Plan{Edits: n, Result: map[string]any{"edits": len(n)}}, nil
}

func planNoteMetaSet(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a MetaPatch
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if ctx.Kind == "canvas" {
		return nil, errf(ErrWrongKind, "canvases have no frontmatter")
	}
	if err := validateMetaPatch(a); err != nil {
		return nil, err
	}
	if err := checkIssueType(text, ctx, &a); err != nil {
		return nil, err
	}
	if err := checkIssueLinks(text, ctx, &a); err != nil {
		return nil, err
	}
	plan := &Plan{Result: map[string]any{"keys": len(a.Set) + len(a.Unset)}}
	withMeta(text, ctx, plan, a)
	return plan, nil
}

// checkIssueType (LUMI-289, SPEC-PROJECTS-V2 §4.2): `type` on an issue
// (`lumi: issue`, already or in the same patch) must name a type of the
// book's issue_types registry (the defaults when the book sets none); it
// is written as the type's id, so a name ("Bug") lands as `bug`. On any
// other note `type` is a free string (Obsidian books use it freely).
func checkIssueType(text string, ctx *Ctx, a *MetaPatch) *OpError {
	v, ok := a.Set["type"]
	if !ok {
		return nil
	}
	s, isStr := v.(string)
	if !isStr || strings.TrimSpace(s) == "" {
		return errf(ErrInvalidArgs, "type is a non-empty string")
	}
	lumi, _ := currentMeta(text, ctx)["lumi"].(string)
	if l, set := a.Set["lumi"].(string); set {
		lumi = l
	}
	if lumi != "issue" {
		return nil
	}
	reg, err := ctx.issueRegistry()
	if err != nil {
		return err
	}
	t, known := reg.Type(s)
	if !known {
		return errf(ErrInvalidArgs, "type %q is not one of the book's issue types", s)
	}
	a.Set["type"] = t.ID
	return nil
}

// checkIssueLinks (1.12.0, SPEC-PROJECTS §3.4): on an issue, `links` is
// written only by issue.link.add / issue.link.remove, which validate each
// URL; note.meta.set may unset it but not set it (invalid_args, reason
// issue_links_op). On any other note `links` stays a user property.
func checkIssueLinks(text string, ctx *Ctx, a *MetaPatch) *OpError {
	if _, ok := a.Set[IssueLinksKey]; !ok {
		return nil
	}
	lumi, _ := currentMeta(text, ctx)["lumi"].(string)
	if l, set := a.Set["lumi"].(string); set {
		lumi = l
	}
	if lumi != "issue" {
		return nil
	}
	return linkErr("issue_links_op", "an issue's links are written by issue.link.add / issue.link.remove")
}
