package ops

// Frontmatter references as book-relative paths (owner decision
// 2026-12-08, "Option A"; SPEC-PROJECTS-V2 §3.4, SPEC-OPS §7.8). lumi
// never writes a wikilink into frontmatter: a reference key holds the
// target's full book-relative path with `.md`, double-quoted. Readers
// keep accepting the legacy wikilink and markdown-link forms, a path,
// and a bare name. This file holds the pieces every writer shares: the
// stage-1 resolution of a written value, the per-value locator of inline
// frontmatter, and the rewrite of chosen values (one hunk per value).

import (
	"sort"
	"strings"
)

// refKeyKind maps each reference key to the `lumi:` kind it points at.
var refKeyKind = map[string]string{
	"projects": "project", "parent": "issue", "cycle": "cycle", "release": "release",
	"carried": "cycle", "epic": "epic", "milestone": "milestone",
}

// refKeys is the order reference keys are visited in (results, skipped
// lists): the model-2 keys, then v1's.
var refKeys = []string{"projects", "parent", "cycle", "release", "carried", "epic", "milestone"}

// refPath is the canonical written form of a reference to target: its
// full book-relative path (.md kept). The YAML writer quotes it.
func refPath(target string) string { return target }

// isPathRef: a plain value that ends in `.md` or holds a `/` is a
// book-relative path (§3.4); anything else is a name.
func isPathRef(v string) bool {
	return strings.Contains(v, "/") || strings.HasSuffix(strings.ToLower(v), ".md")
}

// ResolvePath resolves a book-relative path value EXACTLY: a missing
// `.md` is added, a leading `/` or `./` dropped, NFC compared; then
// case-insensitively when that is unique (ambiguous otherwise).
func (ix *LinkIndex) ResolvePath(raw string) (p string, ambiguous, ok bool) {
	t := strings.TrimSpace(raw)
	t = strings.TrimPrefix(t, "./")
	t = strings.TrimLeft(t, "/")
	if t == "" {
		return "", false, false
	}
	if !strings.HasSuffix(strings.ToLower(t), ".md") {
		t += ".md"
	}
	k := NFDKey(JoinLinkPath("", t))
	if p, ok := ix.exact[k]; ok {
		return p, false, true
	}
	lw := strings.ToLower(k)
	var hit string
	n := 0
	for _, e := range ix.all {
		if e.lower == lw && e.path != hit {
			hit = e.path
			n++
		}
	}
	switch n {
	case 0:
		return "", false, false
	case 1:
		return hit, false, true
	}
	return "", true, true
}

// refStage1 is stage 1 of the §3.4 chain over ix: a markdown link
// (exact, relative to from), a wikilink (shortest path) or a path
// (exact). ok is false for a bare name or a link that misses.
func refStage1(ix *LinkIndex, from, raw string) (p string, ambiguous, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false, false
	}
	if m := reRefMD.FindStringSubmatch(raw); m != nil {
		p, ok := ix.ResolveMarkdown(from, m[2])
		return p, false, ok
	}
	if m := reRefWiki.FindStringSubmatch(raw); m != nil {
		return ix.Resolve(from, m[1], nil)
	}
	if isPathRef(raw) {
		return ix.ResolvePath(raw)
	}
	return "", false, false
}

// refValues are the written values of a reference key: a list's items
// (list true) or the one scalar.
func refValues(v any) (vals []string, list bool) {
	switch x := v.(type) {
	case string:
		if strings.TrimSpace(x) == "" {
			return nil, false
		}
		return []string{strings.TrimSpace(x)}, false
	case []any:
		out := make([]string, len(x))
		for i, e := range x {
			s, _ := e.(string)
			out[i] = strings.TrimSpace(s)
		}
		return out, true
	case []string:
		out := make([]string, len(x))
		for i, e := range x {
			out[i] = strings.TrimSpace(e)
		}
		return out, true
	}
	return nil, false
}

// refChange rewrites one value of a reference key: item idx of a list
// (idx -1 = the scalar) becomes the canonical path to.
type refChange struct {
	key  string
	idx  int
	from string
	to   string
}

// fmValueSpans locates the value tokens of key in t's frontmatter: the
// scalar after `key:` or each item of a block list. ok is false when the
// key is absent or holds another shape (a flow list, a nested block).
func fmValueSpans(t, key string) (spans [][2]int, list, ok bool) {
	b := findFrontmatter(t)
	if !b.ok {
		return nil, false, false
	}
	for _, k := range fmKeys(t, b) {
		if k.key != key {
			continue
		}
		ls := splitLinesK(t[:k.end])
		var lines []kline
		for _, l := range ls {
			if l.start >= k.start {
				lines = append(lines, l)
			}
		}
		if len(lines) == 0 {
			return nil, false, false
		}
		first := lines[0]
		c := strings.Index(first.s, ":")
		if m := reTopKey.FindStringSubmatch(first.s); m != nil {
			c = len(m[1])
		}
		if c < 0 {
			return nil, false, false
		}
		rest := first.s[c+1:]
		if strings.TrimSpace(rest) != "" {
			if strings.HasPrefix(strings.TrimSpace(rest), "[") || strings.HasPrefix(strings.TrimSpace(rest), "{") {
				return nil, false, false
			}
			s, e, tok := yamlToken(first.s, c+1)
			if !tok {
				return nil, false, false
			}
			return [][2]int{{first.start + s, first.start + e}}, false, true
		}
		base := -1
		for _, l := range lines[1:] {
			s := strings.TrimSpace(l.s)
			if s == "" {
				continue
			}
			ind := yamlIndent(l.s)
			if base < 0 {
				base = ind
			}
			if ind != base || !(strings.HasPrefix(s, "- ") || s == "-") {
				return nil, false, false
			}
			d := strings.Index(l.s, "-")
			st, en, tok := yamlToken(l.s, d+1)
			if !tok {
				return nil, false, false
			}
			spans = append(spans, [2]int{l.start + st, l.start + en})
		}
		return spans, true, true
	}
	return nil, false, false
}

// yamlToken is the [start,end) of the scalar token of line from i:
// a double- or single-quoted string, else the plain text up to a ` #`
// comment, trailing blanks trimmed.
func yamlToken(line string, i int) (int, int, bool) {
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= len(line) {
		return 0, 0, false
	}
	switch line[i] {
	case '"':
		for j := i + 1; j < len(line); j++ {
			if line[j] == '\\' {
				j++
				continue
			}
			if line[j] == '"' {
				return i, j + 1, true
			}
		}
		return 0, 0, false
	case '\'':
		for j := i + 1; j < len(line); j++ {
			if line[j] == '\'' {
				if j+1 < len(line) && line[j+1] == '\'' {
					j++
					continue
				}
				return i, j + 1, true
			}
		}
		return 0, 0, false
	}
	e := len(line)
	if k := strings.Index(line[i:], " #"); k >= 0 {
		e = i + k
	}
	for e > i && (line[e-1] == ' ' || line[e-1] == '\t') {
		e--
	}
	return i, e, e > i
}

// planRefChanges lowers value rewrites of one note: inline, one minimal
// hunk per value (the token only; a shape the locator does not know is
// rewritten as its whole key); external, a meta patch of the changed
// keys with their full new values.
func planRefChanges(text string, inline bool, meta map[string]any, chs []refChange) ([]Edit, *MetaPatch) {
	if len(chs) == 0 {
		return nil, nil
	}
	byKey := map[string][]refChange{}
	var keys []string
	for _, c := range chs {
		if _, ok := byKey[c.key]; !ok {
			keys = append(keys, c.key)
		}
		byKey[c.key] = append(byKey[c.key], c)
	}
	newValue := func(k string) any {
		vals, list := refValues(meta[k])
		if !list {
			return byKey[k][0].to
		}
		out := make([]any, len(vals))
		if src, ok := meta[k].([]any); ok {
			copy(out, src)
		} else {
			for i, v := range vals {
				out[i] = v
			}
		}
		for _, c := range byKey[k] {
			if c.idx >= 0 && c.idx < len(out) {
				out[c.idx] = c.to
			}
		}
		return out
	}
	if !inline {
		p := &MetaPatch{Set: map[string]any{}}
		for _, k := range keys {
			p.Set[k] = newValue(k)
		}
		return nil, p
	}
	var edits []Edit
	whole := MetaPatch{Set: map[string]any{}}
	for _, k := range keys {
		spans, list, ok := fmValueSpans(text, k)
		vals, mlist := refValues(meta[k])
		if !ok || list != mlist || len(spans) != len(vals) {
			whole.Set[k] = newValue(k)
			continue
		}
		for _, c := range byKey[k] {
			i := c.idx
			if !list {
				i = 0
			}
			if i < 0 || i >= len(spans) {
				continue
			}
			sp := spans[i]
			if e, ok := DiffRange(text[sp[0]:sp[1]], yamlString(c.to), sp[0]); ok {
				edits = append(edits, e)
			}
		}
	}
	if len(whole.Set) > 0 {
		edits = append(edits, planMetaInline(text, whole)...)
	}
	sort.SliceStable(edits, func(i, j int) bool { return edits[i].From < edits[j].From })
	return edits, nil
}

// refValueLine is the 1-based line of value idx of key in inline text (0
// when it cannot be located).
func refValueLine(text, key string, idx int) int {
	spans, list, ok := fmValueSpans(text, key)
	if !ok {
		return 0
	}
	if !list {
		idx = 0
	}
	if idx < 0 || idx >= len(spans) {
		return 0
	}
	line, _ := lineCol(text, spans[idx][0])
	return line
}

// kindPaths are the `lumi: <kind>` notes of the book (templates excluded,
// as loadBook does), sorted.
func kindPaths(in *MultiIn, ctx *Ctx, kind string) []string {
	var out []string
	tf := ctx.templatesFolder()
	for p, n := range in.Notes {
		if !strings.HasSuffix(p, ".md") || p == tf || strings.HasPrefix(p, tf+"/") {
			continue
		}
		if k, _ := noteMeta(n, ctx)["lumi"].(string); k == kind {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// moveRefRewrites keeps the frontmatter references of one note pointing
// where they pointed across a move (SPEC-OPS §7.8): a value that
// resolved at stage 1 to the moved note (or, in the moved note itself,
// to anything) and would not resolve to the same note after becomes the
// canonical new path. oldIx/newIx give the kind-scoped indexes before and
// after the move.
func moveRefRewrites(meta map[string]any, oldPath, newPath, moved string, mapPath func(string) string,
	oldIx, newIx func(kind string) *LinkIndex) []refChange {
	var out []refChange
	for _, k := range refKeys {
		vals, list := refValues(meta[k])
		if len(vals) == 0 {
			continue
		}
		kind := refKeyKind[k]
		for i, raw := range vals {
			if raw == "" {
				continue
			}
			before, amb, ok := refStage1(oldIx(kind), oldPath, raw)
			if !ok || amb || (oldPath != moved && before != moved) {
				continue
			}
			want := mapPath(before)
			if after, amb2, ok2 := refStage1(newIx(kind), newPath, raw); ok2 && !amb2 && after == want {
				continue
			}
			idx := i
			if !list {
				idx = -1
			}
			out = append(out, refChange{key: k, idx: idx, from: raw, to: refPath(want)})
		}
	}
	return out
}

// putRef writes reference key field of the note at from as the canonical
// path to target, unless its current value already resolves there (a
// legacy form naming the same note is left as written; the migration
// converts it).
func (b *book) putRef(pt *patch, kind, from, field, target string) {
	if cur, ok := pt.cur[field].(string); ok && b.sameRef(kind, from, cur, target) {
		pt.put(field, cur)
		return
	}
	pt.put(field, refPath(target))
}

// refSkip is a reference value links.convert {part: frontmatter} leaves
// as written.
type refSkip struct {
	Note   string `json:"note"`
	Line   int    `json:"line,omitempty"`
	Key    string `json:"key"`
	Text   string `json:"text"`
	Reason string `json:"reason"`
}

// refConv is one planned rewrite, listed by a dry run.
type refConv struct {
	Note string `json:"note"`
	Key  string `json:"key"`
	From string `json:"from"`
	To   string `json:"to"`
}

// planRefConvert is links.convert {part: frontmatter} (SPEC-OPS §7.8, the
// reference migration of SPEC-PROJECTS-V2 §3.4): every reference value
// that resolves to exactly one note by the kind-scoped chain and is not
// already the canonical path becomes that path; broken and ambiguous
// values are reported. Bodies are never touched.
func planRefConvert(in *MultiIn, scope, note string, dryRun bool, ctx *Ctx) ([]rawStep, any, *OpError) {
	var notes []string
	switch scope {
	case "note":
		if note == "" {
			return nil, nil, errf(ErrInvalidArgs, "scope note needs note")
		}
		if _, ok := in.Notes[note]; !ok {
			return nil, nil, errf(ErrNotFound, "note %q not found", note)
		}
		if !isMarkdownNote(note) {
			return nil, nil, errf(ErrWrongKind, "%s is not a markdown note", note)
		}
		notes = []string{note}
	case "book":
		if note != "" {
			return nil, nil, errf(ErrInvalidArgs, "scope book takes no note")
		}
		for p := range in.Notes {
			if isMarkdownNote(p) {
				notes = append(notes, p)
			}
		}
		sort.Strings(notes)
	default:
		return nil, nil, errf(ErrInvalidArgs, "scope must be note or book")
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	keys := refKeys
	if ctx.model2() {
		keys = refKeys[:5] // epic and milestone are v1's (model 1) keys
	}
	var steps []rawStep
	converted, changed := 0, 0
	skipped := []refSkip{}
	changes := []refConv{}
	for _, np := range notes {
		n := in.Notes[np]
		meta := noteMeta(n, ctx)
		var chs []refChange
		for _, k := range keys {
			vals, list := refValues(meta[k])
			for i, raw := range vals {
				if raw == "" {
					continue
				}
				idx := i
				if !list {
					idx = -1
				}
				res := b.resolve(refKeyKind[k], np, raw)
				if res.Path == "" {
					reason := "missing"
					if res.State == RefAmbiguous {
						reason = "ambiguous"
					}
					sk := refSkip{Note: np, Key: k, Text: raw, Reason: reason}
					if ctx.inline() {
						sk.Line = refValueLine(n.Text, k, idx)
					}
					skipped = append(skipped, sk)
					continue
				}
				if to := refPath(res.Path); raw != to {
					chs = append(chs, refChange{key: k, idx: idx, from: raw, to: to})
					changes = append(changes, refConv{Note: np, Key: k, From: raw, To: to})
				}
			}
		}
		if len(chs) == 0 {
			continue
		}
		es, mp := planRefChanges(n.Text, ctx.inline(), meta, chs)
		st := rawStep{note: np, text: n.Text, edits: es, meta: mp}
		if mp != nil {
			st.cur = meta
		}
		steps = append(steps, st)
		converted += len(chs)
		changed++
	}
	res := map[string]any{"converted": converted, "skipped": skipped, "notes_changed": changed}
	if dryRun {
		res["changes"] = changes
	}
	return steps, res, nil
}
