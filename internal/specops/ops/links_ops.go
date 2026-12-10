package ops

// links.convert and note.move (SPEC-OPS §7.8; the links contract of
// 2026-12-02). Both are multi-note planners over the book: MultiIn.Notes
// holds the texts they may rewrite (every markdown note and canvas the
// executor hands over), MultiIn.Paths every file of the book (notes and
// attachments) for resolution. Every rewrite is one minimal hunk per link.

import (
	"encoding/json"
	"path"
	"sort"
	"strings"
)

// linkFiles is every file of the book: Paths plus the notes handed over,
// in a stable order.
func linkFiles(in *MultiIn) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range in.Paths {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	var extra []string
	for p := range in.Notes {
		if !seen[p] {
			seen[p] = true
			extra = append(extra, p)
		}
	}
	sort.Strings(extra)
	return append(out, extra...)
}

// bodyStart is where links start in a note's text: after the frontmatter
// in inline mode, 0 in external mode (the text is the body).
func bodyStart(text string, ctx *Ctx) int {
	if !ctx.inline() {
		return 0
	}
	if b := findFrontmatter(text); b.ok {
		return b.end
	}
	return 0
}

// noteTitle is a note's title for a link label: frontmatter `title`, else
// the file stem.
func noteTitle(in *MultiIn, p string, ctx *Ctx) string {
	if n, ok := in.Notes[p]; ok {
		meta := n.Meta
		if ctx.inline() {
			meta = ReadFrontmatter(n.Text)
		}
		if t, ok := meta["title"].(string); ok && strings.TrimSpace(t) != "" {
			return oneLine(t)
		}
	}
	return linkStem(p)
}

func isMarkdownNote(p string) bool { return strings.HasSuffix(strings.ToLower(p), ".md") }

// diffEdit is the trimmed single hunk turning text[from:to] into repl.
func diffEdit(text string, from, to int, repl string) (Edit, bool) {
	return DiffRange(text[from:to], repl, from)
}

// ---- links.convert ---------------------------------------------------------------

type linkTarget struct {
	Line *int    `json:"line"`
	Col  *int    `json:"col"`
	Text *string `json:"text"`
}

type skippedLink struct {
	Note   string `json:"note"`
	Line   int    `json:"line"`
	Text   string `json:"text"`
	Reason string `json:"reason"`
}

func planLinksConvert(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		To            string       `json:"to"`
		Scope         string       `json:"scope"`
		Note          string       `json:"note"`
		Targets       []linkTarget `json:"targets"`
		IncludeEmbeds bool         `json:"include_embeds"`
		Part          string       `json:"part"`
		DryRun        bool         `json:"dry_run"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	switch a.Part {
	case "", "body":
	case "frontmatter":
		if a.To != "" && a.To != LinkStyleMarkdown {
			return nil, nil, errf(ErrInvalidArgs, "part frontmatter converts to markdown only: lumi never writes a wikilink into frontmatter")
		}
		if a.Targets != nil || a.IncludeEmbeds {
			return nil, nil, errf(ErrInvalidArgs, "part frontmatter takes no targets or include_embeds")
		}
		return planRefConvert(in, a.Scope, a.Note, a.DryRun, ctx)
	default:
		return nil, nil, errf(ErrInvalidArgs, "part must be body or frontmatter")
	}
	if a.To == "" {
		a.To = LinkStyleMarkdown
	}
	if a.To != LinkStyleMarkdown && a.To != LinkStyleWiki {
		return nil, nil, errf(ErrInvalidArgs, "to must be markdown or wiki")
	}
	var notes []string
	switch a.Scope {
	case "note":
		if a.Note == "" {
			return nil, nil, errf(ErrInvalidArgs, "scope note needs note")
		}
		if _, ok := in.Notes[a.Note]; !ok {
			return nil, nil, errf(ErrNotFound, "note %q not found", a.Note)
		}
		notes = []string{a.Note}
	case "book":
		if a.Note != "" {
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
	for _, tg := range a.Targets {
		if tg.Text == nil && (tg.Line == nil || tg.Col == nil) {
			return nil, nil, errf(ErrInvalidArgs, "a target is {line, col} or {text}")
		}
	}
	ix := NewLinkIndex(linkFiles(in))
	var steps []rawStep
	converted, changed := 0, 0
	skipped := []skippedLink{}
	for _, np := range notes {
		n := in.Notes[np]
		if !isMarkdownNote(np) {
			return nil, nil, errf(ErrWrongKind, "%s is not a markdown note", np)
		}
		text := n.Text
		var es []Edit
		for _, l := range ScanLinks(text, bodyStart(text, ctx)) {
			if len(a.Targets) > 0 && !targetMatches(text, l, a.Targets) {
				continue
			}
			src := text[l.Start:l.End]
			skip := func(reason string) {
				line, _ := lineCol(text, l.Start)
				skipped = append(skipped, skippedLink{Note: np, Line: line, Text: src, Reason: reason})
			}
			if a.To == LinkStyleMarkdown {
				if !l.Wiki || l.Target == "" {
					continue // markdown already, or a link to the note itself
				}
				if l.Embed && !a.IncludeEmbeds {
					continue
				}
				tp, amb, ok := ix.Resolve(np, l.Target, nil)
				if !ok {
					skip("missing")
					continue
				}
				if amb {
					skip("ambiguous")
					continue
				}
				if l.Embed {
					full, ok := ix.FullWikiTarget(np, tp)
					if !ok {
						skip("unsupported")
						continue
					}
					if e, ok := diffEdit(text, l.TargetStart, l.TargetEnd, full); ok {
						es = append(es, e)
						converted++
					}
					continue
				}
				label := strings.TrimSpace(l.Alias)
				if label == "" && l.HasFrag {
					label = l.Frag
					if strings.HasPrefix(label, "^") {
						label = ""
					} else if h := strings.LastIndexByte(label, '#'); h >= 0 {
						label = strings.TrimSpace(label[h+1:])
					}
				}
				if label == "" {
					label = noteTitle(in, tp, ctx)
				}
				repl := MarkdownLink(np, tp, label, l.Frag, l.HasFrag)
				if e, ok := diffEdit(text, l.Start, l.End, repl); ok {
					es = append(es, e)
					converted++
				}
				continue
			}
			// to wiki: internal markdown links (not images)
			if l.Wiki || l.Embed || !isInternalDest(l.Dest) {
				continue
			}
			tp, ok := ix.ResolveMarkdown(np, l.Dest)
			if !ok {
				skip("missing")
				continue
			}
			_, rawFrag, hasFrag := mdDestParts(l.Dest)
			frag := unescapeMD(rawFrag)
			if d, ch := decodePercent(frag); ch {
				frag = d
			}
			label := unescapeMD(l.Label)
			repl, ok := ix.WikiLink(np, tp, label, frag, hasFrag)
			if !ok || (hasFrag && !wikiSafeFrag(frag)) {
				skip("unsupported")
				continue
			}
			if e, ok := diffEdit(text, l.Start, l.End, repl); ok {
				es = append(es, e)
				converted++
			}
		}
		if len(es) > 0 {
			changed++
			steps = append(steps, rawStep{note: np, text: text, edits: es})
		}
	}
	return steps, map[string]any{"converted": converted, "skipped": skipped, "notes_changed": changed}, nil
}

func wikiSafeFrag(f string) bool { return !strings.ContainsAny(f, "|[]\r\n") }

func targetMatches(text string, l LinkRef, ts []linkTarget) bool {
	src := text[l.Start:l.End]
	line, col := lineCol(text, l.Start)
	endCol := col + Utf16Len(src)
	for _, t := range ts {
		if t.Text != nil && *t.Text == src {
			return true
		}
		if t.Line != nil && t.Col != nil && *t.Line == line && *t.Col >= col && *t.Col < endCol {
			return true
		}
	}
	return false
}

// ---- note.move -------------------------------------------------------------------

type rewriteCount struct {
	Note  string `json:"note"`
	Count int    `json:"count"`
}

func planNoteMove(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Path string `json:"path"`
		To   string `json:"to"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	from, err := cleanPath(a.Path, "")
	if err != nil {
		return nil, nil, err
	}
	_, ok := in.Notes[from]
	if !ok && path.Ext(from) == "" {
		from += ".md"
		_, ok = in.Notes[from]
	}
	if !ok {
		return nil, nil, errf(ErrNotFound, "note %q not found", a.Path)
	}
	ext := path.Ext(from)
	to := strings.TrimSpace(a.To)
	if strings.HasSuffix(to, "/") {
		to += path.Base(from)
	}
	to, err = cleanPath(to, "")
	if err != nil {
		return nil, nil, err
	}
	switch te := strings.ToLower(path.Ext(to)); {
	case te == strings.ToLower(ext):
	case te == ".md" || te == ".canvas":
		return nil, nil, errf(ErrInvalidArgs, "a move cannot change the note kind (keep %s)", ext)
	default:
		to += ext
	}
	if to == from {
		return nil, nil, errf(ErrInvalidArgs, "the note is already at %s", to)
	}
	if in.exists(to) {
		return nil, nil, errf(ErrConflict, "%s exists", to)
	}
	files := linkFiles(in)
	oldIx := NewLinkIndex(files)
	moved := make([]string, len(files))
	for i, p := range files {
		if p == from {
			moved[i] = to
		} else {
			moved[i] = p
		}
	}
	newIx := NewLinkIndex(moved)
	mapPath := func(p string) string {
		if p == from {
			return to
		}
		return p
	}

	var notes []string
	for p := range in.Notes {
		notes = append(notes, p)
	}
	sort.Slice(notes, func(i, j int) bool {
		// the moved note first, then the others by path
		if (notes[i] == from) != (notes[j] == from) {
			return notes[i] == from
		}
		return notes[i] < notes[j]
	})
	// frontmatter reference keys, kind-scoped (SPEC-PROJECTS-V2 §3.4)
	oldKind, newKind := map[string]*LinkIndex{}, map[string]*LinkIndex{}
	kindIx := func(kind string, after bool) *LinkIndex {
		cache := oldKind
		if after {
			cache = newKind
		}
		if ix, ok := cache[kind]; ok {
			return ix
		}
		ps := kindPaths(in, ctx, kind)
		if after {
			for i := range ps {
				ps[i] = mapPath(ps[i])
			}
		}
		ix := NewLinkIndex(ps)
		cache[kind] = ix
		return ix
	}
	oldKindIx := func(k string) *LinkIndex { return kindIx(k, false) }
	newKindIx := func(k string) *LinkIndex { return kindIx(k, true) }

	var steps []rawStep
	rewritten := []rewriteCount{}
	for _, np := range notes {
		n := in.Notes[np]
		var es []Edit
		var mp *MetaPatch
		var cur map[string]any
		refs := 0
		if strings.HasSuffix(strings.ToLower(np), ".canvas") {
			es = canvasFileRewrites(n.Text, from, to)
		} else if isMarkdownNote(np) {
			es = moveRewrites(n.Text, bodyStart(n.Text, ctx), np, mapPath(np), from, oldIx, newIx, mapPath)
			cur = noteMeta(n, ctx)
			if chs := moveRefRewrites(cur, np, mapPath(np), from, mapPath, oldKindIx, newKindIx); len(chs) > 0 {
				fe, p := planRefChanges(n.Text, ctx.inline(), cur, chs)
				es = append(fe, es...)
				mp, refs = p, len(chs)
			}
		}
		if mp == nil {
			cur = nil
		}
		if np == from {
			steps = append(steps, rawStep{note: from, moveTo: to, kind: kindOfPath(from, n.Text), text: n.Text, edits: es, meta: mp, cur: cur})
		} else if len(es) > 0 || mp != nil {
			steps = append(steps, rawStep{note: np, text: n.Text, edits: es, meta: mp, cur: cur})
		}
		c := len(es) // inline: frontmatter values are hunks too
		if mp != nil {
			c += refs // external: one meta value each
		}
		if c > 0 {
			rewritten = append(rewritten, rewriteCount{Note: mapPath(np), Count: c})
		}
	}
	return steps, map[string]any{"from": from, "to": to, "rewritten": rewritten}, nil
}

// moveRewrites keeps every link of one note pointing where it pointed
// before the move: markdown links into or out of the moved note get a
// recomputed relative path (label, fragment and title kept); wikilinks
// and embeds that would now resolve elsewhere get the shortest
// unambiguous path (embeds: the full path), fragment and alias kept.
func moveRewrites(text string, start int, oldPath, newPath, moved string, oldIx, newIx *LinkIndex, mapPath func(string) string) []Edit {
	var es []Edit
	for _, l := range ScanLinks(text, start) {
		if l.Wiki {
			if l.Target == "" {
				continue
			}
			exts := []string(nil)
			before, _, ok := oldIx.Resolve(oldPath, l.Target, exts)
			if !ok {
				continue
			}
			want := mapPath(before)
			if after, _, ok := newIx.Resolve(newPath, l.Target, exts); ok && after == want {
				continue
			}
			var t string
			if l.Embed {
				t, ok = newIx.FullWikiTarget(newPath, want)
			} else {
				t, ok = newIx.ShortestWikiTarget(newPath, want)
			}
			if !ok {
				continue
			}
			if e, ok := diffEdit(text, l.TargetStart, l.TargetEnd, t); ok {
				es = append(es, e)
			}
			continue
		}
		if !isInternalDest(l.Dest) {
			continue
		}
		before, ok := oldIx.ResolveMarkdown(oldPath, l.Dest)
		if !ok || (oldPath != moved && before != moved) {
			continue
		}
		want := mapPath(before)
		p, rawFrag, hasFrag := mdDestParts(l.Dest)
		var np string
		if strings.HasPrefix(strings.TrimSpace(unescapeMD(p)), "/") {
			np = "/" + want
		} else {
			np = RelLinkPath(newPath, want)
		}
		_, encoded := decodePercent(unescapeMD(p))
		var d string
		switch {
		case l.Angle:
			d = np
			if hasFrag {
				d += "#" + rawFrag
			}
			d = "<" + strings.NewReplacer(`\`, `\\`, "<", `\<`, ">", `\>`).Replace(d) + ">"
		case encoded:
			d = encodeDestPath(np)
			if hasFrag {
				d += "#" + rawFrag
			}
		default:
			d = np
			if hasFrag {
				d += "#" + rawFrag
			}
			d = wrapDest(d)
		}
		if e, ok := diffEdit(text, l.DestStart, l.DestEnd, d); ok {
			es = append(es, e)
		}
	}
	return es
}

// encodeDestPath percent-encodes a path like encodeURI plus what a bare
// destination cannot hold (spaces, parentheses, `%`, `<`, `>`, `#`, `?`,
// controls, non-ASCII), for links that were written encoded
// (`Texto%20e%20cita%C3%A7%C3%B5es.md`).
func encodeDestPath(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c <= 0x20 || c >= 0x7f || strings.IndexByte("()%<>#?\\", c) >= 0 {
			b.WriteString("%")
			b.WriteByte("0123456789ABCDEF"[c>>4])
			b.WriteByte("0123456789ABCDEF"[c&15])
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// canvasFileRewrites points a canvas's file nodes at the moved note: each
// `"file": "<from>"` string becomes `"<to>"` (JSON Canvas paths are
// book-root relative).
func canvasFileRewrites(text, from, to string) []Edit {
	var es []Edit
	for i := 0; ; {
		k := strings.Index(text[i:], `"file"`)
		if k < 0 {
			break
		}
		j := i + k + len(`"file"`)
		for j < len(text) && (text[j] == ' ' || text[j] == '\t' || text[j] == '\r' || text[j] == '\n') {
			j++
		}
		if j >= len(text) || text[j] != ':' {
			i = i + k + 1
			continue
		}
		j++
		for j < len(text) && (text[j] == ' ' || text[j] == '\t' || text[j] == '\r' || text[j] == '\n') {
			j++
		}
		if j >= len(text) || text[j] != '"' {
			i = j
			continue
		}
		e := j + 1
		for e < len(text) && text[e] != '"' {
			if text[e] == '\\' {
				e++
			}
			e++
		}
		if e >= len(text) {
			break
		}
		var s string
		if json.Unmarshal([]byte(text[j:e+1]), &s) == nil && s == from {
			if ed, ok := diffEdit(text, j, e+1, jsQuote(to)); ok {
				es = append(es, ed)
			}
		}
		i = e + 1
	}
	return es
}
