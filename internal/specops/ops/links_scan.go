package ops

// The link scanner shared by links.convert and note.move: every wikilink,
// embed and inline markdown link of a note's text, with the byte spans a
// rewrite touches. Line based like LFM (SPEC-LFM §3.7): links are on one
// line; nothing inside fenced code or code spans is a link; `\[` is text.
// Reference-style links (`[x]: dest`) and autolinks are not rewritten.

import "strings"

// LinkRef is one link in a text. Offsets are bytes.
type LinkRef struct {
	Start, End int  // the whole link source
	Wiki       bool // [[…]] / ![[…]]; false: markdown [t](dest) / ![t](dest)
	Embed      bool // a leading `!`
	// Wikilinks: Target is the text before the first `#` (trimmed), Frag
	// the text after it (HasFrag), Rest the raw text from the first `|`
	// (alias, or an embed's size/alignment) kept verbatim on rewrites.
	// TargetStart/TargetEnd span the raw target text (before `#`/`|`).
	Target                 string
	Frag                   string
	HasFrag                bool
	Alias                  string
	HasAlias               bool
	TargetStart, TargetEnd int
	// Markdown links: Label is the raw label, Dest the destination as
	// written (`<…>` included); DestStart/DestEnd span it.
	Label              string
	Dest               string
	DestStart, DestEnd int
	Angle              bool
}

// ScanLinks lists the links of text from byte offset from (the body start
// in inline-frontmatter mode).
func ScanLinks(text string, from int) []LinkRef {
	var out []LinkRef
	var fence byte
	fenceLen := 0
	for pos := from; pos < len(text); {
		end := strings.IndexByte(text[pos:], '\n')
		next := len(text)
		if end >= 0 {
			end += pos
			next = end + 1
		} else {
			end = len(text)
		}
		line := text[pos:end]
		if ch, n, ok := fenceOpen(line); ok {
			switch {
			case fence == 0:
				fence, fenceLen = ch, n
			case ch == fence && n >= fenceLen && strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line), string(ch))) == "":
				fence = 0
			}
			pos = next
			continue
		}
		if fence == 0 {
			out = scanLine(text, pos, end, out)
		}
		pos = next
	}
	return out
}

func fenceOpen(line string) (byte, int, bool) {
	i := 0
	for i < len(line) && i < 3 && line[i] == ' ' {
		i++
	}
	if i >= len(line) || (line[i] != '`' && line[i] != '~') {
		return 0, 0, false
	}
	ch := line[i]
	n := 0
	for i+n < len(line) && line[i+n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0, false
	}
	if ch == '`' && strings.IndexByte(line[i+n:], '`') >= 0 {
		return 0, 0, false
	}
	return ch, n, true
}

func scanLine(t string, start, end int, out []LinkRef) []LinkRef {
	for i := start; i < end; i++ {
		c := t[i]
		switch c {
		case '\\':
			i++ // an escaped character is text
		case '`':
			n := 0
			for i+n < end && t[i+n] == '`' {
				n++
			}
			// find the closing run of exactly n backticks
			j := i + n
			closed := -1
			for j < end {
				if t[j] != '`' {
					j++
					continue
				}
				m := 0
				for j+m < end && t[j+m] == '`' {
					m++
				}
				if m == n {
					closed = j + m
					break
				}
				j += m
			}
			if closed < 0 {
				i += n - 1
			} else {
				i = closed - 1
			}
		case '[':
			embed := i > start && t[i-1] == '!' && !(i-1 > start && t[i-2] == '\\')
			s := i
			if embed {
				s = i - 1
			}
			if i+1 < end && t[i+1] == '[' {
				if l, ok := parseWiki(t, s, i, end, embed); ok {
					out = append(out, l)
					i = l.End - 1
					continue
				}
				continue
			}
			if l, ok := parseMDLink(t, s, i, end, embed); ok {
				out = append(out, l)
				i = l.End - 1
			}
		}
	}
	return out
}

func parseWiki(t string, s, i, end int, embed bool) (LinkRef, bool) {
	inS := i + 2
	close := strings.Index(t[inS:end], "]]")
	if close < 0 {
		return LinkRef{}, false
	}
	inE := inS + close
	inner := t[inS:inE]
	if strings.Contains(inner, "[[") || strings.TrimSpace(inner) == "" {
		return LinkRef{}, false
	}
	l := LinkRef{Start: s, End: inE + 2, Wiki: true, Embed: embed}
	tp := inner
	if b := strings.IndexByte(inner, '|'); b >= 0 {
		tp = inner[:b]
		l.Alias, l.HasAlias = inner[b+1:], true
	}
	tEnd := len(tp)
	if h := strings.IndexByte(tp, '#'); h >= 0 {
		l.Frag, l.HasFrag = strings.TrimSpace(tp[h+1:]), true
		tEnd = h
	}
	raw := tp[:tEnd]
	lead := len(raw) - len(strings.TrimLeft(raw, " \t"))
	trail := len(raw) - len(strings.TrimRight(raw, " \t"))
	if lead == len(raw) {
		lead, trail = 0, 0
	}
	l.TargetStart, l.TargetEnd = inS+lead, inS+tEnd-trail
	l.Target = t[l.TargetStart:l.TargetEnd]
	if l.Target == "" && !l.HasFrag {
		return LinkRef{}, false
	}
	return l, true
}

func parseMDLink(t string, s, i, end int, embed bool) (LinkRef, bool) {
	// label: balanced brackets, escapes skipped, on this line
	depth := 0
	j := i
	for ; j < end; j++ {
		switch t[j] {
		case '\\':
			j++
			continue
		case '[':
			depth++
		case ']':
			depth--
		}
		if depth == 0 {
			break
		}
	}
	if j >= end || t[j] != ']' || j+1 >= end || t[j+1] != '(' {
		return LinkRef{}, false
	}
	label := t[i+1 : j]
	k := j + 2
	for k < end && (t[k] == ' ' || t[k] == '\t') {
		k++
	}
	ds := k
	angle := false
	if k < end && t[k] == '<' {
		angle = true
		k++
		for ; k < end; k++ {
			if t[k] == '\\' {
				k++
				continue
			}
			if t[k] == '<' {
				return LinkRef{}, false
			}
			if t[k] == '>' {
				break
			}
		}
		if k >= end {
			return LinkRef{}, false
		}
		k++
	} else {
		par := 0
		for ; k < end; k++ {
			c := t[k]
			if c == '\\' {
				k++
				continue
			}
			if c == ' ' || c == '\t' || c < 0x20 {
				break
			}
			if c == '(' {
				par++
			}
			if c == ')' {
				if par == 0 {
					break
				}
				par--
			}
		}
		if par != 0 {
			return LinkRef{}, false
		}
	}
	de := k
	// optional title
	for k < end && (t[k] == ' ' || t[k] == '\t') {
		k++
	}
	if k < end && (t[k] == '"' || t[k] == '\'' || t[k] == '(') && k > de {
		q := t[k]
		if q == '(' {
			q = ')'
		}
		k++
		for ; k < end && t[k] != q; k++ {
			if t[k] == '\\' {
				k++
			}
		}
		if k >= end {
			return LinkRef{}, false
		}
		k++
		for k < end && (t[k] == ' ' || t[k] == '\t') {
			k++
		}
	}
	if k >= end || t[k] != ')' {
		return LinkRef{}, false
	}
	if ds == de {
		return LinkRef{}, false
	}
	return LinkRef{Start: s, End: k + 1, Embed: embed, Label: label, Dest: t[ds:de], DestStart: ds, DestEnd: de, Angle: angle}, true
}

// lineCol is the 1-based line and 1-based UTF-16 column of byte offset i.
func lineCol(t string, i int) (int, int) {
	line := strings.Count(t[:i], "\n") + 1
	ls := strings.LastIndexByte(t[:i], '\n') + 1
	return line, Utf16Len(t[ls:i]) + 1
}

// mdDestParts splits a markdown destination as written into its path
// (unescaped, `<>` dropped, still percent-encoded) and its raw fragment
// (from `#`, as written).
func mdDestParts(dest string) (p, frag string, hasFrag bool) {
	d := dest
	if strings.HasPrefix(d, "<") && strings.HasSuffix(d, ">") {
		d = d[1 : len(d)-1]
	}
	if h := strings.IndexByte(d, '#'); h >= 0 {
		return d[:h], d[h+1:], true
	}
	return d, "", false
}

// isInternalDest: not empty, not a pure fragment, no scheme, not `//host`.
func isInternalDest(dest string) bool {
	p, _, _ := mdDestParts(dest)
	p = strings.TrimSpace(unescapeMD(p))
	return p != "" && !strings.HasPrefix(p, "//") && !reScheme.MatchString(p) && !strings.HasPrefix(p, "?")
}
