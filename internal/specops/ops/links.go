package ops

// Link resolution and link generation (SPEC-LFM §3.7, §3.16; the links
// contract of 2026-12-02). One resolver for every Go consumer (the
// planners here, the server executor, the TUI and the CLI), held to the
// shared vectors in ../../vectors/links (README there is the algorithm).
//
// Two families of links live in note text:
//   - wikilinks `[[x]]`, `[[x#H]]`, `[[x#^id]]`, `[[x|alias]]` and embeds
//     `![[x…]]`, resolved by Obsidian's "shortest path" rule (Resolve);
//   - markdown links `[t](rel/path.md#frag)`, which are EXACT: relative to
//     the linking note's folder, a leading `/` meaning the book root
//     (ResolveMarkdown). Never searched elsewhere.
//
// lumi writes markdown links by default (`link_style: markdown`) and the
// shortest unambiguous wikilink in wiki mode; transclusions are always
// `![[<full path>#frag]]`.

import (
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// DefaultLinkExts are the extensions tried when a note link names no
// extension (`[[nota]]` → `nota.md`, then `nota.canvas`).
var DefaultLinkExts = []string{".md", ".canvas"}

// Link styles (ctx.link_style, the clients' `link_format` setting).
const (
	LinkStyleMarkdown = "markdown"
	LinkStyleWiki     = "wiki"
)

// ---- NFD comparison key ------------------------------------------------------

var nfdMap map[rune]string

func init() {
	nfdMap = make(map[rune]string, 2100)
	for rec := range strings.SplitSeq(nfdData, "\x00") {
		if rec == "" {
			continue
		}
		r, n := utf8.DecodeRuneInString(rec)
		nfdMap[r] = rec[n:]
	}
}

func ccc(r rune) int32 {
	if r < 0x300 {
		return 0
	}
	i := sort.Search(len(cccRanges), func(i int) bool { return cccRanges[i][1] >= r })
	if i < len(cccRanges) && cccRanges[i][0] <= r {
		return cccRanges[i][2]
	}
	return 0
}

// NFDKey is the canonical decomposition of s (NFD): two strings are
// canonically equivalent (equal under NFC) exactly when their keys are
// equal. macOS file systems hand out NFD names; typed text is NFC.
func NFDKey(s string) string {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return s
	}
	out := make([]rune, 0, len(s))
	for _, r := range s {
		switch {
		case r >= 0xAC00 && r <= 0xD7A3: // Hangul syllables
			si := r - 0xAC00
			out = append(out, 0x1100+si/588, 0x1161+(si%588)/28)
			if t := si % 28; t != 0 {
				out = append(out, 0x11A7+t)
			}
		default:
			if d, ok := nfdMap[r]; ok {
				out = append(out, []rune(d)...)
			} else {
				out = append(out, r)
			}
		}
	}
	// Canonical ordering: stable sort of each run of non-starters by class.
	for i := 0; i < len(out); {
		if ccc(out[i]) == 0 {
			i++
			continue
		}
		j := i
		for j < len(out) && ccc(out[j]) != 0 {
			j++
		}
		run := out[i:j]
		sort.SliceStable(run, func(a, b int) bool { return ccc(run[a]) < ccc(run[b]) })
		i = j
	}
	return string(out)
}

// ---- paths -------------------------------------------------------------------

// JoinLinkPath joins rel onto dir: `.` dropped, `..` pops (clamped at the
// root), `\` is `/`, empty segments dropped.
func JoinLinkPath(dir, rel string) string {
	var parts []string
	if dir != "" {
		for _, s := range strings.Split(dir, "/") {
			if s != "" {
				parts = append(parts, s)
			}
		}
	}
	for _, seg := range strings.Split(strings.ReplaceAll(rel, `\`, "/"), "/") {
		switch seg {
		case "", ".":
		case "..":
			if len(parts) > 0 {
				parts = parts[:len(parts)-1]
			}
		default:
			parts = append(parts, seg)
		}
	}
	return strings.Join(parts, "/")
}

func dirOf(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i]
	}
	return ""
}

var (
	reScheme  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
	reHasExt  = regexp.MustCompile(`\.[A-Za-z0-9]{1,8}$`)
	reEscape  = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	reExplRel = regexp.MustCompile(`^\.\.?(/|$)|(^|/)\.\.(/|$)`)
	reCtl     = regexp.MustCompile(`[\x00-\x1f\x7f]`)
)

// LinkTargetPath is the target as written, cleaned: trimmed, `<…>`
// dropped, the alias (`|…`) and then the fragment (`#…`) cut. The cut
// happens before decoding, so an encoded `%23` stays in the name.
func LinkTargetPath(raw string) string {
	t := strings.TrimSpace(raw)
	t = strings.TrimPrefix(t, "<")
	t = strings.TrimSuffix(t, ">")
	if i := strings.IndexByte(t, '|'); i >= 0 {
		t = t[:i]
	}
	if i := strings.IndexByte(t, '#'); i >= 0 {
		t = t[:i]
	}
	return strings.TrimSpace(t)
}

// decodePercent decodes %XX escapes once (invalid UTF-8 results are
// refused: the text is then used as written).
func decodePercent(s string) (string, bool) {
	if !reEscape.MatchString(s) {
		return s, false
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
			continue
		}
		if s[i] == '%' {
			// decodeURIComponent throws on a stray %: keep the text as is.
			return s, false
		}
		b.WriteByte(s[i])
	}
	out := b.String()
	if !utf8.ValidString(out) {
		return s, false
	}
	return out, out != s
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// ---- the index ---------------------------------------------------------------

type linkEntry struct {
	path, key, lower string
}

// LinkIndex is the book's file list prepared for resolution. Build it once
// per plan: resolution is then a few map lookups per link.
type LinkIndex struct {
	exact, lower map[string]string
	all          []linkEntry
	byBase       map[string][]int // lowercased key of the last segment → entries
}

// NewLinkIndex indexes book-relative paths (notes and attachments). The
// first of two paths with the same key wins, in the order given.
func NewLinkIndex(paths []string) *LinkIndex {
	ix := &LinkIndex{exact: map[string]string{}, lower: map[string]string{}, byBase: map[string][]int{}}
	for _, p := range paths {
		k := NFDKey(JoinLinkPath("", p))
		if k == "" {
			continue
		}
		lw := strings.ToLower(k)
		if _, ok := ix.exact[k]; !ok {
			ix.exact[k] = p
		}
		if _, ok := ix.lower[lw]; !ok {
			ix.lower[lw] = p
		}
		ix.all = append(ix.all, linkEntry{path: p, key: k, lower: lw})
		base := lw[strings.LastIndexByte(lw, '/')+1:]
		ix.byBase[base] = append(ix.byBase[base], len(ix.all)-1)
	}
	return ix
}

// Has reports whether p is a file of the index (exact key).
func (ix *LinkIndex) Has(p string) bool {
	_, ok := ix.exact[NFDKey(JoinLinkPath("", p))]
	return ok
}

// Resolve resolves a wikilink / embed target written in the file at from
// (fragment and alias may still be attached). exts are the extensions
// tried when the target has none (nil = DefaultLinkExts; attachments use
// an empty, non-nil slice). ambiguous is true when the target matched
// several files at the winning suffix stage (the pick is deterministic).
func (ix *LinkIndex) Resolve(from, target string, exts []string) (p string, ambiguous, ok bool) {
	raw := LinkTargetPath(target)
	dec, changed := decodePercent(raw)
	if p, amb, ok := ix.resolveOne(from, dec, exts, false); ok {
		return p, amb, true
	}
	if changed {
		return ix.resolveOne(from, raw, exts, false)
	}
	return "", false, false
}

// ResolveMarkdown resolves a markdown link destination (`rel/x.md#frag`,
// `<a b.md>`, `/root.md`) EXACTLY: relative to from's folder, or the book
// root for a leading `/`. External destinations and pure fragments give
// ok=false.
func (ix *LinkIndex) ResolveMarkdown(from, dest string) (string, bool) {
	t := strings.TrimSpace(dest)
	if strings.HasPrefix(t, "<") && strings.HasSuffix(t, ">") {
		t = t[1 : len(t)-1]
	}
	t = unescapeMD(t)
	if i := strings.IndexAny(t, "#?"); i >= 0 {
		t = t[:i]
	}
	if t == "" {
		return "", false
	}
	dec, changed := decodePercent(t)
	if p, _, ok := ix.resolveOne(from, dec, nil, true); ok {
		return p, true
	}
	if changed {
		p, _, ok := ix.resolveOne(from, t, nil, true)
		return p, ok
	}
	return "", false
}

func (ix *LinkIndex) resolveOne(from, t string, exts []string, exact bool) (string, bool, bool) {
	if t == "" || strings.HasPrefix(t, "//") || reScheme.MatchString(t) || reCtl.MatchString(t) {
		return "", false, false
	}
	if exts == nil {
		exts = DefaultLinkExts
	}
	rooted := strings.HasPrefix(t, "/")
	explicit := exact || reExplRel.MatchString(t)
	last := t[strings.LastIndexByte(t, '/')+1:]
	hasExt := reHasExt.MatchString(last)
	names := func(p string) []string {
		out := make([]string, 0, len(exts)+1)
		if hasExt {
			out = append(out, p)
		}
		for _, e := range exts {
			out = append(out, p+e)
		}
		return out
	}
	fromDir := dirOf(NFDKey(JoinLinkPath("", from)))
	rel := ""
	if !rooted {
		rel = NFDKey(JoinLinkPath(fromDir, t))
	}
	root := NFDKey(JoinLinkPath("", t))
	if root == "" {
		return "", false, false
	}
	for _, ci := range []bool{false, true} {
		get := func(p string) (string, bool) {
			if ci {
				v, ok := ix.lower[strings.ToLower(p)]
				return v, ok
			}
			v, ok := ix.exact[p]
			return v, ok
		}
		if rel != "" {
			for _, p := range names(rel) {
				if hit, ok := get(p); ok {
					return hit, false, true
				}
			}
		}
		if !explicit || (exact && rooted) {
			for _, p := range names(root) {
				if hit, ok := get(p); ok {
					return hit, false, true
				}
			}
		}
	}
	if rooted || explicit {
		return "", false, false
	}
	for _, ci := range []bool{false, true} {
		want := names(root)
		if ci {
			for i := range want {
				want[i] = strings.ToLower(want[i])
			}
		}
		seen := map[int]bool{}
		var found []int
		for _, w := range want {
			base := strings.ToLower(w[strings.LastIndexByte(w, '/')+1:])
			for _, i := range ix.byBase[base] {
				if seen[i] {
					continue
				}
				e := ix.all[i]
				p := e.key
				if ci {
					p = e.lower
				}
				if p == w || strings.HasSuffix(p, "/"+w) {
					seen[i] = true
					found = append(found, i)
				}
			}
		}
		if len(found) == 1 {
			return ix.all[found[0]].path, false, true
		}
		if len(found) > 1 {
			return ix.pickAmbiguous(found, fromDir, want, ci), true, true
		}
	}
	return "", false, false
}

func (ix *LinkIndex) pickAmbiguous(found []int, fromDir string, want []string, ci bool) string {
	extRank := func(e linkEntry) int {
		q := e.key
		if ci {
			q = e.lower
		}
		for i, w := range want {
			if q == w || strings.HasSuffix(q, "/"+w) {
				return i
			}
		}
		return len(want)
	}
	var from []string
	if fromDir != "" {
		from = strings.Split(fromDir, "/")
	}
	near := func(e linkEntry) int {
		d := strings.Split(e.key, "/")
		d = d[:len(d)-1]
		k := 0
		for k < len(d) && k < len(from) && d[k] == from[k] {
			k++
		}
		return -k
	}
	segs := func(e linkEntry) int { return strings.Count(e.key, "/") + 1 }
	sort.SliceStable(found, func(a, b int) bool {
		ea, eb := ix.all[found[a]], ix.all[found[b]]
		if x, y := extRank(ea), extRank(eb); x != y {
			return x < y
		}
		if x, y := near(ea), near(eb); x != y {
			return x < y
		}
		if x, y := segs(ea), segs(eb); x != y {
			return x < y
		}
		return ea.path < eb.path
	})
	return ix.all[found[0]].path
}

// ---- generation ----------------------------------------------------------------

// linkName is a target written without the `.md` extension (other
// extensions stay: `Mapa.canvas`, `foto.png`).
func linkName(p string) string { return strings.TrimSuffix(p, ".md") }

// wikiSafe: a wikilink target cannot hold `|`, `#`, `[`, `]` or a line break.
func wikiSafe(s string) bool { return !strings.ContainsAny(s, "|#[]\r\n") }

// ShortestWikiTarget is the shortest path suffix of target (without
// `.md`) that a wikilink written in from resolves to target without
// ambiguity; the rooted `/path` when no suffix does. ok is false when the
// path cannot be written as a wikilink.
func (ix *LinkIndex) ShortestWikiTarget(from, target string) (string, bool) {
	name := linkName(target)
	if !wikiSafe(name) {
		return "", false
	}
	segs := strings.Split(name, "/")
	for k := 1; k <= len(segs); k++ {
		cand := strings.Join(segs[len(segs)-k:], "/")
		if p, amb, ok := ix.Resolve(from, cand, nil); ok && !amb && p == target {
			return cand, true
		}
	}
	return "/" + name, true
}

// FullWikiTarget is the book-root path of target without `.md`, the form
// transclusions are written in (`![[Formatação/Texto e citações#H]]`);
// rooted with `/` only when the plain path would resolve elsewhere.
func (ix *LinkIndex) FullWikiTarget(from, target string) (string, bool) {
	name := linkName(target)
	if !wikiSafe(name) {
		return "", false
	}
	if p, amb, ok := ix.Resolve(from, name, nil); ok && !amb && p == target {
		return name, true
	}
	return "/" + name, true
}

// RelLinkPath is target relative to from's folder (`../` allowed).
func RelLinkPath(from, target string) string {
	fd := dirOf(from)
	var a []string
	if fd != "" {
		a = strings.Split(fd, "/")
	}
	b := strings.Split(target, "/")
	i := 0
	for i < len(a) && i < len(b)-1 && a[i] == b[i] {
		i++
	}
	var out []string
	for j := i; j < len(a); j++ {
		out = append(out, "..")
	}
	out = append(out, b[i:]...)
	return strings.Join(out, "/")
}

// MarkdownDest is the destination of a markdown link to target written in
// from: the relative path plus `#frag` when frag is set, wrapped in `<…>`
// when it holds a space or a parenthesis (escaping `<`, `>` and `\`),
// otherwise bare. `.md` is kept; nothing is percent-encoded.
func MarkdownDest(from, target, frag string, hasFrag bool) string {
	d := RelLinkPath(from, target)
	if hasFrag {
		d += "#" + frag
	}
	return wrapDest(d)
}

func wrapDest(d string) string {
	if strings.ContainsAny(d, " ()<>\t") || d == "" {
		r := strings.NewReplacer(`\`, `\\`, "<", `\<`, ">", `\>`)
		return "<" + r.Replace(d) + ">"
	}
	return strings.ReplaceAll(d, `\`, `\\`)
}

// MarkdownLabel escapes a label for `[label](…)`.
func MarkdownLabel(s string) string {
	return strings.NewReplacer(`\`, `\\`, "[", `\[`, "]", `\]`, "\r", " ", "\n", " ").Replace(s)
}

// MarkdownLink is `[label](dest)` for target written in from.
func MarkdownLink(from, target, label, frag string, hasFrag bool) string {
	return "[" + MarkdownLabel(label) + "](" + MarkdownDest(from, target, frag, hasFrag) + ")"
}

// WikiLink is `[[shortest#frag|alias]]` (alias omitted when empty or equal
// to the written target).
func (ix *LinkIndex) WikiLink(from, target, alias, frag string, hasFrag bool) (string, bool) {
	t, ok := ix.ShortestWikiTarget(from, target)
	if !ok {
		return "", false
	}
	s := t
	if hasFrag {
		s += "#" + frag
	}
	if alias != "" && alias != s {
		if strings.Contains(alias, "|") || strings.Contains(alias, "]]") || strings.ContainsAny(alias, "\r\n") {
			return "", false
		}
		s += "|" + alias
	}
	return "[[" + s + "]]", true
}

// NoteLink writes a link to target from the note at from in the given
// style: markdown `[label](<rel.md>)` (the default) or the shortest
// unambiguous wikilink. label empty = the note's title (caller supplied)
// or its file stem.
func (ix *LinkIndex) NoteLink(style, from, target, label string) string {
	if label == "" {
		label = linkStem(target)
	}
	if style == LinkStyleWiki {
		if s, ok := ix.WikiLink(from, target, label, "", false); ok {
			return s
		}
	}
	return MarkdownLink(from, target, label, "", false)
}

// linkStem is the file name without `.md` / `.canvas`.
func linkStem(p string) string {
	b := path.Base(p)
	for _, e := range DefaultLinkExts {
		if strings.HasSuffix(b, e) {
			return strings.TrimSuffix(b, e)
		}
	}
	return b
}

// unescapeMD removes CommonMark backslash escapes (ASCII punctuation).
func unescapeMD(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && isASCIIPunct(s[i+1]) {
			b.WriteByte(s[i+1])
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isASCIIPunct(c byte) bool {
	return c >= '!' && c <= '/' || c >= ':' && c <= '@' || c >= '[' && c <= '`' || c >= '{' && c <= '~'
}
