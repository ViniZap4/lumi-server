package ops

// Frontmatter (note.meta.set; SPEC-OPS §4.3). Frontmatter is outside the
// CRDT: on the server the executor applies a MetaPatch through PATCH
// meta (per-key last-writer-wins). For whole files (inline mode, local
// books and the TUI) this file lowers the patch into minimal edits of the
// YAML block, preserving every other key and its order. Only the value
// shapes below are written: string, number, bool, list of strings, and a
// flat map of string → number|string.

import (
	"encoding/json"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// MetaKeys is the allow-list for note.meta.set (06 C3 plus title/tags
// and the kanban flag).
var MetaKeys = map[string]bool{
	"title": true, "tags": true, "lumi": true, "status": true, "due": true, "start": true, "end": true,
	"goal": true, "capacity": true, "key": true, "owner": true, "assignee": true, "workflow": true,
	"lumi-wip": true, "lumi-view": true, "cadence": true, "kanban-plugin": true,
	// SPEC-DATES §1 (note dates)
	"scheduled": true, "date": true, "remind": true, "recurrence": true,
	// SPEC-PROJECTS (milestones, epics, issues, table views)
	"milestone": true, "epic": true, "sprint": true, "priority": true, "labels": true, "target": true,
	"color": true, "est": true, "columns": true,
	// SPEC-PROJECTS-V2 §3 (issues as notes, projects as views)
	"type": true, "projects": true, "parent": true, "rank": true, "cycle": true, "release": true,
	"closed_at": true, "aliases": true, "scope": true, "filter": true, "released_at": true,
	// 1.8.0: project rules (§3.6) and the retired key of a released issue (§7.1)
	"rules": true, "released_key": true,
	// 1.9.0: the stage history and the note-board flow (SPEC-QUADRO-VIVO §5, §2.2)
	"trail": true, "lumi-flow": true,
	// 1.13.0: the cycles cycle.close carried an issue out of (op-owned, SPEC-PROJECTS-V2 §3.3)
	"carried": true,
	// written only by project.migrate (SPEC-PROJECTS-V2 §9)
	"legacy": true, "legacy_key": true, "legacy_workflow": true,
}

// ImmutableKeys can never be changed by an op.
var ImmutableKeys = map[string]bool{"id": true, "created_at": true}

// reUserPropKey is a user property key (1.11.0, SPEC-PROPRIEDADES §5): ASCII,
// the unquoted top-level form the frontmatter scanner finds again.
var reUserPropKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)

// UserPropKey reports whether k is a user property key: outside the
// allow-list, it matches reUserPropKey, it is not `lumi` / `lumi-*` (lumi's
// own namespace), not immutable, not a key lumi derives or hides
// (`updated_at`, every hiddenKeys entry: identity, op-owned and structural
// keys) and not a YAML keyword. Its value is a scalar or a flat list of
// scalars (never a map).
func UserPropKey(k string) bool {
	if MetaKeys[k] || ImmutableKeys[k] || hiddenKeys[k] || !reUserPropKey.MatchString(k) {
		return false
	}
	l := strings.ToLower(k)
	if l == "lumi" || strings.HasPrefix(l, "lumi-") || strings.HasPrefix(l, "lumi_") || strings.HasPrefix(l, "lumi.") {
		return false
	}
	switch l {
	case "true", "false", "yes", "no", "on", "off", "null", "y", "n":
		return false
	}
	return true
}

type fmBlock struct {
	ok         bool
	start, end int // whole block [start,end), end after the closing line
	bodyStart  int // after the opening line
	closeStart int // start of the closing line
	eol        string
}

func findFrontmatter(t string) fmBlock {
	ls := splitLinesK(t)
	if len(ls) == 0 || !reFMOpen.MatchString(ls[0].s) {
		return fmBlock{eol: eolOf(t)}
	}
	for j := 1; j < len(ls); j++ {
		if reFMClose.MatchString(ls[j].s) {
			return fmBlock{ok: true, start: 0, end: ls[j].end, bodyStart: ls[0].end, closeStart: ls[j].start, eol: eolOf(t)}
		}
	}
	return fmBlock{eol: eolOf(t)}
}

type fmKey struct {
	key        string
	start, end int // the key's lines [start,end) incl. trailing EOL
}

var reTopKey = regexp.MustCompile(`^([A-Za-z0-9_][A-Za-z0-9_.-]*|"[^"]*"|'[^']*'):(?:[ \t]|$)`)

func fmKeys(t string, b fmBlock) []fmKey {
	var out []fmKey
	ls := splitLinesK(t[:b.closeStart])
	for _, l := range ls {
		if l.start < b.bodyStart {
			continue
		}
		if m := reTopKey.FindStringSubmatch(l.s); m != nil {
			k := strings.Trim(m[1], `"'`)
			out = append(out, fmKey{key: k, start: l.start, end: l.end})
			continue
		}
		if len(out) > 0 && (strings.HasPrefix(l.s, " ") || strings.HasPrefix(l.s, "\t") || strings.HasPrefix(l.s, "- ") || l.s == "-") {
			out[len(out)-1].end = l.end
		}
	}
	return out
}

// ReadFrontmatter parses the simple YAML shapes lumi writes. Unknown
// shapes come back as their raw string.
func ReadFrontmatter(t string) map[string]any {
	b := findFrontmatter(t)
	if !b.ok {
		return nil
	}
	out := map[string]any{}
	for _, k := range fmKeys(t, b) {
		out[k.key] = parseYAMLValue(t[k.start:k.end])
	}
	return out
}

func parseYAMLValue(block string) any {
	lines := strings.Split(strings.ReplaceAll(strings.TrimRight(block, "\r\n"), "\r\n", "\n"), "\n")
	first := lines[0]
	i := strings.Index(first, ":")
	inline := strings.TrimSpace(first[i+1:])
	if inline != "" {
		return parseYAMLScalar(inline)
	}
	return parseYAMLBlock(lines[1:])
}

func yamlIndent(l string) int {
	n := 0
	for n < len(l) && (l[n] == ' ' || l[n] == '\t') {
		n++
	}
	return n
}

// parseYAMLBlock reads the indented lines under a key: a list of scalars
// or a map whose values are scalars, lists or nested maps (the shapes
// lumi writes, e.g. a project's `rules`). A list wins over map entries
// at the same level, as before; an empty block is nil.
func parseYAMLBlock(lines []string) any {
	var list []any
	m := map[string]any{}
	var order []string
	base := -1
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		s := strings.TrimSpace(l)
		if s == "" {
			continue
		}
		ind := yamlIndent(l)
		if base < 0 {
			base = ind
		}
		if ind > base {
			continue // belongs to the previous key (consumed below)
		}
		if strings.HasPrefix(s, "- ") || s == "-" {
			list = append(list, parseYAMLScalar(strings.TrimSpace(strings.TrimPrefix(s, "-"))))
			continue
		}
		if j := strings.Index(s, ":"); j > 0 {
			k := strings.Trim(strings.TrimSpace(s[:j]), `"'`)
			rest := strings.TrimSpace(s[j+1:])
			if rest == "" {
				// nested block: the following lines indented deeper
				var sub []string
				for i+1 < len(lines) && (strings.TrimSpace(lines[i+1]) == "" || yamlIndent(lines[i+1]) > ind || (yamlIndent(lines[i+1]) == ind && strings.HasPrefix(strings.TrimSpace(lines[i+1]), "- "))) {
					sub = append(sub, lines[i+1])
					i++
				}
				m[k] = parseYAMLBlock(sub)
			} else {
				m[k] = parseYAMLScalar(rest)
			}
			order = append(order, k)
		}
	}
	if list != nil {
		return list
	}
	if len(order) > 0 {
		return m
	}
	return nil
}

func parseYAMLScalar(s string) any {
	if i := strings.Index(s, " #"); i >= 0 && !strings.HasPrefix(s, `"`) && !strings.HasPrefix(s, "'") {
		s = strings.TrimSpace(s[:i])
	}
	switch {
	case s == "" || s == "~" || s == "null":
		return nil
	case s == "true":
		return true
	case s == "false":
		return false
	case strings.HasPrefix(s, `"`):
		var v string
		if json.Unmarshal([]byte(s), &v) == nil {
			return v
		}
		return s
	case strings.HasPrefix(s, "'") && strings.HasSuffix(s, "'") && len(s) >= 2:
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	case strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]"):
		inner := strings.TrimSpace(s[1 : len(s)-1])
		out := []any{}
		if inner == "" {
			return out
		}
		for _, p := range splitFlowItems(inner) {
			out = append(out, parseYAMLScalar(strings.TrimSpace(p)))
		}
		return out
	case strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") && !strings.HasPrefix(s, "{{"):
		// a flow map (`{Revisão: [Concluído, Reprovado]}`); anything that
		// is not `key: value` pairs stays the plain string it was
		inner := strings.TrimSpace(s[1 : len(s)-1])
		out := map[string]any{}
		if inner == "" {
			return out
		}
		for _, p := range splitFlowItems(inner) {
			k, v, ok := splitFlowPair(strings.TrimSpace(p))
			if !ok {
				return s
			}
			out[k] = parseYAMLScalar(v)
		}
		return out
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && reYAMLNum.MatchString(s) {
		return f
	}
	return s
}

// splitFlowItems splits the inside of a flow collection at its top-level
// commas: commas inside nested [..] / {..} and quoted scalars stay
// (`[ [A], [B, C] ]` is two items, not three; SPEC-QUADRO-VIVO §2.2).
func splitFlowItems(s string) []string {
	var out []string
	depth, start := 0, 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' && i+1 < len(s) {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			if strings.TrimSpace(s[start:i]) == "" {
				quote = c
			}
		case c == '[' || c == '{':
			depth++
		case c == ']' || c == '}':
			if depth > 0 {
				depth--
			}
		case c == ',' && depth == 0:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// splitFlowPair splits a flow-map entry `key: value` at its first
// top-level `: ` (or a trailing `:`); the key may be quoted.
func splitFlowPair(s string) (string, string, bool) {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case (c == '"' || c == '\'') && i == 0:
			quote = c
		case c == '[' || c == '{':
			return "", "", false
		case c == ':' && (i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t'):
			k := strings.TrimSpace(s[:i])
			if k == "" {
				return "", "", false
			}
			if kv, ok := parseYAMLScalar(k).(string); ok {
				k = kv
			}
			return k, strings.TrimSpace(s[i+1:]), true
		}
	}
	return "", "", false
}

var (
	reYAMLNum   = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$`)
	reYAMLInt   = regexp.MustCompile(`^[+-]?[0-9]+$|^0[xXoObB][0-9a-fA-F]+$`)
	reYAMLPlain = regexp.MustCompile(`^[\p{L}\p{N}_][\p{L}\p{N}_ ./()+-]*$`)
)

// yamlNumberLike: a plain scalar a YAML reader (or Obsidian's properties)
// would take for a number: ranks like `1e5`, `0x1F` or `007` must be quoted.
func yamlNumberLike(s string) bool {
	if reYAMLNum.MatchString(s) || reYAMLInt.MatchString(s) {
		return true
	}
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}

func yamlString(s string) string {
	// a note path (`Projetos/Web.md`, the written form of a reference,
	// SPEC-PROJECTS-V2 §3.4) is always double-quoted
	if reYAMLPlain.MatchString(s) && !strings.HasSuffix(s, " ") && !yamlNumberLike(s) &&
		!isYAMLKeyword(s) && !isoDate(s) && !strings.HasSuffix(strings.ToLower(s), ".md") {
		return s
	}
	if isoDate(s) {
		return s // dates stay plain (YAML timestamps; every client reads them as strings)
	}
	b, _ := json.Marshal(s)
	return strings.NewReplacer(`<`, "<", `>`, ">", `&`, "&").Replace(string(b))
}

func isYAMLKeyword(s string) bool {
	switch strings.ToLower(s) {
	case "true", "false", "yes", "no", "on", "off", "null", "~", "y", "n":
		return true
	}
	return false
}

func yamlScalar(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return yamlString(x), true
	case bool:
		return strconv.FormatBool(x), true
	case float64:
		return jsNumber(x), true
	case int:
		return strconv.Itoa(x), true
	case json.Number:
		return x.String(), true
	}
	return "", false
}

// renderMetaKey renders `key: value` lines (with eol after each line).
func renderMetaKey(key string, v any, eol string) (string, bool) {
	k := key
	if !reTopKey.MatchString(k + ": ") {
		b, _ := json.Marshal(k)
		k = string(b)
	}
	if s, ok := yamlScalar(v); ok {
		return k + ": " + s + eol, true
	}
	switch x := v.(type) {
	case []any:
		if len(x) == 0 {
			return k + ": []" + eol, true
		}
		out := k + ":" + eol
		for _, it := range x {
			s, ok := yamlScalar(it)
			if !ok {
				return "", false
			}
			out += "  - " + s + eol
		}
		return out, true
	case []string:
		a := make([]any, len(x))
		for i := range x {
			a[i] = x[i]
		}
		return renderMetaKey(key, a, eol)
	case map[string]any:
		if len(x) == 0 {
			return k + ": {}" + eol, true
		}
		out := k + ":" + eol
		body, ok := renderYAMLMap(x, 1, eol)
		if !ok {
			return "", false
		}
		return out + body, true
	}
	return "", false
}

// renderYAMLMap renders a map's entries at depth*2 spaces: scalars,
// lists of scalars and nested maps (at most 3 levels), keys sorted.
func renderYAMLMap(x map[string]any, depth int, eol string) (string, bool) {
	if depth > 3 {
		return "", false
	}
	pad := strings.Repeat("  ", depth)
	keys := make([]string, 0, len(x))
	for mk := range x {
		keys = append(keys, mk)
	}
	sort.Strings(keys)
	out := ""
	for _, mk := range keys {
		v := x[mk]
		if s, ok := yamlScalar(v); ok {
			out += pad + yamlString(mk) + ": " + s + eol
			continue
		}
		switch t := v.(type) {
		case []string:
			a := make([]any, len(t))
			for i := range t {
				a[i] = t[i]
			}
			v = a
		}
		switch t := v.(type) {
		case []any:
			if len(t) == 0 {
				out += pad + yamlString(mk) + ": []" + eol
				continue
			}
			out += pad + yamlString(mk) + ":" + eol
			for _, it := range t {
				s, ok := yamlScalar(it)
				if !ok {
					return "", false
				}
				out += pad + "  - " + s + eol
			}
		case map[string]any:
			if len(t) == 0 {
				out += pad + yamlString(mk) + ": {}" + eol
				continue
			}
			sub, ok := renderYAMLMap(t, depth+1, eol)
			if !ok {
				return "", false
			}
			out += pad + yamlString(mk) + ":" + eol + sub
		default:
			return "", false
		}
	}
	return out, true
}

func validateMetaPatch(p MetaPatch) *OpError {
	if len(p.Set)+len(p.Unset) == 0 {
		return errf(ErrInvalidArgs, "empty meta patch")
	}
	if len(p.Set) > 64 {
		return errf(ErrInvalidArgs, "at most 64 keys")
	}
	size := 0
	for k, v := range p.Set {
		if ImmutableKeys[k] {
			return errf(ErrImmutable, "%s is immutable", k)
		}
		if !MetaKeys[k] && !UserPropKey(k) {
			return errf(ErrInvalidArgs, "key %q is not allowed", k)
		}
		if _, isMap := v.(map[string]any); isMap && !MetaKeys[k] {
			return errf(ErrInvalidArgs, "unsupported value for %q", k)
		}
		s, ok := renderMetaKey(k, v, "\n")
		if !ok {
			return errf(ErrInvalidArgs, "unsupported value for %q", k)
		}
		size += len(s)
	}
	if size > 4096 {
		return errf(ErrInvalidArgs, "meta values exceed 4 KB")
	}
	for _, k := range p.Unset {
		if ImmutableKeys[k] {
			return errf(ErrImmutable, "%s is immutable", k)
		}
		if !MetaKeys[k] && !UserPropKey(k) {
			return errf(ErrInvalidArgs, "key %q is not allowed", k)
		}
		if _, both := p.Set[k]; both {
			return errf(ErrInvalidArgs, "key %q both set and unset", k)
		}
	}
	return nil
}

// planMetaInline lowers a patch into edits of t's frontmatter.
func planMetaInline(t string, p MetaPatch) []Edit {
	b := findFrontmatter(t)
	eol := b.eol
	keys := make([]string, 0, len(p.Set))
	for k := range p.Set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if !b.ok {
		if len(keys) == 0 {
			return nil
		}
		var sb strings.Builder
		sb.WriteString("---" + eol)
		for _, k := range keys {
			s, _ := renderMetaKey(k, p.Set[k], eol)
			sb.WriteString(s)
		}
		sb.WriteString("---" + eol)
		return []Edit{{0, 0, sb.String()}}
	}
	existing := map[string]fmKey{}
	all := fmKeys(t, b)
	for _, k := range all {
		if _, dup := existing[k.key]; !dup {
			existing[k.key] = k
		}
	}
	var edits []Edit
	var appended strings.Builder
	for _, k := range keys {
		s, _ := renderMetaKey(k, p.Set[k], eol)
		if ek, ok := existing[k]; ok {
			cur := t[ek.start:ek.end]
			if !strings.HasSuffix(cur, "\n") {
				s = strings.TrimSuffix(s, eol)
			}
			if e, ok := DiffRange(cur, s, ek.start); ok {
				edits = append(edits, e)
			}
			continue
		}
		appended.WriteString(s)
	}
	for _, k := range p.Unset {
		if ek, ok := existing[k]; ok {
			edits = append(edits, Edit{ek.start, ek.end, ""})
		}
	}
	if appended.Len() > 0 {
		// after the last non-blank line of the block
		at := b.bodyStart
		for _, l := range splitLinesK(t[:b.closeStart]) {
			if l.start >= b.bodyStart && strings.TrimSpace(l.s) != "" {
				at = l.end
			}
		}
		edits = append(edits, Edit{at, at, appended.String()})
	}
	es, _ := Normalize(t, mergeTouching(t, edits))
	return es
}

// metaInverse is the patch restoring the keys p touches to cur's values.
func metaInverse(cur map[string]any, p MetaPatch) *MetaPatch {
	inv := &MetaPatch{Set: map[string]any{}}
	for k := range p.Set {
		if v, ok := cur[k]; ok {
			inv.Set[k] = v
		} else {
			inv.Unset = append(inv.Unset, k)
		}
	}
	for _, k := range p.Unset {
		if v, ok := cur[k]; ok {
			inv.Set[k] = v
		}
	}
	sort.Strings(inv.Unset)
	if len(inv.Set) == 0 {
		inv.Set = nil
	}
	return inv
}

// currentMeta is the note's frontmatter in either mode.
func currentMeta(t string, ctx *Ctx) map[string]any {
	if ctx.inline() {
		return ReadFrontmatter(t)
	}
	return ctx.Meta
}

// withMeta folds a meta patch into a plan according to the mode.
func withMeta(t string, ctx *Ctx, plan *Plan, p MetaPatch) {
	if p.empty() {
		return
	}
	if ctx.inline() {
		plan.Edits = append(plan.Edits, planMetaInline(t, p)...)
		return
	}
	pp := p
	plan.Meta = &pp
}

// jsNumber formats a float64 like JavaScript's Number#toString (and
// JSON.stringify), so canvases and meta serialise identically on every client.
func jsNumber(f float64) string {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "null"
	}
	if f == 0 {
		return "0"
	}
	if f == math.Trunc(f) && math.Abs(f) < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	e := strconv.FormatFloat(f, 'e', -1, 64) // d.ddde±XX
	neg := strings.HasPrefix(e, "-")
	e = strings.TrimPrefix(e, "-")
	mant, exps, _ := strings.Cut(e, "e")
	exp, _ := strconv.Atoi(exps)
	digits := strings.Replace(mant, ".", "", 1)
	k := len(digits)
	n := exp + 1
	var out string
	switch {
	case k <= n && n <= 21:
		out = digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		out = digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		out = "0." + strings.Repeat("0", -n) + digits
	default:
		sign := "+"
		if n-1 < 0 {
			sign = "-"
		}
		m := digits[:1]
		if k > 1 {
			m += "." + digits[1:]
		}
		out = m + "e" + sign + strconv.Itoa(absInt(n-1))
	}
	if neg {
		out = "-" + out
	}
	return out
}

func absInt(i int) int {
	if i < 0 {
		return -i
	}
	return i
}
