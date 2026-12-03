package ops

// JSON Canvas ops (SPEC-OPS §7.5; CRDT protocol §13.1). A canvas commit is
// the exact port of web-client canvas.ts commitCanvas: parse the current
// text (tolerating exactly one missing comma between array objects),
// apply a model transform, re-serialise in the file's own style and emit
// the multi-hunk line diff (DiffEdits). The JSON model keeps key order
// and formats numbers and strings like JavaScript's JSON.stringify, so the
// Go, TS and Swift planners produce byte-identical text.

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// ---- ordered JSON ---------------------------------------------------------------

type jkind int

const (
	jNull jkind = iota
	jBool
	jNum
	jStr
	jArr
	jObj
)

type jkv struct {
	k string
	v *jval
}

type jval struct {
	kind jkind
	b    bool
	n    float64
	s    string
	arr  []*jval
	obj  []jkv
}

func (v *jval) get(k string) *jval {
	if v == nil || v.kind != jObj {
		return nil
	}
	for _, kv := range v.obj {
		if kv.k == k {
			return kv.v
		}
	}
	return nil
}

func (v *jval) has(k string) bool { return v.get(k) != nil }

// set replaces k in place or appends it.
func (v *jval) set(k string, x *jval) {
	for i := range v.obj {
		if v.obj[i].k == k {
			v.obj[i].v = x
			return
		}
	}
	v.obj = append(v.obj, jkv{k, x})
}

func (v *jval) del(k string) {
	for i := range v.obj {
		if v.obj[i].k == k {
			v.obj = append(v.obj[:i], v.obj[i+1:]...)
			return
		}
	}
}

func (v *jval) clone() *jval {
	c := *v
	if v.arr != nil {
		c.arr = make([]*jval, len(v.arr))
		for i, x := range v.arr {
			c.arr[i] = x.clone()
		}
	}
	if v.obj != nil {
		c.obj = make([]jkv, len(v.obj))
		for i, kv := range v.obj {
			c.obj[i] = jkv{kv.k, kv.v.clone()}
		}
	}
	return &c
}

func jstr(s string) *jval   { return &jval{kind: jStr, s: s} }
func jnum(n float64) *jval  { return &jval{kind: jNum, n: n} }
func (v *jval) str() string { return v.s }
func (v *jval) isStr() bool { return v != nil && v.kind == jStr }
func (v *jval) isNum() bool { return v != nil && v.kind == jNum }
func (v *jval) isObj() bool { return v != nil && v.kind == jObj }
func (v *jval) isArr() bool { return v != nil && v.kind == jArr }
func (v *jval) strOr(d string) string {
	if v.isStr() {
		return v.s
	}
	return d
}

type jparser struct {
	s string
	i int
}

func parseJSON(s string) (*jval, error) {
	p := &jparser{s: s}
	p.ws()
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.i != len(p.s) {
		return nil, fmt.Errorf("unexpected data at %d", p.i)
	}
	return v, nil
}

func (p *jparser) ws() {
	for p.i < len(p.s) {
		switch p.s[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *jparser) value(depth int) (*jval, error) {
	if depth > 256 {
		return nil, fmt.Errorf("too deep")
	}
	if p.i >= len(p.s) {
		return nil, fmt.Errorf("unexpected end")
	}
	switch c := p.s[p.i]; {
	case c == '{':
		p.i++
		v := &jval{kind: jObj, obj: []jkv{}}
		p.ws()
		if p.i < len(p.s) && p.s[p.i] == '}' {
			p.i++
			return v, nil
		}
		for {
			p.ws()
			if p.i >= len(p.s) || p.s[p.i] != '"' {
				return nil, fmt.Errorf("expected key at %d", p.i)
			}
			k, err := p.str()
			if err != nil {
				return nil, err
			}
			p.ws()
			if p.i >= len(p.s) || p.s[p.i] != ':' {
				return nil, fmt.Errorf("expected : at %d", p.i)
			}
			p.i++
			p.ws()
			x, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			v.set(k, x) // duplicate keys: first position, last value (JSON.parse)
			p.ws()
			if p.i < len(p.s) && p.s[p.i] == ',' {
				p.i++
				continue
			}
			if p.i < len(p.s) && p.s[p.i] == '}' {
				p.i++
				return v, nil
			}
			return nil, fmt.Errorf("expected , or } at %d", p.i)
		}
	case c == '[':
		p.i++
		v := &jval{kind: jArr, arr: []*jval{}}
		p.ws()
		if p.i < len(p.s) && p.s[p.i] == ']' {
			p.i++
			return v, nil
		}
		for {
			p.ws()
			x, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			v.arr = append(v.arr, x)
			p.ws()
			if p.i < len(p.s) && p.s[p.i] == ',' {
				p.i++
				continue
			}
			if p.i < len(p.s) && p.s[p.i] == ']' {
				p.i++
				return v, nil
			}
			return nil, fmt.Errorf("expected , or ] at %d", p.i)
		}
	case c == '"':
		s, err := p.str()
		if err != nil {
			return nil, err
		}
		return jstr(s), nil
	case c == 't' && strings.HasPrefix(p.s[p.i:], "true"):
		p.i += 4
		return &jval{kind: jBool, b: true}, nil
	case c == 'f' && strings.HasPrefix(p.s[p.i:], "false"):
		p.i += 5
		return &jval{kind: jBool}, nil
	case c == 'n' && strings.HasPrefix(p.s[p.i:], "null"):
		p.i += 4
		return &jval{kind: jNull}, nil
	default:
		m := scanJSONNumber(p.s[p.i:])
		if m == "" {
			return nil, fmt.Errorf("unexpected %q at %d", c, p.i)
		}
		p.i += len(m)
		f, err := strconv.ParseFloat(m, 64)
		if err != nil && !strings.Contains(err.Error(), "range") {
			return nil, err
		}
		return jnum(f), nil
	}
}

// scanJSONNumber returns the RFC 8259 number at the start of s, or "".
func scanJSONNumber(s string) string {
	i := 0
	digits := func() int {
		j := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		return i - j
	}
	if i < len(s) && s[i] == '-' {
		i++
	}
	if i < len(s) && s[i] == '0' {
		i++
	} else if digits() == 0 {
		return ""
	}
	if i < len(s) && s[i] == '.' {
		i++
		if digits() == 0 {
			return ""
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		if digits() == 0 {
			return ""
		}
	}
	return s[:i]
}

func (p *jparser) str() (string, error) {
	p.i++ // opening quote
	var sb strings.Builder
	var pending []uint16
	flush := func() {
		if len(pending) > 0 {
			sb.WriteString(string(utf16.Decode(pending)))
			pending = pending[:0]
		}
	}
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == '"':
			flush()
			p.i++
			return sb.String(), nil
		case c == '\\':
			if p.i+1 >= len(p.s) {
				return "", fmt.Errorf("bad escape")
			}
			e := p.s[p.i+1]
			p.i += 2
			if e == 'u' {
				if p.i+4 > len(p.s) {
					return "", fmt.Errorf("bad \\u escape")
				}
				n, err := strconv.ParseUint(p.s[p.i:p.i+4], 16, 16)
				if err != nil {
					return "", fmt.Errorf("bad \\u escape")
				}
				pending = append(pending, uint16(n))
				p.i += 4
				continue
			}
			flush()
			switch e {
			case '"', '\\', '/':
				sb.WriteByte(e)
			case 'b':
				sb.WriteByte('\b')
			case 'f':
				sb.WriteByte('\f')
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case 't':
				sb.WriteByte('\t')
			default:
				return "", fmt.Errorf("bad escape \\%c", e)
			}
		case c < 0x20:
			return "", fmt.Errorf("control character in string")
		default:
			flush()
			r, sz := utf8.DecodeRuneInString(p.s[p.i:])
			sb.WriteRune(r)
			p.i += sz
		}
	}
	return "", fmt.Errorf("unterminated string")
}

// jsQuote is JSON.stringify for a string.
func jsQuote(s string) string {
	var sb strings.Builder
	sb.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			sb.WriteString(`\"`)
		case '\\':
			sb.WriteString(`\\`)
		case '\b':
			sb.WriteString(`\b`)
		case '\f':
			sb.WriteString(`\f`)
		case '\n':
			sb.WriteString(`\n`)
		case '\r':
			sb.WriteString(`\r`)
		case '\t':
			sb.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&sb, `\u%04x`, r)
			} else {
				sb.WriteRune(r)
			}
		}
	}
	sb.WriteByte('"')
	return sb.String()
}

// stringify is JSON.stringify(v) (compact) or JSON.stringify(v, null, indent).
func stringify(v *jval, indent string) string {
	var sb strings.Builder
	writeJSON(&sb, v, indent, "")
	return sb.String()
}

func writeJSON(sb *strings.Builder, v *jval, indent, cur string) {
	switch v.kind {
	case jNull:
		sb.WriteString("null")
	case jBool:
		sb.WriteString(strconv.FormatBool(v.b))
	case jNum:
		sb.WriteString(jsNumber(v.n))
	case jStr:
		sb.WriteString(jsQuote(v.s))
	case jArr:
		if len(v.arr) == 0 {
			sb.WriteString("[]")
			return
		}
		sb.WriteByte('[')
		in := cur + indent
		for i, x := range v.arr {
			if i > 0 {
				sb.WriteByte(',')
			}
			if indent != "" {
				sb.WriteString("\n" + in)
			}
			writeJSON(sb, x, indent, in)
		}
		if indent != "" {
			sb.WriteString("\n" + cur)
		}
		sb.WriteByte(']')
	case jObj:
		if len(v.obj) == 0 {
			sb.WriteString("{}")
			return
		}
		sb.WriteByte('{')
		in := cur + indent
		for i, kv := range v.obj {
			if i > 0 {
				sb.WriteByte(',')
			}
			if indent != "" {
				sb.WriteString("\n" + in)
			}
			sb.WriteString(jsQuote(kv.k))
			sb.WriteByte(':')
			if indent != "" {
				sb.WriteByte(' ')
			}
			writeJSON(sb, kv.v, indent, in)
		}
		if indent != "" {
			sb.WriteString("\n" + cur)
		}
		sb.WriteByte('}')
	}
}

// fromAny converts decoded args (encoding/json) into a jval; maps are
// emitted with sorted keys (callers that need an order build objects).
func fromAny(x any) *jval {
	switch t := x.(type) {
	case nil:
		return &jval{kind: jNull}
	case bool:
		return &jval{kind: jBool, b: t}
	case float64:
		return jnum(t)
	case int:
		return jnum(float64(t))
	case string:
		return jstr(t)
	case []any:
		v := &jval{kind: jArr, arr: []*jval{}}
		for _, e := range t {
			v.arr = append(v.arr, fromAny(e))
		}
		return v
	case map[string]any:
		v := &jval{kind: jObj, obj: []jkv{}}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v.obj = append(v.obj, jkv{k, fromAny(t[k])})
		}
		return v
	}
	return &jval{kind: jNull}
}

func toAny(v *jval) any {
	switch v.kind {
	case jBool:
		return v.b
	case jNum:
		return v.n
	case jStr:
		return v.s
	case jArr:
		out := make([]any, len(v.arr))
		for i, x := range v.arr {
			out[i] = toAny(x)
		}
		return out
	case jObj:
		out := map[string]any{}
		for _, kv := range v.obj {
			out[kv.k] = toAny(kv.v)
		}
		return out
	}
	return nil
}

// ---- canvas model ---------------------------------------------------------------

// EmptyCanvas is the multi-line empty canvas (protocol §13.1).
const EmptyCanvas = "{\n\t\"nodes\":[],\n\t\"edges\":[]\n}"

type canvasStyle struct {
	pretty   bool
	indent   string
	trailing bool
}

var defaultCanvasStyle = canvasStyle{indent: "\t"}

type canvasData struct {
	top   *jval
	nodes []*jval
	edges []*jval
}

type cnode struct {
	id, typ    string
	x, y, w, h float64
	raw        *jval
}

type canvasParse struct {
	data   canvasData
	nodes  []cnode // valid, de-duplicated
	ids    map[string]bool
	edges  []*jval // valid edges
	style  canvasStyle
	issues []string
}

func healMissingCommas(s string) (string, bool) {
	var stack []byte
	var at []int
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			for i++; i < len(s); i++ {
				if s[i] == '\\' {
					i++
				} else if s[i] == '"' {
					break
				}
			}
			continue
		}
		switch c {
		case '{', '[':
			stack = append(stack, c)
		case '}', ']':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			if c == '}' && len(stack) > 0 && stack[len(stack)-1] == '[' {
				j := i + 1
				for j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r') {
					j++
				}
				if j < len(s) && s[j] == '{' {
					at = append(at, i+1)
				}
			}
		}
	}
	if len(at) == 0 {
		return "", false
	}
	var b strings.Builder
	prev := 0
	for _, p := range at {
		b.WriteString(s[prev:p])
		b.WriteByte(',')
		prev = p
	}
	b.WriteString(s[prev:])
	return b.String(), true
}

func numOr(v *jval, d float64) float64 {
	if v.isNum() && !math.IsInf(v.n, 0) && !math.IsNaN(v.n) {
		return v.n
	}
	if v.isStr() {
		if f, err := strconv.ParseFloat(strings.TrimSpace(v.s), 64); err == nil {
			return f
		}
	}
	return d
}

var canvasTypes = map[string]bool{"text": true, "file": true, "link": true, "group": true}

func parseCanvasText(text string) (*canvasParse, *OpError) {
	var top *jval
	if strings.TrimSpace(text) == "" {
		top = &jval{kind: jObj, obj: []jkv{}}
	} else {
		v, err := parseJSON(text)
		if err != nil {
			healed, ok := healMissingCommas(text)
			if ok {
				v, err = parseJSON(healed)
			}
			if err != nil {
				return nil, errf(ErrUnparseable, "invalid canvas JSON: %v", err)
			}
		}
		if !v.isObj() {
			return nil, errf(ErrUnparseable, "a canvas must be a JSON object")
		}
		top = v
	}
	p := &canvasParse{ids: map[string]bool{}}
	var rawN, rawE []*jval
	if n := top.get("nodes"); n.isArr() {
		rawN = n.arr
	}
	if e := top.get("edges"); e.isArr() {
		rawE = e.arr
	}
	for _, r := range rawN {
		if !r.isObj() {
			continue
		}
		id := r.get("id")
		t := r.get("type")
		if !id.isStr() || id.s == "" || !t.isStr() || !canvasTypes[t.s] {
			continue
		}
		if p.ids[id.s] {
			p.issues = append(p.issues, "duplicate node id "+id.s)
			continue
		}
		p.ids[id.s] = true
		p.nodes = append(p.nodes, cnode{id: id.s, typ: t.s, x: numOr(r.get("x"), 0), y: numOr(r.get("y"), 0),
			w: math.Max(1, numOr(r.get("width"), 250)), h: math.Max(1, numOr(r.get("height"), 60)), raw: r})
	}
	for _, r := range rawE {
		if !r.isObj() {
			continue
		}
		id, f, t := r.get("id"), r.get("fromNode"), r.get("toNode")
		if !id.isStr() || id.s == "" || !f.isStr() || !t.isStr() || !p.ids[f.s] || !p.ids[t.s] {
			continue
		}
		p.edges = append(p.edges, r)
	}
	p.data = canvasData{top: top, nodes: append([]*jval(nil), rawN...), edges: append([]*jval(nil), rawE...)}
	p.style = detectCanvasStyle(text, top)
	return p, nil
}

func compactCanvasJSON(top *jval, s canvasStyle) string {
	if len(top.obj) == 0 {
		return "{}"
	}
	lines := make([]string, 0, len(top.obj))
	for _, kv := range top.obj {
		head := s.indent + jsQuote(kv.k) + ":"
		if kv.v.isArr() {
			if len(kv.v.arr) == 0 {
				lines = append(lines, head+"[]")
				continue
			}
			items := make([]string, len(kv.v.arr))
			for i, x := range kv.v.arr {
				items[i] = s.indent + s.indent + stringify(x, "")
			}
			lines = append(lines, head+"[\n"+strings.Join(items, ",\n")+"\n"+s.indent+"]")
			continue
		}
		lines = append(lines, head+stringify(kv.v, ""))
	}
	return "{\n" + strings.Join(lines, ",\n") + "\n}"
}

func topWith(d canvasData) *jval {
	top := &jval{kind: jObj, obj: []jkv{}}
	nodes := &jval{kind: jArr, arr: d.nodes}
	edges := &jval{kind: jArr, arr: d.edges}
	if nodes.arr == nil {
		nodes.arr = []*jval{}
	}
	if edges.arr == nil {
		edges.arr = []*jval{}
	}
	for _, kv := range d.top.obj {
		switch kv.k {
		case "nodes":
			top.obj = append(top.obj, jkv{"nodes", nodes})
		case "edges":
			top.obj = append(top.obj, jkv{"edges", edges})
		default:
			top.obj = append(top.obj, kv)
		}
	}
	if !top.has("nodes") {
		top.obj = append(top.obj, jkv{"nodes", nodes})
	}
	if !top.has("edges") {
		top.obj = append(top.obj, jkv{"edges", edges})
	}
	return top
}

func serializeCanvas(d canvasData, s canvasStyle) string {
	top := topWith(d)
	var body string
	if s.pretty {
		body = stringify(top, s.indent)
	} else {
		body = compactCanvasJSON(top, s)
	}
	if s.trailing {
		body += "\n"
	}
	return body
}

var reIndentProbe = regexp.MustCompile(`\n([ \t]+)\S`)
var reCompactProbe = regexp.MustCompile(`\[\s*\n[ \t]*\{"`)

func detectCanvasStyle(text string, top *jval) canvasStyle {
	trailing := strings.HasSuffix(text, "\n")
	indent := "\t"
	if m := reIndentProbe.FindStringSubmatch(text); m != nil {
		if strings.HasPrefix(m[1], "\t") {
			indent = "\t"
		} else {
			indent = strings.ReplaceAll(m[1], "\t", "")
		}
	}
	if top != nil {
		for _, pretty := range []bool{false, true} {
			s := canvasStyle{pretty: pretty, indent: indent, trailing: trailing}
			n, e := top.get("nodes"), top.get("edges")
			if n.isArr() && e.isArr() {
				if serializeCanvas(canvasData{top: top, nodes: n.arr, edges: e.arr}, s) == text {
					return s
				}
			}
			var plain string
			if pretty {
				plain = stringify(top, indent)
			} else {
				plain = compactCanvasJSON(top, s)
			}
			if trailing {
				plain += "\n"
			}
			if plain == text {
				return s
			}
		}
	}
	t := strings.TrimSpace(text)
	pretty := !(t == "" || !strings.Contains(t, "\n") || reCompactProbe.MatchString(text))
	return canvasStyle{pretty: pretty, indent: indent, trailing: trailing}
}

// commitCanvas re-serialises op(data) in the file's style and diffs.
func commitCanvas(current string, p *canvasParse, d canvasData) []Edit {
	s := p.style
	if strings.TrimSpace(current) == "" {
		s = defaultCanvasStyle
	}
	return DiffEdits(current, serializeCanvas(d, s))
}

func roundJS(f float64) float64 { return math.Floor(f + 0.5) }

// ---- canvas args ------------------------------------------------------------------

func needCanvas(text string, ctx *Ctx) (*canvasParse, *OpError) {
	if ctx.Kind != "" && ctx.Kind != "canvas" {
		return nil, errf(ErrWrongKind, "op applies to canvases, note is %s", ctx.Kind)
	}
	return parseCanvasText(text)
}

func staleCanvas(p *canvasParse, format string, a ...any) *OpError {
	e := errf(ErrStaleAddress, format, a...)
	e.Details = map[string]any{"fresh": readCanvas(p)}
	return e
}

func (p *canvasParse) node(id string) *cnode {
	for i := range p.nodes {
		if p.nodes[i].id == id {
			return &p.nodes[i]
		}
	}
	return nil
}

var reCanvasColor = regexp.MustCompile(`^(?:[1-6]|#[0-9a-fA-F]{3}|#[0-9a-fA-F]{6})$`)

type nodeSpec struct {
	ID              string   `json:"id"`
	Type            string   `json:"type"`
	Text            *string  `json:"text"`
	File            *string  `json:"file"`
	Subpath         *string  `json:"subpath"`
	URL             *string  `json:"url"`
	Label           *string  `json:"label"`
	Background      *string  `json:"background"`
	BackgroundStyle *string  `json:"backgroundStyle"`
	X               *float64 `json:"x"`
	Y               *float64 `json:"y"`
	Width           *float64 `json:"width"`
	Height          *float64 `json:"height"`
	Color           *string  `json:"color"`
	Near            string   `json:"near"`
}

// buildNode renders a node in canonical key order (Obsidian's):
// id, type, text|file,subpath|url|label,background,backgroundStyle, x, y, width, height, color.
func buildNode(s nodeSpec, x, y, w, h float64) *jval {
	v := &jval{kind: jObj, obj: []jkv{}}
	v.set("id", jstr(s.ID))
	v.set("type", jstr(s.Type))
	opt := func(k string, p *string) {
		if p != nil {
			v.set(k, jstr(*p))
		}
	}
	switch s.Type {
	case "text":
		t := ""
		if s.Text != nil {
			t = *s.Text
		}
		v.set("text", jstr(t))
	case "file":
		opt("file", s.File)
		opt("subpath", s.Subpath)
	case "link":
		opt("url", s.URL)
	case "group":
		opt("label", s.Label)
		opt("background", s.Background)
		opt("backgroundStyle", s.BackgroundStyle)
	}
	v.set("x", jnum(roundJS(x)))
	v.set("y", jnum(roundJS(y)))
	v.set("width", jnum(roundJS(w)))
	v.set("height", jnum(roundJS(h)))
	opt("color", s.Color)
	return v
}

func validateNodeSpec(s *nodeSpec) *OpError {
	if !canvasTypes[s.Type] {
		return errf(ErrInvalidArgs, "type must be text, file, link or group")
	}
	switch s.Type {
	case "file":
		if s.File == nil || *s.File == "" {
			return errf(ErrInvalidArgs, "file nodes need file")
		}
	case "link":
		if s.URL == nil || *s.URL == "" {
			return errf(ErrInvalidArgs, "link nodes need url")
		}
	}
	if s.Color != nil && !reCanvasColor.MatchString(*s.Color) {
		return errf(ErrInvalidArgs, "color must be 1-6 or #rgb/#rrggbb")
	}
	for _, f := range []*float64{s.Width, s.Height} {
		if f != nil && *f < 1 {
			return errf(ErrInvalidArgs, "width and height must be ≥ 1")
		}
	}
	return nil
}

const canvasGap = 40

// place picks a position for a new node (SPEC-OPS §7.5 auto-placement).
func place(p *canvasParse, near string, w, h float64) (float64, float64, *OpError) {
	if near != "" {
		n := p.node(near)
		if n == nil {
			return 0, 0, staleCanvas(p, "node %q not found", near)
		}
		return n.x + n.w + canvasGap, n.y, nil
	}
	if len(p.nodes) == 0 {
		return 0, 0, nil
	}
	minX, maxY := math.Inf(1), math.Inf(-1)
	for _, n := range p.nodes {
		if n.typ == "group" {
			continue
		}
		minX = math.Min(minX, n.x)
		maxY = math.Max(maxY, n.y+n.h)
	}
	if math.IsInf(minX, 1) {
		return 0, 0, nil
	}
	return minX, maxY + canvasGap, nil
}

func addNodeTo(d *canvasData, n *jval, group bool) {
	if group {
		d.nodes = append([]*jval{n}, d.nodes...)
	} else {
		d.nodes = append(d.nodes, n)
	}
}

func planCanvasNodeAdd(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var s nodeSpec
	if err := decodeArgs(raw, &s); err != nil {
		return nil, err
	}
	if err := validateNodeSpec(&s); err != nil {
		return nil, err
	}
	p, err := needCanvas(text, ctx)
	if err != nil {
		return nil, err
	}
	if s.ID == "" {
		s.ID = ctx.nextCanvasID()
	} else if p.ids[s.ID] {
		return nil, errf(ErrConflict, "node id %q exists", s.ID)
	}
	w, h := 250.0, 60.0
	if s.Type == "file" || s.Type == "link" {
		w, h = 400, 400
	}
	if s.Width != nil {
		w = *s.Width
	}
	if s.Height != nil {
		h = *s.Height
	}
	var x, y float64
	if s.X != nil && s.Y != nil {
		x, y = *s.X, *s.Y
	} else {
		if x, y, err = place(p, s.Near, w, h); err != nil {
			return nil, err
		}
		if s.X != nil {
			x = *s.X
		}
		if s.Y != nil {
			y = *s.Y
		}
	}
	d := p.data
	addNodeTo(&d, buildNode(s, x, y, w, h), s.Type == "group")
	return &Plan{Edits: commitCanvas(text, p, d), Result: map[string]any{"id": s.ID, "x": roundJS(x), "y": roundJS(y)}}, nil
}

var nodeSetKeys = map[string]string{
	"text": "s", "file": "s", "subpath": "s", "url": "s", "label": "s", "background": "s", "backgroundStyle": "s",
	"x": "n", "y": "n", "width": "n", "height": "n", "color": "c",
}

func planCanvasNodeUpdate(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		ID  string                     `json:"id"`
		Set map[string]json.RawMessage `json:"set"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if len(a.Set) == 0 {
		return nil, errf(ErrInvalidArgs, "set is empty")
	}
	p, err := needCanvas(text, ctx)
	if err != nil {
		return nil, err
	}
	n := p.node(a.ID)
	if n == nil {
		return nil, staleCanvas(p, "node %q not found", a.ID)
	}
	keys := make([]string, 0, len(a.Set))
	for k := range a.Set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := n.raw.clone()
	for _, k := range keys {
		kind, ok := nodeSetKeys[k]
		if !ok {
			return nil, errf(ErrInvalidArgs, "key %q cannot be set", k)
		}
		rv := strings.TrimSpace(string(a.Set[k]))
		if rv == "null" {
			if kind == "n" || (k == "text" && n.typ == "text") {
				return nil, errf(ErrInvalidArgs, "%s cannot be removed", k)
			}
			out.del(k)
			continue
		}
		switch kind {
		case "n":
			var f float64
			if json.Unmarshal(a.Set[k], &f) != nil {
				return nil, errf(ErrInvalidArgs, "%s must be a number", k)
			}
			if (k == "width" || k == "height") && f < 1 {
				return nil, errf(ErrInvalidArgs, "%s must be ≥ 1", k)
			}
			out.set(k, jnum(roundJS(f)))
		default:
			var s string
			if json.Unmarshal(a.Set[k], &s) != nil {
				return nil, errf(ErrInvalidArgs, "%s must be a string", k)
			}
			if kind == "c" && !reCanvasColor.MatchString(s) {
				return nil, errf(ErrInvalidArgs, "color must be 1-6 or #rgb/#rrggbb")
			}
			out.set(k, jstr(s))
		}
	}
	d := p.data
	d.nodes = append([]*jval(nil), d.nodes...)
	for i, r := range d.nodes {
		if r == n.raw {
			d.nodes[i] = out
		}
	}
	return &Plan{Edits: commitCanvas(text, p, d), Result: map[string]any{"id": a.ID}}, nil
}

func idsArg(raw json.RawMessage) ([]string, *OpError) {
	var a struct {
		IDs []string `json:"ids"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if len(a.IDs) == 0 {
		return nil, errf(ErrInvalidArgs, "ids is empty")
	}
	return a.IDs, nil
}

func planCanvasNodeRemove(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	ids, err := idsArg(raw)
	if err != nil {
		return nil, err
	}
	p, err := needCanvas(text, ctx)
	if err != nil {
		return nil, err
	}
	rm := map[string]bool{}
	for _, id := range ids {
		if p.node(id) == nil {
			return nil, staleCanvas(p, "node %q not found", id)
		}
		rm[id] = true
	}
	d := p.data
	var nodes, edges []*jval
	for _, r := range d.nodes {
		if !rm[r.get("id").strOr("")] {
			nodes = append(nodes, r)
		}
	}
	var gone []string
	for _, e := range d.edges {
		if e.isObj() && (rm[e.get("fromNode").strOr("")] || rm[e.get("toNode").strOr("")]) {
			gone = append(gone, e.get("id").strOr(""))
			continue
		}
		edges = append(edges, e)
	}
	d.nodes, d.edges = nodes, edges
	return &Plan{Edits: commitCanvas(text, p, d), Result: map[string]any{"nodes": ids, "edges": nonNil(gone)}}, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func autoSides(a, b *cnode) (string, string) {
	dx := b.x + b.w/2 - (a.x + a.w/2)
	dy := b.y + b.h/2 - (a.y + a.h/2)
	if math.Abs(dx) >= math.Abs(dy) {
		if dx >= 0 {
			return "right", "left"
		}
		return "left", "right"
	}
	if dy >= 0 {
		return "bottom", "top"
	}
	return "top", "bottom"
}

var canvasSides = map[string]bool{"top": true, "right": true, "bottom": true, "left": true}

func planCanvasEdgeAdd(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		ID       string  `json:"id"`
		From     string  `json:"from"`
		To       string  `json:"to"`
		FromSide string  `json:"from_side"`
		ToSide   string  `json:"to_side"`
		ToEnd    string  `json:"to_end"`
		Label    *string `json:"label"`
		Color    *string `json:"color"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if (a.FromSide != "" && !canvasSides[a.FromSide]) || (a.ToSide != "" && !canvasSides[a.ToSide]) {
		return nil, errf(ErrInvalidArgs, "sides are top, right, bottom or left")
	}
	if a.ToEnd != "" && a.ToEnd != "none" && a.ToEnd != "arrow" {
		return nil, errf(ErrInvalidArgs, "to_end is none or arrow")
	}
	if a.Color != nil && !reCanvasColor.MatchString(*a.Color) {
		return nil, errf(ErrInvalidArgs, "color must be 1-6 or #rgb/#rrggbb")
	}
	p, err := needCanvas(text, ctx)
	if err != nil {
		return nil, err
	}
	f, t := p.node(a.From), p.node(a.To)
	if f == nil || t == nil {
		return nil, staleCanvas(p, "edge endpoint not found")
	}
	if a.ID == "" {
		a.ID = ctx.nextCanvasID()
	}
	fs, ts := autoSides(f, t)
	if a.FromSide != "" {
		fs = a.FromSide
	}
	if a.ToSide != "" {
		ts = a.ToSide
	}
	e := &jval{kind: jObj, obj: []jkv{}}
	e.set("id", jstr(a.ID))
	e.set("fromNode", jstr(a.From))
	e.set("fromSide", jstr(fs))
	e.set("toNode", jstr(a.To))
	e.set("toSide", jstr(ts))
	if a.ToEnd != "" {
		e.set("toEnd", jstr(a.ToEnd))
	}
	if a.Color != nil {
		e.set("color", jstr(*a.Color))
	}
	if a.Label != nil {
		e.set("label", jstr(*a.Label))
	}
	d := p.data
	d.edges = append(append([]*jval(nil), d.edges...), e)
	return &Plan{Edits: commitCanvas(text, p, d), Result: map[string]any{"id": a.ID}}, nil
}

func planCanvasEdgeRemove(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	ids, err := idsArg(raw)
	if err != nil {
		return nil, err
	}
	p, err := needCanvas(text, ctx)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, e := range p.data.edges {
		have[e.get("id").strOr("")] = true
	}
	rm := map[string]bool{}
	for _, id := range ids {
		if !have[id] {
			return nil, staleCanvas(p, "edge %q not found", id)
		}
		rm[id] = true
	}
	d := p.data
	var edges []*jval
	for _, e := range d.edges {
		if !rm[e.get("id").strOr("")] {
			edges = append(edges, e)
		}
	}
	d.edges = edges
	return &Plan{Edits: commitCanvas(text, p, d), Result: map[string]any{"edges": ids}}, nil
}

func planCanvasGroup(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		IDs     []string `json:"ids"`
		Label   *string  `json:"label"`
		Padding *float64 `json:"padding"`
		ID      string   `json:"id"`
		Color   *string  `json:"color"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if len(a.IDs) == 0 {
		return nil, errf(ErrInvalidArgs, "ids is empty")
	}
	if a.Color != nil && !reCanvasColor.MatchString(*a.Color) {
		return nil, errf(ErrInvalidArgs, "color must be 1-6 or #rgb/#rrggbb")
	}
	p, err := needCanvas(text, ctx)
	if err != nil {
		return nil, err
	}
	pad := 20.0
	if a.Padding != nil {
		pad = math.Max(0, *a.Padding)
	}
	minX, minY, maxX, maxY := math.Inf(1), math.Inf(1), math.Inf(-1), math.Inf(-1)
	for _, id := range a.IDs {
		n := p.node(id)
		if n == nil {
			return nil, staleCanvas(p, "node %q not found", id)
		}
		minX, minY = math.Min(minX, n.x), math.Min(minY, n.y)
		maxX, maxY = math.Max(maxX, n.x+n.w), math.Max(maxY, n.y+n.h)
	}
	if a.ID == "" {
		a.ID = ctx.nextCanvasID()
	}
	s := nodeSpec{ID: a.ID, Type: "group", Label: a.Label, Color: a.Color}
	g := buildNode(s, minX-pad, minY-pad, maxX-minX+2*pad, maxY-minY+2*pad)
	d := p.data
	addNodeTo(&d, g, true)
	return &Plan{Edits: commitCanvas(text, p, d), Result: map[string]any{"id": a.ID}}, nil
}

func planCanvasLayout(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Algo string   `json:"algo"`
		Root string   `json:"root"`
		IDs  []string `json:"ids"`
		Gap  *float64 `json:"gap"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Algo != "grid" && a.Algo != "tree" && a.Algo != "radial" && a.Algo != "timeline" {
		return nil, errf(ErrInvalidArgs, "algo is grid, tree, radial or timeline")
	}
	p, err := needCanvas(text, ctx)
	if err != nil {
		return nil, err
	}
	gap := float64(canvasGap)
	if a.Gap != nil {
		gap = math.Max(0, *a.Gap)
	}
	// targets: the listed ids, else every non-group node, in file order
	var targets []*cnode
	if len(a.IDs) > 0 {
		want := map[string]bool{}
		for _, id := range a.IDs {
			if p.node(id) == nil {
				return nil, staleCanvas(p, "node %q not found", id)
			}
			want[id] = true
		}
		for i := range p.nodes {
			if want[p.nodes[i].id] {
				targets = append(targets, &p.nodes[i])
			}
		}
	} else {
		for i := range p.nodes {
			if p.nodes[i].typ != "group" {
				targets = append(targets, &p.nodes[i])
			}
		}
	}
	if a.Root != "" {
		found := false
		for _, t := range targets {
			found = found || t.id == a.Root
		}
		if !found {
			return nil, staleCanvas(p, "root %q is not a layout target", a.Root)
		}
	}
	pos := map[string][2]float64{}
	if len(targets) > 0 && a.Algo == "timeline" {
		layoutTimeline(gap, targets, pos)
	} else if len(targets) > 0 {
		layoutNodes(a.Algo, a.Root, gap, targets, p.edges, pos)
	}
	d := p.data
	d.nodes = append([]*jval(nil), d.nodes...)
	moved := 0
	for i, r := range d.nodes {
		id := r.get("id").strOr("")
		xy, ok := pos[id]
		if !ok {
			continue
		}
		n := p.node(id)
		if n == nil || n.raw != r {
			continue
		}
		if xv, yv := r.get("x"), r.get("y"); xv.isNum() && yv.isNum() && roundJS(xy[0]) == xv.n && roundJS(xy[1]) == yv.n {
			continue
		}
		c := r.clone()
		c.set("x", jnum(roundJS(xy[0])))
		c.set("y", jnum(roundJS(xy[1])))
		d.nodes[i] = c
		moved++
	}
	return &Plan{Edits: commitCanvas(text, p, d), Result: map[string]any{"moved": moved}}, nil
}

func layoutNodes(algo, root string, gap float64, ts []*cnode, edges []*jval, pos map[string][2]float64) {
	minX, minY, maxW, maxH := math.Inf(1), math.Inf(1), 0.0, 0.0
	in := map[string]bool{}
	for _, t := range ts {
		minX, minY = math.Min(minX, t.x), math.Min(minY, t.y)
		maxW, maxH = math.Max(maxW, t.w), math.Max(maxH, t.h)
		in[t.id] = true
	}
	if algo == "grid" {
		cols := int(math.Ceil(math.Sqrt(float64(len(ts)))))
		for k, t := range ts {
			pos[t.id] = [2]float64{minX + float64(k%cols)*(maxW+gap), minY + float64(k/cols)*(maxH+gap)}
		}
		return
	}
	// BFS levels over edges between targets (file order).
	children := map[string][]string{}
	hasIn := map[string]bool{}
	for _, e := range edges {
		f, t := e.get("fromNode").strOr(""), e.get("toNode").strOr("")
		if in[f] && in[t] && f != t {
			children[f] = append(children[f], t)
			hasIn[t] = true
		}
	}
	var roots []string
	if root != "" {
		roots = append(roots, root)
	}
	for _, t := range ts {
		if !hasIn[t.id] && t.id != root {
			roots = append(roots, t.id)
		}
	}
	depth := map[string]int{}
	var levels [][]string
	visit := func(r string) {
		if _, seen := depth[r]; seen {
			return
		}
		depth[r] = 0
		q := []string{r}
		for len(q) > 0 {
			c := q[0]
			q = q[1:]
			d := depth[c]
			for len(levels) <= d {
				levels = append(levels, nil)
			}
			levels[d] = append(levels[d], c)
			for _, ch := range children[c] {
				if _, seen := depth[ch]; !seen {
					depth[ch] = d + 1
					q = append(q, ch)
				}
			}
		}
	}
	for _, r := range roots {
		visit(r)
	}
	for _, t := range ts { // cycles with no root
		visit(t.id)
	}
	byID := map[string]*cnode{}
	for _, t := range ts {
		byID[t.id] = t
	}
	if algo == "tree" {
		for d, lv := range levels {
			for k, id := range lv {
				pos[id] = [2]float64{minX + float64(d)*(maxW+2*gap), minY + float64(k)*(maxH+gap)}
			}
		}
		return
	}
	// radial: the first root stays; rings of radius d·R around its centre.
	r0 := byID[levels[0][0]]
	cx, cy := r0.x+r0.w/2, r0.y+r0.h/2
	R := math.Max(maxW, maxH) + 2*gap
	pos[r0.id] = [2]float64{r0.x, r0.y}
	for d, lv := range levels {
		ring := lv
		if d == 0 {
			ring = lv[1:]
		}
		m := len(ring)
		for k, id := range ring {
			n := byID[id]
			rad := float64(d) * R
			if d == 0 {
				rad = R / 2
			}
			ang := 2 * math.Pi * float64(k) / float64(m)
			pos[id] = [2]float64{cx + rad*math.Cos(ang) - n.w/2, cy + rad*math.Sin(ang) - n.h/2}
		}
	}
}

// ---- read ---------------------------------------------------------------

func readCanvas(p *canvasParse) map[string]any {
	nodes := []map[string]any{}
	for _, n := range p.nodes {
		m := map[string]any{"id": n.id, "type": n.typ, "x": n.x, "y": n.y, "width": n.w, "height": n.h}
		for _, k := range []string{"text", "file", "subpath", "url", "label", "color"} {
			if v := n.raw.get(k); v.isStr() {
				m[k] = v.s
			}
		}
		nodes = append(nodes, m)
	}
	edges := []map[string]any{}
	for _, e := range p.edges {
		m := map[string]any{}
		for _, k := range []string{"id", "fromNode", "fromSide", "toNode", "toSide", "toEnd", "label", "color"} {
			if v := e.get(k); v.isStr() {
				m[k] = v.s
			}
		}
		edges = append(edges, m)
	}
	out := map[string]any{"nodes": nodes, "edges": edges}
	if len(p.issues) > 0 {
		out["issues"] = p.issues
	}
	return out
}

func planCanvasRead(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct{}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	p, err := needCanvas(text, ctx)
	if err != nil {
		return nil, err
	}
	return &Plan{Result: readCanvas(p)}, nil
}

// buildCanvasText renders a new canvas (canvas.create) in the default style.
func buildCanvasText(nodes, edges []*jval) string {
	if len(nodes) == 0 && len(edges) == 0 {
		return EmptyCanvas
	}
	top := &jval{kind: jObj, obj: []jkv{}}
	return serializeCanvas(canvasData{top: top, nodes: nodes, edges: edges}, defaultCanvasStyle)
}
