package ops

// Note-board flow (docs/SPEC-QUADRO-VIVO.md §2.2): the lumi-only
// `lumi-flow` frontmatter key groups lanes into steps and declares
// transitions, the policy, follow rules and lane tones. The Obsidian file
// stays linear; lumi never reorders lanes for the flow.
//
//	lumi-flow:
//	  steps: [ [Backlog], [A fazer], [Fazendo], [Revisão, Reprovado], [Concluído] ]
//	  to: {Revisão: [Concluído, Reprovado], Reprovado: [Fazendo]}
//	  policy: free
//	  follow: {started: Fazendo, all_done: Concluído}
//
// The canonical writer puts one space inside the outer brackets of
// `steps`, so the text never contains `[[` or `]]` (never a wikilink).

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// BoardFlowKey is the frontmatter key.
const BoardFlowKey = "lumi-flow"

const boardFlowMax = 2048

// BoardFlow is a note board's flow.
type BoardFlow struct {
	Steps  [][]string          `json:"steps"`
	To     map[string][]string `json:"to,omitempty"`
	Policy string              `json:"policy,omitempty"`
	Follow map[string]*string  `json:"follow,omitempty"`
	Tones  map[string]string   `json:"tones,omitempty"`
}

// ReadBoardFlow reads `lumi-flow` from a whole board file and validates it
// against the board's lanes (titles in file order). It returns nil and ""
// when the key is absent, and nil plus a warning when it does not validate
// (the board opens as plain columns: "Fluxo inválido: abrindo como colunas").
func ReadBoardFlow(text string, lanes []string) (*BoardFlow, string) {
	b := findFrontmatter(text)
	if !b.ok {
		return nil, ""
	}
	for _, k := range fmKeys(text, b) {
		if k.key != BoardFlowKey {
			continue
		}
		v, ok := parseFlowBlock(text[k.start:k.end])
		if !ok {
			return nil, "lumi-flow is not valid YAML"
		}
		f, err := NormalizeBoardFlow(v, lanes)
		if err != nil {
			return nil, err.Message
		}
		return f, ""
	}
	return nil, ""
}

// parseFlowBlock reads a `lumi-flow:` block: sub-keys one level deeper,
// each an inline flow value or (for maps) a nested block of `k: v` lines.
func parseFlowBlock(block string) (map[string]any, bool) {
	lines := strings.Split(strings.ReplaceAll(strings.TrimRight(block, "\r\n"), "\r\n", "\n"), "\n")
	head := lines[0]
	if i := strings.Index(head, ":"); i >= 0 {
		if rest := strings.TrimSpace(head[i+1:]); rest != "" {
			v, ok := parseFlowValue(rest)
			m, isMap := v.(map[string]any)
			return m, ok && isMap
		}
	}
	out := map[string]any{}
	var cur string
	var sub map[string]any
	base := -1
	for _, l := range lines[1:] {
		if strings.TrimSpace(l) == "" || strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		ind := yamlIndent(l)
		if base < 0 {
			base = ind
		}
		k, v, ok := splitFlowKey(strings.TrimSpace(l))
		if !ok {
			return nil, false
		}
		if ind == base {
			cur, sub = k, nil
			if v == "" {
				sub = map[string]any{}
				out[k] = sub
				continue
			}
			pv, ok := parseFlowValue(v)
			if !ok {
				return nil, false
			}
			out[k] = pv
			continue
		}
		if sub == nil || cur == "" {
			return nil, false
		}
		pv, ok := parseFlowValue(v)
		if !ok {
			return nil, false
		}
		sub[k] = pv
	}
	return out, true
}

// splitFlowKey splits `key: value` (key plain or quoted).
func splitFlowKey(s string) (string, string, bool) {
	p := &flowParser{s: s}
	k, ok := p.scalar(":")
	if !ok || p.i >= len(s) || s[p.i] != ':' {
		return "", "", false
	}
	return k, strings.TrimSpace(s[p.i+1:]), true
}

// parseFlowValue reads one YAML flow value: [..], {..}, quoted or plain
// scalars (null / ~ read as nil).
func parseFlowValue(s string) (any, bool) {
	p := &flowParser{s: strings.TrimSpace(s)}
	v, ok := p.value("")
	p.ws()
	return v, ok && p.i == len(p.s)
}

type flowParser struct {
	s string
	i int
}

func (p *flowParser) ws() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *flowParser) value(stop string) (any, bool) {
	p.ws()
	if p.i >= len(p.s) {
		return nil, false
	}
	switch p.s[p.i] {
	case '[':
		p.i++
		out := []any{}
		for {
			p.ws()
			if p.i < len(p.s) && p.s[p.i] == ']' {
				p.i++
				return out, true
			}
			v, ok := p.value(",]")
			if !ok {
				return nil, false
			}
			out = append(out, v)
			p.ws()
			if p.i < len(p.s) && p.s[p.i] == ',' {
				p.i++
				continue
			}
			if p.i < len(p.s) && p.s[p.i] == ']' {
				p.i++
				return out, true
			}
			return nil, false
		}
	case '{':
		p.i++
		out := map[string]any{}
		for {
			p.ws()
			if p.i < len(p.s) && p.s[p.i] == '}' {
				p.i++
				return out, true
			}
			k, ok := p.scalar(":,}")
			if !ok || p.i >= len(p.s) || p.s[p.i] != ':' {
				return nil, false
			}
			p.i++
			v, ok := p.value(",}")
			if !ok {
				return nil, false
			}
			out[k] = v
			p.ws()
			if p.i < len(p.s) && p.s[p.i] == ',' {
				p.i++
				continue
			}
			if p.i < len(p.s) && p.s[p.i] == '}' {
				p.i++
				return out, true
			}
			return nil, false
		}
	}
	quoted := p.s[p.i] == '"' || p.s[p.i] == '\''
	s, ok := p.scalar(stop)
	if !ok {
		return nil, false
	}
	if !quoted && (s == "null" || s == "~" || s == "") {
		return nil, true
	}
	return s, true
}

// scalar reads a quoted or plain scalar up to one of stop's characters.
func (p *flowParser) scalar(stop string) (string, bool) {
	p.ws()
	if p.i >= len(p.s) {
		return "", true
	}
	switch q := p.s[p.i]; q {
	case '"':
		j := p.i + 1
		for j < len(p.s) && p.s[j] != '"' {
			if p.s[j] == '\\' {
				j++
			}
			j++
		}
		if j >= len(p.s) {
			return "", false
		}
		v, err := strconv.Unquote(p.s[p.i : j+1])
		if err != nil {
			return "", false
		}
		p.i = j + 1
		return v, true
	case '\'':
		var b strings.Builder
		j := p.i + 1
		for {
			if j >= len(p.s) {
				return "", false
			}
			if p.s[j] == '\'' {
				if j+1 < len(p.s) && p.s[j+1] == '\'' {
					b.WriteByte('\'')
					j += 2
					continue
				}
				break
			}
			b.WriteByte(p.s[j])
			j++
		}
		p.i = j + 1
		return b.String(), true
	}
	j := p.i
	for j < len(p.s) && !strings.ContainsRune(stop, rune(p.s[j])) && p.s[j] != '[' && p.s[j] != ']' && p.s[j] != '{' && p.s[j] != '}' {
		if p.s[j] == ':' && strings.ContainsRune(stop, ':') {
			break
		}
		j++
	}
	v := strings.TrimSpace(p.s[p.i:j])
	p.i = j
	return v, true
}

// NormalizeBoardFlow validates a flow value against the board's lanes
// (§2.2, rules of §2.1 with lanes for entries): steps is a list of 1–4
// lane titles each, at most 12 steps, every lane once; `to` names lanes
// of the board, unique, never the lane itself; policy is free, confirm or
// block; follow keys are started / all_done / reopened with lane titles
// (or null); tones are SPEC-CORES-TIPOS stored tones; ≤ 2 KiB written.
func NormalizeBoardFlow(v any, lanes []string) (*BoardFlow, *OpError) {
	bad := func(f string, a ...any) (*BoardFlow, *OpError) {
		return nil, errf(ErrInvalidArgs, "lumi-flow: "+f, a...)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return bad("an object with steps")
	}
	lane := map[string]bool{}
	for _, l := range lanes {
		lane[l] = true
	}
	known := func(s string) bool { return lanes == nil || lane[s] }
	f := &BoardFlow{}
	for k := range m {
		switch k {
		case "steps", "to", "policy", "follow", "tones":
		default:
			return bad("unknown key %q", k)
		}
	}
	steps, ok := m["steps"].([]any)
	if !ok || len(steps) == 0 {
		return bad("steps is a list of lane lists")
	}
	if len(steps) > flowMaxStep+1 {
		return bad("at most %d steps", flowMaxStep+1)
	}
	seen := map[string]bool{}
	for _, st := range steps {
		l, ok := st.([]any)
		if !ok || len(l) == 0 || len(l) > flowMaxPerStep {
			return bad("each step lists 1 to %d lanes", flowMaxPerStep)
		}
		var row []string
		for _, x := range l {
			s, ok := x.(string)
			if !ok || strings.TrimSpace(s) == "" {
				return bad("a lane title is a non-empty string")
			}
			if !known(s) {
				return bad("no lane %q", s)
			}
			if seen[s] {
				return bad("lane %q is in two steps", s)
			}
			seen[s] = true
			row = append(row, s)
		}
		f.Steps = append(f.Steps, row)
	}
	if tv, ok := m["to"]; ok && tv != nil {
		tm, ok := tv.(map[string]any)
		if !ok {
			return bad("to maps a lane to a list of lanes")
		}
		f.To = map[string][]string{}
		for from, x := range tm {
			if !known(from) {
				return bad("no lane %q", from)
			}
			l, ok := x.([]any)
			if !ok {
				return bad("to maps a lane to a list of lanes")
			}
			dup := map[string]bool{}
			targets := []string{}
			for _, y := range l {
				s, ok := y.(string)
				if !ok || !known(s) {
					return bad("to: no lane %v", y)
				}
				if s == from || dup[s] {
					return bad("to: %q repeats or names itself", s)
				}
				dup[s] = true
				targets = append(targets, s)
			}
			f.To[from] = targets
		}
	}
	if pv, ok := m["policy"]; ok && pv != nil {
		s, _ := pv.(string)
		switch s {
		case FlowFree, FlowConfirm, FlowBlock:
			f.Policy = s
		default:
			return bad("policy is free, confirm or block")
		}
	}
	if fv, ok := m["follow"]; ok && fv != nil {
		fm, ok := fv.(map[string]any)
		if !ok {
			return bad("follow maps started / all_done / reopened to lanes")
		}
		f.Follow = map[string]*string{}
		for k, x := range fm {
			switch k {
			case "started", "all_done", "reopened":
			default:
				return bad("follow: unknown trigger %q", k)
			}
			if x == nil {
				f.Follow[k] = nil
				continue
			}
			s, ok := x.(string)
			if !ok || !known(s) {
				return bad("follow: no lane %v", x)
			}
			f.Follow[k] = strp(s)
		}
	}
	if tv, ok := m["tones"]; ok && tv != nil {
		tm, ok := tv.(map[string]any)
		if !ok {
			return bad("tones maps a lane to a tone")
		}
		f.Tones = map[string]string{}
		for k, x := range tm {
			s, _ := x.(string)
			if !known(k) || !reColor.MatchString(s) {
				return bad("tones: %q → %v", k, x)
			}
			f.Tones[k] = s
		}
	}
	if len(f.YAML("\n")) > boardFlowMax {
		return bad("exceeds 2 KiB")
	}
	return f, nil
}

// Columns are the board's columns: the listed steps (lanes still on the
// board), then every lane missing from steps as its own step, file order.
func (f *BoardFlow) Columns(lanes []string) [][]string {
	have := map[string]bool{}
	for _, l := range lanes {
		have[l] = true
	}
	listed := map[string]bool{}
	var out [][]string
	for _, st := range f.Steps {
		var row []string
		for _, l := range st {
			listed[l] = true
			if have[l] {
				row = append(row, l)
			}
		}
		if len(row) > 0 {
			out = append(out, row)
		}
	}
	for _, l := range lanes {
		if !listed[l] {
			out = append(out, []string{l})
			listed[l] = true
		}
	}
	return out
}

// Stages lowers the board flow into a registry the flow functions read:
// one entry per lane (id = title), its step from Columns and its `to`.
// complete names the done lanes (**Complete** or the last lane).
func (f *BoardFlow) Stages(lanes []string, complete map[string]bool) []IssueStatus {
	var out []IssueStatus
	for i, col := range f.Columns(lanes) {
		for _, l := range col {
			st := i
			s := IssueStatus{ID: l, Name: l, Category: CatActive, Step: &st}
			if complete[l] {
				s.Category = CatDone
			}
			if t, ok := f.To[l]; ok {
				tt := append([]string{}, t...)
				s.To = &tt
			}
			out = append(out, s)
		}
	}
	return out
}

// Rule is the board's follow rule (nil without follow).
func (f *BoardFlow) Rule() *FollowRule {
	if f == nil || f.Follow == nil {
		return nil
	}
	return &FollowRule{Started: f.Follow["started"], AllDone: f.Follow["all_done"], Reopened: f.Follow["reopened"]}
}

// yamlFlowScalar quotes a title YAML would misread.
func yamlFlowScalar(s string) string {
	if s == "" || strings.TrimSpace(s) != s || strings.ContainsAny(s, ":#,[]{}\"'&*!|>%@`") ||
		s == "null" || s == "~" || s == "true" || s == "false" || !utf8.ValidString(s) {
		b, _ := json.Marshal(s)
		return string(b)
	}
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		b, _ := json.Marshal(s)
		return string(b)
	}
	return s
}

func flowList(l []string) string {
	q := make([]string, len(l))
	for i, s := range l {
		q[i] = yamlFlowScalar(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

// flowOrder is the lanes of the flow in step order (map keys are written
// in this order, then any other key sorted).
func (f *BoardFlow) flowOrder() []string {
	var out []string
	for _, st := range f.Steps {
		out = append(out, st...)
	}
	return out
}

func flowMap(order []string, m map[string]string) string {
	var parts []string
	done := map[string]bool{}
	for _, k := range order {
		if v, ok := m[k]; ok && !done[k] {
			parts = append(parts, yamlFlowScalar(k)+": "+v)
			done[k] = true
		}
	}
	var rest []string
	for k := range m {
		if !done[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		parts = append(parts, yamlFlowScalar(k)+": "+m[k])
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

// YAML is the canonical `lumi-flow:` block (each line ends with eol).
func (f *BoardFlow) YAML(eol string) string {
	rows := make([]string, len(f.Steps))
	for i, st := range f.Steps {
		rows[i] = flowList(st)
	}
	out := BoardFlowKey + ":" + eol + "  steps: [ " + strings.Join(rows, ", ") + " ]" + eol
	order := f.flowOrder()
	if len(f.To) > 0 {
		m := map[string]string{}
		for k, v := range f.To {
			m[k] = flowList(v)
		}
		out += "  to: " + flowMap(order, m) + eol
	}
	if f.Policy != "" {
		out += "  policy: " + f.Policy + eol
	}
	if len(f.Follow) > 0 {
		m := map[string]string{}
		for k, v := range f.Follow {
			if v == nil {
				m[k] = "null"
			} else {
				m[k] = yamlFlowScalar(*v)
			}
		}
		out += "  follow: " + flowMap([]string{"started", "all_done", "reopened"}, m) + eol
	}
	if len(f.Tones) > 0 {
		m := map[string]string{}
		for k, v := range f.Tones {
			m[k] = v
		}
		out += "  tones: " + flowMap(order, m) + eol
	}
	return out
}

// value is the flow as a meta value (external frontmatter mode).
func (f *BoardFlow) value() map[string]any {
	b, _ := json.Marshal(f)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

func boardLanes(b *Board) ([]string, map[string]bool) {
	var lanes []string
	complete := map[string]bool{}
	for _, l := range b.Lanes {
		lanes = append(lanes, l.Title)
		if l.Complete {
			complete[l.Title] = true
		}
	}
	return lanes, complete
}

// boardFlowOf is the board's valid flow (nil when absent or invalid).
func boardFlowOf(text string, b *Board, ctx *Ctx) *BoardFlow {
	lanes, _ := boardLanes(b)
	if ctx.inline() {
		f, _ := ReadBoardFlow(text, lanes)
		return f
	}
	v, ok := ctx.Meta[BoardFlowKey]
	if !ok {
		return nil
	}
	f, err := NormalizeBoardFlow(v, lanes)
	if err != nil {
		return nil
	}
	return f
}

// planBoardFlowMeta writes (or, with f nil, removes) lumi-flow: inline as a
// minimal edit of the frontmatter in the canonical form, external as a
// meta patch.
func planBoardFlowMeta(text string, ctx *Ctx, plan *Plan, f *BoardFlow) {
	if !ctx.inline() {
		if plan.Meta == nil {
			plan.Meta = &MetaPatch{}
		}
		if f == nil {
			if _, ok := ctx.Meta[BoardFlowKey]; ok {
				plan.Meta.Unset = append(plan.Meta.Unset, BoardFlowKey)
			}
		} else {
			if plan.Meta.Set == nil {
				plan.Meta.Set = map[string]any{}
			}
			plan.Meta.Set[BoardFlowKey] = f.value()
		}
		if plan.Meta.empty() {
			plan.Meta = nil
		}
		return
	}
	b := findFrontmatter(text)
	eol := eolOf(text)
	if !b.ok {
		if f != nil {
			plan.Edits = append(plan.Edits, Edit{0, 0, "---" + eol + f.YAML(eol) + "---" + eol})
		}
		return
	}
	for _, k := range fmKeys(text, b) {
		if k.key != BoardFlowKey {
			continue
		}
		cur := text[k.start:k.end]
		want := ""
		if f != nil {
			want = f.YAML(eol)
		}
		if e, ok := DiffRange(cur, want, k.start); ok {
			plan.Edits = append(plan.Edits, e)
		}
		return
	}
	if f == nil {
		return
	}
	at := b.bodyStart
	for _, l := range splitLinesK(text[:b.closeStart]) {
		if l.start >= b.bodyStart && strings.TrimSpace(l.s) != "" {
			at = l.end
		}
	}
	plan.Edits = append(plan.Edits, Edit{at, at, f.YAML(eol)})
}

// board.flow.set {flow} — the whole object; null removes the key.
func planBoardFlowSet(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Flow json.RawMessage `json:"flow"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Flow == nil {
		return nil, errf(ErrInvalidArgs, "flow is required (null removes it)")
	}
	b, err := needBoard(text, ctx)
	if err != nil {
		return nil, err
	}
	plan := &Plan{}
	var v any
	if json.Unmarshal(a.Flow, &v) != nil {
		return nil, errf(ErrInvalidArgs, "flow is an object or null")
	}
	if v == nil {
		planBoardFlowMeta(text, ctx, plan, nil)
		plan.Result = map[string]any{"flow": nil}
		return plan, nil
	}
	lanes, _ := boardLanes(b)
	f, ferr := NormalizeBoardFlow(v, lanes)
	if ferr != nil {
		return nil, ferr
	}
	planBoardFlowMeta(text, ctx, plan, f)
	plan.Result = map[string]any{"flow": f, "columns": f.Columns(lanes)}
	return plan, nil
}

// renamed is the flow after a lane rename (nil when nothing changes).
func (f *BoardFlow) renamed(from, to string) *BoardFlow {
	if f == nil || from == to {
		return nil
	}
	sw := func(s string) string {
		if s == from {
			return to
		}
		return s
	}
	n := &BoardFlow{Policy: f.Policy}
	hit := false
	for _, st := range f.Steps {
		row := make([]string, len(st))
		for i, l := range st {
			row[i] = sw(l)
			hit = hit || l == from
		}
		n.Steps = append(n.Steps, row)
	}
	if f.To != nil {
		n.To = map[string][]string{}
		for k, v := range f.To {
			hit = hit || k == from
			row := make([]string, len(v))
			for i, l := range v {
				row[i] = sw(l)
				hit = hit || l == from
			}
			n.To[sw(k)] = row
		}
	}
	if f.Follow != nil {
		n.Follow = map[string]*string{}
		for k, v := range f.Follow {
			if v != nil {
				hit = hit || *v == from
				n.Follow[k] = strp(sw(*v))
			} else {
				n.Follow[k] = nil
			}
		}
	}
	if f.Tones != nil {
		n.Tones = map[string]string{}
		for k, v := range f.Tones {
			hit = hit || k == from
			n.Tones[sw(k)] = v
		}
	}
	if !hit {
		return nil
	}
	return n
}

// without is the flow after a lane delete (nil when nothing changes; an
// empty steps list removes the key: removeAll is true).
func (f *BoardFlow) without(lane string) (n *BoardFlow, removeAll bool) {
	if f == nil {
		return nil, false
	}
	n = &BoardFlow{Policy: f.Policy}
	hit := false
	for _, st := range f.Steps {
		var row []string
		for _, l := range st {
			if l == lane {
				hit = true
				continue
			}
			row = append(row, l)
		}
		if len(row) > 0 {
			n.Steps = append(n.Steps, row)
		}
	}
	if f.To != nil {
		n.To = map[string][]string{}
		for k, v := range f.To {
			if k == lane {
				hit = true
				continue
			}
			row := []string{}
			for _, l := range v {
				if l == lane {
					hit = true
					continue
				}
				row = append(row, l)
			}
			n.To[k] = row
		}
	}
	if f.Follow != nil {
		n.Follow = map[string]*string{}
		for k, v := range f.Follow {
			if v != nil && *v == lane {
				hit = true
				n.Follow[k] = nil
				continue
			}
			n.Follow[k] = v
		}
	}
	if f.Tones != nil {
		n.Tones = map[string]string{}
		for k, v := range f.Tones {
			if k == lane {
				hit = true
				continue
			}
			n.Tones[k] = v
		}
	}
	if !hit {
		return nil, false
	}
	return n, len(n.Steps) == 0
}
