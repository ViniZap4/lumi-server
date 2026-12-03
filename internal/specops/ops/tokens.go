package ops

// Inline metadata tokens on a card or task line (SPEC-OPS §5.4; Q11 (a)).
// Readers accept every form; writers emit the canonical one.
//
//	field     canonical        also read
//	due       @{2026-12-05}    [due:: 2026-12-05], 📅 2026-12-05
//	time      @@{14:00}
//	priority  #p1 .. #p3
//	tags      #tag
//	assignee  @user
//	est       [est:: 3]
//	created   ➕ 2026-11-20
//	done      ✅ 2026-11-26
//	block id  ^k3f9a1          (last token of the first line)

import (
	"regexp"
	"strconv"
	"strings"
)

// Token is one recognised token on a line; offsets are bytes into the line.
type Token struct {
	Field      string // due|time|priority|tag|assignee|est|created|done|id
	Value      string
	Start, End int // the whole token
	VStart     int // the value span
	VEnd       int
}

var (
	reTokDue      = regexp.MustCompile(`@\{(\d{4}-\d{2}-\d{2})\}`)
	reTokDueDV    = regexp.MustCompile(`\[due::[ \t]*(\d{4}-\d{2}-\d{2})[ \t]*\]`)
	reTokDueEmoji = regexp.MustCompile(`📅[ \t]*(\d{4}-\d{2}-\d{2})`)
	reTokTime     = regexp.MustCompile(`@@\{(\d{1,2}:\d{2})\}`)
	reTokEst      = regexp.MustCompile(`\[est::[ \t]*([0-9]+(?:\.[0-9]+)?)[ \t]*\]`)
	reTokDone     = regexp.MustCompile(`✅[ \t]*(\d{4}-\d{2}-\d{2})`)
	reTokCreated  = regexp.MustCompile(`➕[ \t]*(\d{4}-\d{2}-\d{2})`)
	reTokCancel   = regexp.MustCompile(`❌[ \t]*(\d{4}-\d{2}-\d{2})`)
	reTokTag      = regexp.MustCompile(`#([\p{L}\p{N}_/-]+)`)
	reTokUser     = regexp.MustCompile(`@([A-Za-z0-9_][A-Za-z0-9_.-]*)`)
	reTokID       = regexp.MustCompile(`[ \t]\^([A-Za-z0-9-]+)[ \t]*$`)
	rePriority    = regexp.MustCompile(`^p[1-3]$`)
	reTagValue    = regexp.MustCompile(`^[\p{L}\p{N}_/-]+$`)
	reUserValue   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
	reTimeValue   = regexp.MustCompile(`^\d{1,2}:\d{2}$`)
)

func tokBoundary(line string, i int) bool {
	return i == 0 || line[i-1] == ' ' || line[i-1] == '\t'
}

// ParseTokens scans a single line. Tokens inside `code` spans are ignored.
func ParseTokens(line string) []Token {
	masked := maskCode(line)
	var out []Token
	taken := make([]bool, len(line)+1)
	add := func(field string, re *regexp.Regexp, needBoundary bool) {
		for _, m := range re.FindAllStringSubmatchIndex(masked, -1) {
			if needBoundary && !tokBoundary(line, m[0]) {
				continue
			}
			if taken[m[0]] {
				continue
			}
			for k := m[0]; k < m[1]; k++ {
				taken[k] = true
			}
			out = append(out, Token{Field: field, Value: line[m[2]:m[3]], Start: m[0], End: m[1], VStart: m[2], VEnd: m[3]})
		}
	}
	if m := reTokID.FindStringSubmatchIndex(masked); m != nil {
		for k := m[0] + 1; k < m[1]; k++ {
			taken[k] = true
		}
		out = append(out, Token{Field: "id", Value: line[m[2]:m[3]], Start: m[0] + 1, End: m[3], VStart: m[2], VEnd: m[3]})
	}
	add("time", reTokTime, true)
	add("due", reTokDue, true)
	add("due", reTokDueDV, true)
	add("due", reTokDueEmoji, true)
	add("est", reTokEst, true)
	add("done", reTokDone, true)
	add("created", reTokCreated, true)
	add("cancelled", reTokCancel, true)
	for _, m := range reTokTag.FindAllStringSubmatchIndex(masked, -1) {
		if !tokBoundary(line, m[0]) || taken[m[0]] {
			continue
		}
		v := line[m[2]:m[3]]
		f := "tag"
		if rePriority.MatchString(v) {
			f = "priority"
		}
		out = append(out, Token{Field: f, Value: v, Start: m[0], End: m[1], VStart: m[2], VEnd: m[3]})
	}
	for _, m := range reTokUser.FindAllStringSubmatchIndex(masked, -1) {
		if !tokBoundary(line, m[0]) || taken[m[0]] {
			continue
		}
		// `@user` must not be an email-ish or a date token.
		if m[1] < len(line) && line[m[1]] == '{' {
			continue
		}
		v := strings.TrimRight(line[m[2]:m[3]], ".-")
		out = append(out, Token{Field: "assignee", Value: v, Start: m[0], End: m[2] + len(v), VStart: m[2], VEnd: m[2] + len(v)})
	}
	sortTokens(out)
	return out
}

func sortTokens(t []Token) {
	for i := 1; i < len(t); i++ {
		for j := i; j > 0 && t[j].Start < t[j-1].Start; j-- {
			t[j], t[j-1] = t[j-1], t[j]
		}
	}
}

// maskCode replaces the contents of `code` spans with spaces (same length).
func maskCode(s string) string {
	if !strings.Contains(s, "`") {
		return s
	}
	b := []byte(s)
	in := false
	for i := range b {
		if b[i] == '`' {
			in = !in
			continue
		}
		if in {
			b[i] = ' '
		}
	}
	return string(b)
}

// CardMeta is the typed view of a line's tokens (board.read, filters).
type CardMeta struct {
	Due       string   `json:"due,omitempty"`
	Time      string   `json:"time,omitempty"`
	Priority  string   `json:"priority,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	Assignees []string `json:"assignees,omitempty"`
	Est       *float64 `json:"est,omitempty"`
	Created   string   `json:"created,omitempty"`
	Done      string   `json:"done,omitempty"`
	Cancelled string   `json:"cancelled,omitempty"`
	ID        string   `json:"id,omitempty"`
}

func metaOf(line string) CardMeta {
	var m CardMeta
	for _, t := range ParseTokens(line) {
		switch t.Field {
		case "due":
			if m.Due == "" {
				m.Due = t.Value
			}
		case "time":
			m.Time = t.Value
		case "priority":
			m.Priority = t.Value
		case "tag":
			m.Tags = append(m.Tags, t.Value)
		case "assignee":
			m.Assignees = append(m.Assignees, t.Value)
		case "est":
			if f, err := strconv.ParseFloat(t.Value, 64); err == nil {
				m.Est = &f
			}
		case "created":
			m.Created = t.Value
		case "done":
			m.Done = t.Value
		case "cancelled":
			m.Cancelled = t.Value
		case "id":
			m.ID = t.Value
		}
	}
	return m
}

func (m CardMeta) isZero() bool {
	return m.Due == "" && m.Time == "" && m.Priority == "" && len(m.Tags) == 0 && len(m.Assignees) == 0 &&
		m.Est == nil && m.Created == "" && m.Done == "" && m.Cancelled == "" && m.ID == ""
}

// MetaChange is card.setMeta / task meta args.
type MetaChange struct {
	Set struct {
		Due      nullable `json:"due"`
		Time     nullable `json:"time"`
		Priority nullable `json:"priority"`
		Est      nullable `json:"est"`
		Created  nullable `json:"created"`
		Done     nullable `json:"done"`
		// Cancelled is the ❌ stamp (status changes; not a card.setMeta arg).
		Cancelled nullable `json:"-"`
	} `json:"set"`
	Tags      *addRemove `json:"tags,omitempty"`
	Assignees *addRemove `json:"assignees,omitempty"`
}

type addRemove struct {
	Add    []string `json:"add,omitempty"`
	Remove []string `json:"remove,omitempty"`
}

// nullable is a JSON value that may be null (unset) or a scalar.
type nullable struct {
	Set  bool // present in the args (null included)
	Null bool
	S    string
}

func (n *nullable) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	n.Set = true
	if s == "null" {
		n.Null = true
		return nil
	}
	if strings.HasPrefix(s, `"`) {
		v, err := strconv.Unquote(s)
		if err != nil {
			return err
		}
		n.S = v
		return nil
	}
	if _, err := strconv.ParseFloat(s, 64); err != nil {
		return err
	}
	n.S = s
	return nil
}

func formatEst(s string) string {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return s
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

// tokenText renders a canonical token.
func tokenText(field, v string) string {
	switch field {
	case "due":
		return "@{" + v + "}"
	case "time":
		return "@@{" + v + "}"
	case "priority":
		return "#" + v
	case "tag":
		return "#" + v
	case "assignee":
		return "@" + v
	case "est":
		return "[est:: " + formatEst(v) + "]"
	case "created":
		return "➕ " + v
	case "done":
		return "✅ " + v
	case "cancelled":
		return "❌ " + v
	}
	return ""
}

// tokenRemoval is the range that removes token t from line, eating one
// adjacent space so no double space is left behind.
func tokenRemoval(line string, t Token) (int, int) {
	s, e := t.Start, t.End
	if s > 0 && (line[s-1] == ' ' || line[s-1] == '\t') {
		return s - 1, e
	}
	if e < len(line) && (line[e] == ' ' || line[e] == '\t') {
		return s, e + 1
	}
	return s, e
}

// appendPoint is where new tokens go on a line: before a trailing ` ^id`
// and trailing whitespace.
func appendPoint(line string) int {
	p := len(strings.TrimRight(line, " \t"))
	if m := reTokID.FindStringIndex(maskCode(line)); m != nil {
		p = len(strings.TrimRight(line[:m[0]], " \t"))
	}
	return p
}

// planLineMeta plans token edits on one line (offsets relative to the line).
func planLineMeta(line string, ch MetaChange) ([]Edit, *OpError) {
	toks := ParseTokens(line)
	find := func(field string) *Token {
		for i := range toks {
			if toks[i].Field == field {
				return &toks[i]
			}
		}
		return nil
	}
	var edits []Edit
	var appends []string
	scalar := func(field string, n *nullable) *OpError {
		if !n.Set {
			return nil
		}
		if !n.Null {
			switch field {
			case "due", "created", "done", "cancelled":
				if !isoDate(n.S) {
					return errf(ErrInvalidArgs, "%s must be YYYY-MM-DD", field)
				}
			case "time":
				if !reTimeValue.MatchString(n.S) {
					return errf(ErrInvalidArgs, "time must be HH:MM")
				}
			case "priority":
				if !rePriority.MatchString(n.S) {
					return errf(ErrInvalidArgs, "priority must be p1, p2 or p3")
				}
			case "est":
				f, err := strconv.ParseFloat(n.S, 64)
				if err != nil || f < 0 {
					return errf(ErrInvalidArgs, "est must be a non-negative number")
				}
			}
		}
		t := find(field)
		switch {
		case n.Null && t != nil:
			s, e := tokenRemoval(line, *t)
			edits = append(edits, Edit{s, e, ""})
		case n.Null:
		case t != nil:
			v := n.S
			if field == "est" {
				v = formatEst(v)
			}
			if e, ok := DiffRange(line[t.VStart:t.VEnd], v, t.VStart); ok {
				edits = append(edits, e)
			}
		default:
			appends = append(appends, tokenText(field, n.S))
		}
		return nil
	}
	if err := scalar("due", &ch.Set.Due); err != nil {
		return nil, err
	}
	if err := scalar("time", &ch.Set.Time); err != nil {
		return nil, err
	}
	if err := scalar("priority", &ch.Set.Priority); err != nil {
		return nil, err
	}
	list := func(field string, ar *addRemove, valid *regexp.Regexp) *OpError {
		if ar == nil {
			return nil
		}
		have := map[string]*Token{}
		for i := range toks {
			if toks[i].Field == field {
				have[strings.ToLower(toks[i].Value)] = &toks[i]
			}
		}
		for _, v := range ar.Remove {
			if t := have[strings.ToLower(strings.TrimLeft(v, "#@"))]; t != nil {
				s, e := tokenRemoval(line, *t)
				edits = append(edits, Edit{s, e, ""})
				delete(have, strings.ToLower(t.Value))
			}
		}
		for _, v := range ar.Add {
			v = strings.TrimLeft(v, "#@")
			if !valid.MatchString(v) || (field == "tag" && rePriority.MatchString(v)) {
				return errf(ErrInvalidArgs, "invalid %s %q", field, v)
			}
			if have[strings.ToLower(v)] == nil {
				appends = append(appends, tokenText(field, v))
				have[strings.ToLower(v)] = &Token{Value: v}
			}
		}
		return nil
	}
	if err := list("tag", ch.Tags, reTagValue); err != nil {
		return nil, err
	}
	if err := list("assignee", ch.Assignees, reUserValue); err != nil {
		return nil, err
	}
	for _, f := range []struct {
		name string
		n    *nullable
	}{{"est", &ch.Set.Est}, {"created", &ch.Set.Created}, {"done", &ch.Set.Done}, {"cancelled", &ch.Set.Cancelled}} {
		if err := scalar(f.name, f.n); err != nil {
			return nil, err
		}
	}
	if len(appends) > 0 {
		p := appendPoint(line)
		ins := strings.Join(appends, " ")
		if p > 0 {
			ins = " " + ins
		}
		// A removal that ends exactly at p would leave two touching edits;
		// they stay disjoint (deletion [s,p) then insert at p).
		edits = append(edits, Edit{p, p, ins})
	}
	return trimEdits(line, mergeTouching(line, edits)), nil
}

// mergeTouching sorts edits and fuses an insert that touches a deletion
// end (or two removals that overlap through a shared space).
func mergeTouching(text string, edits []Edit) []Edit {
	if len(edits) < 2 {
		return edits
	}
	es := append([]Edit(nil), edits...)
	for i := 1; i < len(es); i++ {
		for j := i; j > 0 && (es[j].From < es[j-1].From || (es[j].From == es[j-1].From && es[j].To < es[j-1].To)); j-- {
			es[j], es[j-1] = es[j-1], es[j]
		}
	}
	out := []Edit{es[0]}
	for _, e := range es[1:] {
		last := &out[len(out)-1]
		if e.From <= last.To {
			// overlap or touch: fuse into one replacement over the union.
			to := max(last.To, e.To)
			// keep text between that neither edit covers (none when touching)
			last.Insert = last.Insert + e.Insert
			last.To = to
			continue
		}
		out = append(out, e)
	}
	return out
}

func shift(edits []Edit, by int) []Edit {
	for i := range edits {
		edits[i].From += by
		edits[i].To += by
	}
	return edits
}

// trimEdits trims every edit to its own common prefix/suffix (DiffRange)
// and drops edits that change nothing.
func trimEdits(text string, edits []Edit) []Edit {
	var out []Edit
	for _, e := range edits {
		if e.From == e.To {
			if e.Insert != "" {
				out = append(out, e)
			}
			continue
		}
		if t, ok := DiffRange(text[e.From:e.To], e.Insert, e.From); ok {
			out = append(out, t)
		}
	}
	return out
}
