package ops

// Task statuses (docs/SPEC-PROJECTS.md §2, SPEC-LFM §3.4): the per-book
// status registry ("marcações"), the checkbox parser shared by markdown
// tasks and board cards, compound markers `[<status><modifier>]` and the
// status-aware semantics of the task and card ops.
//
// A checkbox is `[` + one status character + an optional modifier + `]`,
// followed by a space, a tab or the end of the line. The status is any
// BMP character other than a line break, `[` or `]`; the modifier is one
// of `!` `?` `*` (importante, dúvida, destaque). `[x!]` is done and
// important; `[ !]` is to-do and important. Compound markers are a lumi
// extension: Obsidian shows them as text.

import (
	"encoding/json"
	"regexp"
	"unicode/utf8"
)

// Status types (Obsidian Tasks' types).
const (
	StatusTodo       = "TODO"
	StatusInProgress = "IN_PROGRESS"
	StatusDone       = "DONE"
	StatusCancelled  = "CANCELLED"
	StatusNonTask    = "NON_TASK"
)

// TaskStatus is one entry of a book's status registry (book_settings
// `task_statuses`, `.lumi/book.yaml` for local books).
type TaskStatus struct {
	Symbol string `json:"symbol"`         // one BMP character
	Name   string `json:"name"`           // pt-BR label
	Type   string `json:"type"`           // TODO | IN_PROGRESS | DONE | CANCELLED | NON_TASK
	Next   string `json:"next"`           // the symbol a click advances to
	Icon   string `json:"icon,omitempty"` // theme icon token
	Tone   string `json:"tone,omitempty"` // theme colour token
}

// Done reports whether the status counts as finished (agenda, burndown,
// sprint carry, issue progress): DONE and CANCELLED.
func (s TaskStatus) Done() bool { return s.Type == StatusDone || s.Type == StatusCancelled }

// IsTask reports whether the status has checkbox semantics (NON_TASK
// markers are callout-like bullets).
func (s TaskStatus) IsTask() bool { return s.Type != StatusNonTask }

// DefaultTaskStatuses is the registry of a book that never chose one
// (Obsidian Tasks custom statuses + the Minimal/ITS alternate checkboxes).
var DefaultTaskStatuses = []TaskStatus{
	{" ", "A fazer", StatusTodo, "/", "circle", "muted"}, // [ ] → [/] → [x] (SPEC-QUADRO-VIVO §9.1)
	{"x", "Feito", StatusDone, " ", "check", "success"},
	{"/", "Em andamento", StatusInProgress, "x", "half", "accent"},
	{"-", "Cancelado", StatusCancelled, " ", "cancel", "muted"},
	{">", "Adiado", StatusTodo, "x", "forward", "warning"},
	{"<", "Agendado", StatusTodo, "x", "calendar", "info"},
	{"!", "Importante", StatusTodo, "x", "alert", "danger"},
	{"?", "Dúvida", StatusTodo, "x", "question", "warning"},
	{"*", "Destaque", StatusNonTask, "*", "star", "warning"},
	{"\"", "Citação", StatusNonTask, "\"", "quote", "muted"},
	{"i", "Info", StatusNonTask, "i", "info", "info"},
	{"b", "Marcador", StatusNonTask, "b", "bookmark", "accent"},
	{"I", "Ideia", StatusNonTask, "I", "idea", "warning"},
	{"p", "Prós", StatusNonTask, "p", "thumbs-up", "success"},
	{"c", "Contras", StatusNonTask, "c", "thumbs-down", "danger"},
	{"l", "Local", StatusNonTask, "l", "pin", "info"},
}

// TaskModifier is a compound marker's second character.
type TaskModifier struct {
	Symbol string `json:"symbol"`
	Name   string `json:"name"`
	Icon   string `json:"icon"`
	Tone   string `json:"tone"`
}

// TaskModifiers are the three modifiers of compound markers (fixed).
var TaskModifiers = []TaskModifier{
	{"!", "Importante", "alert", "danger"},
	{"?", "Dúvida", "question", "warning"},
	{"*", "Destaque", "star", "warning"},
}

func isModifier(b byte) bool { return b == '!' || b == '?' || b == '*' }

// Checkbox is a parsed `[s]` / `[sm]` marker. Offsets are bytes into the
// string handed to ParseCheckbox.
type Checkbox struct {
	Symbol   string // the status character
	Modifier string // "" or one of ! ? *
	Box      int    // offset of the status character
	BoxLen   int    // its byte length
	End      int    // just past `]`
}

// ParseCheckbox reads a checkbox starting at s[i] == '['. It must be
// followed by a space, a tab or the end of s.
func ParseCheckbox(s string, i int) (Checkbox, bool) {
	if i >= len(s) || s[i] != '[' {
		return Checkbox{}, false
	}
	r, sz := utf8.DecodeRuneInString(s[i+1:])
	if sz == 0 || r == utf8.RuneError || r == '\n' || r == '\r' || r == '[' || r == ']' || r >= 0x10000 {
		return Checkbox{}, false
	}
	cb := Checkbox{Symbol: s[i+1 : i+1+sz], Box: i + 1, BoxLen: sz}
	j := i + 1 + sz
	if j < len(s) && isModifier(s[j]) && j+1 < len(s) && s[j+1] == ']' {
		cb.Modifier = s[j : j+1]
		j++
	}
	if j >= len(s) || s[j] != ']' {
		return Checkbox{}, false
	}
	j++
	if j < len(s) && s[j] != ' ' && s[j] != '\t' {
		return Checkbox{}, false
	}
	cb.End = j
	return cb, true
}

// StatusSet is a lookup over a registry.
type StatusSet struct {
	list  []TaskStatus
	bySym map[string]TaskStatus
}

// NewStatusSet indexes a registry (nil or empty = the defaults).
func NewStatusSet(list []TaskStatus) *StatusSet {
	if len(list) == 0 {
		list = DefaultTaskStatuses
	}
	s := &StatusSet{list: list, bySym: map[string]TaskStatus{}}
	for _, st := range list {
		if _, ok := s.bySym[st.Symbol]; !ok {
			s.bySym[st.Symbol] = st
		}
	}
	return s
}

var defaultStatusSet = NewStatusSet(nil)

// List returns the registry entries in order.
func (s *StatusSet) List() []TaskStatus { return s.list }

// Of resolves a symbol. `X` falls back to `x` (GFM); an unknown symbol is
// a TODO named after itself that advances to `x` (Obsidian Tasks).
func (s *StatusSet) Of(sym string) TaskStatus {
	if st, ok := s.bySym[sym]; ok {
		return st
	}
	if sym == "X" {
		if st, ok := s.bySym["x"]; ok {
			st.Symbol = "X"
			return st
		}
	}
	return TaskStatus{Symbol: sym, Name: sym, Type: StatusTodo, Next: "x"}
}

// Known reports whether sym is in the registry (or is the GFM `X`).
func (s *StatusSet) Known(sym string) bool {
	_, ok := s.bySym[sym]
	return ok || sym == "X"
}

// DoneSymbol and TodoSymbol are what task.toggle writes: the first DONE
// status (`x` by default) and the first TODO status (space by default).
func (s *StatusSet) DoneSymbol() string { return s.firstOf(StatusDone, "x") }
func (s *StatusSet) TodoSymbol() string { return s.firstOf(StatusTodo, " ") }

func (s *StatusSet) firstOf(typ, def string) string {
	if st, ok := s.bySym[def]; ok && st.Type == typ {
		return def
	}
	for _, st := range s.list {
		if st.Type == typ {
			return st.Symbol
		}
	}
	return def
}

// statuses is the registry of the planning context.
func (c *Ctx) statuses() *StatusSet {
	if len(c.TaskStatuses) == 0 {
		return defaultStatusSet
	}
	if c.statusSet == nil {
		c.statusSet = NewStatusSet(c.TaskStatuses)
	}
	return c.statusSet
}

var reStatusToken = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// ValidateTaskStatuses checks a registry before it is stored: 1–64
// entries, unique one-character symbols (BMP, not a line break, `[`,
// `]`), a known type, a name of 1–40 characters, `next` naming an entry,
// optional icon/tone tokens, and a DONE `x` and a TODO space so the
// toggle keeps its GFM meaning. It returns "" when the registry is valid.
func ValidateTaskStatuses(list []TaskStatus) string {
	if len(list) == 0 || len(list) > 64 {
		return "task_statuses needs 1 to 64 entries"
	}
	seen := map[string]bool{}
	for _, st := range list {
		if utf8.RuneCountInString(st.Symbol) != 1 {
			return "each symbol is one character"
		}
		if _, ok := ParseCheckbox("["+st.Symbol+"]", 0); !ok {
			return "invalid symbol " + st.Symbol
		}
		if seen[st.Symbol] {
			return "duplicate symbol " + st.Symbol
		}
		seen[st.Symbol] = true
		switch st.Type {
		case StatusTodo, StatusInProgress, StatusDone, StatusCancelled, StatusNonTask:
		default:
			return "unknown type " + st.Type
		}
		if n := utf8.RuneCountInString(st.Name); n == 0 || n > 40 {
			return "a name has 1 to 40 characters"
		}
		if st.Icon != "" && !reStatusToken.MatchString(st.Icon) {
			return "invalid icon " + st.Icon
		}
		if st.Tone != "" && !reStatusToken.MatchString(st.Tone) {
			return "invalid tone " + st.Tone
		}
	}
	for _, st := range list {
		if !seen[st.Next] {
			return "next " + st.Next + " is not a symbol of the registry"
		}
	}
	set := NewStatusSet(list)
	if set.Of(" ").Type != StatusTodo || !set.Known(" ") {
		return "the space status must exist and be TODO"
	}
	if set.Of("x").Type != StatusDone || !set.Known("x") {
		return "the x status must exist and be DONE"
	}
	return ""
}

// StatusView is the status part of reads (note.outline tasks, board.read
// cards, agenda items): present only when the marker is not plain GFM
// (` `, `x`, `X` without a modifier), so plain books read as before.
type StatusView struct {
	Symbol   string `json:"symbol"`
	Type     string `json:"type"`
	Modifier string `json:"modifier,omitempty"`
}

func statusView(set *StatusSet, sym, mod string) *StatusView {
	if mod == "" && (sym == " " || sym == "x" || sym == "X") {
		return nil
	}
	return &StatusView{Symbol: sym, Type: set.Of(sym).Type, Modifier: mod}
}

// statusEdits plans a status change on one line: the status character at
// line[box:box+boxLen], the modifier right after it (only when mod is
// not nil), and the ✅/❌ stamps when ctx.stamp (entering DONE stamps ✅,
// entering CANCELLED stamps ❌, leaving either removes its stamp).
// Offsets in the result are absolute (lineStart added).
func statusEdits(line string, lineStart, box, boxLen int, curSym, curMod, sym string, mod *string, from, to TaskStatus, ctx *Ctx) []Edit {
	var es []Edit
	if sym != curSym {
		es = append(es, Edit{lineStart + box, lineStart + box + boxLen, sym})
	}
	if mod != nil && *mod != curMod {
		p := lineStart + box + boxLen
		es = append(es, Edit{p, p + len(curMod), *mod})
	}
	if ctx.stamp() && from.Type != to.Type {
		m := metaOf(line)
		var ch MetaChange
		if to.Type == StatusDone && m.Done == "" {
			ch.Set.Done = nullable{Set: true, S: ctx.today()}
		} else if to.Type != StatusDone && m.Done != "" {
			ch.Set.Done = nullable{Set: true, Null: true}
		}
		if to.Type == StatusCancelled && m.Cancelled == "" {
			ch.Set.Cancelled = nullable{Set: true, S: ctx.today()}
		} else if to.Type != StatusCancelled && m.Cancelled != "" {
			ch.Set.Cancelled = nullable{Set: true, Null: true}
		}
		if le, _ := planLineMeta(line, ch); len(le) > 0 {
			es = append(es, shift(le, lineStart)...)
		}
	}
	return es
}

// statusArgs is the shared shape of task.setStatus / card.setStatus.
type statusArgs struct {
	Symbol   *string `json:"symbol"`
	Cycle    bool    `json:"cycle"`
	Modifier *string `json:"modifier"`
}

// target resolves the new symbol and modifier against the registry.
func (a statusArgs) target(set *StatusSet, cur string) (string, *string, *OpError) {
	if a.Symbol != nil && a.Cycle {
		return "", nil, errf(ErrInvalidArgs, "pass symbol or cycle, not both")
	}
	if a.Symbol == nil && !a.Cycle && a.Modifier == nil {
		return "", nil, errf(ErrInvalidArgs, "pass symbol, cycle or modifier")
	}
	sym := cur
	switch {
	case a.Symbol != nil:
		sym = *a.Symbol
		if utf8.RuneCountInString(sym) != 1 {
			return "", nil, errf(ErrInvalidArgs, "symbol is one character")
		}
		if _, ok := ParseCheckbox("["+sym+"]", 0); !ok {
			return "", nil, errf(ErrInvalidArgs, "invalid symbol %q", sym)
		}
		if !set.Known(sym) {
			return "", nil, errf(ErrInvalidArgs, "symbol %q is not in the book's task statuses", sym)
		}
	case a.Cycle:
		sym = set.Of(cur).Next
	}
	if a.Modifier != nil && *a.Modifier != "" && (len(*a.Modifier) != 1 || !isModifier((*a.Modifier)[0])) {
		return "", nil, errf(ErrInvalidArgs, "modifier is one of ! ? * (or empty to clear)")
	}
	return sym, a.Modifier, nil
}

func planTaskSetStatus(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Task LineAddr `json:"task"`
		statusArgs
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
	sym, mod, err := a.target(ctx.statuses(), ls[i].status)
	if err != nil {
		return nil, err
	}
	return withTaskFollow(text, ls, i, ctx, a.followArg)(planTaskStatusChange(text, ls, i, sym, mod, ctx))
}

func planCardSetStatus(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Card CardAddr `json:"card"`
		statusArgs
		followArg
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	b, err := needBoard(text, ctx)
	if err != nil {
		return nil, err
	}
	c, err := resolveCard(b, ctx, a.Card)
	if err != nil {
		return nil, err
	}
	set := ctx.statuses()
	cur := " "
	if c.HasCheckbox {
		cur = c.Status
	}
	sym, mod, err := a.target(set, cur)
	if err != nil {
		return nil, err
	}
	return withCardFollow(text, b, c, ctx, a.followArg, planCardStatusChange(b, c, sym, mod, ctx)), nil
}

// planCardStatusChange sets a card's status (a card without a checkbox
// gets `[<sym><mod>] `) with the same stamps and recurrence as tasks.
func planCardStatusChange(b *Board, c *Card, sym string, mod *string, ctx *Ctx) *Plan {
	set := ctx.statuses()
	first := firstLine(b, c)
	var es []Edit
	from := set.Of(" ")
	if c.HasCheckbox {
		from = set.Of(c.Status)
	}
	copyText, recurs := "", false
	if set.Of(sym).Type == StatusDone && !from.Done() {
		copyText, recurs = nextCardOccurrence(b, c, ctx.today())
	}
	sctx := ctx
	if recurs {
		sctx = ctx.stamped() // the completed occurrence keeps its ✅
	}
	if c.HasCheckbox {
		to := set.Of(sym)
		es = statusEdits(first, c.Start, c.CheckOffset-c.Start, c.CheckLen, c.Status, c.Modifier, sym, mod, from, to, sctx)
	} else {
		m := ""
		if mod != nil {
			m = *mod
		}
		es = append(es, Edit{c.TextStart, c.TextStart, "[" + sym + m + "] "})
		// stamps on the line as it will read after the insert
		to := set.Of(sym)
		if st := statusEdits(first, c.Start, 0, 0, sym, m, sym, nil, from, to, sctx); len(st) > 0 {
			es = append(es, st...)
		}
	}
	idx, recurred := c.Index, false
	if recurs {
		es = append(es, Edit{c.Start, c.Start, copyText + b.EOL})
		idx, recurred = c.Index+1, true
	}
	after := Apply(b.Text, mustNorm(b.Text, es))
	res := map[string]any{"checked": set.Of(sym).Done(), "card": cardAddrIn(after, b.Lanes[c.Lane].Title, c.Lane, idx)}
	if v := statusView(set, sym, modAfter(c.Modifier, mod)); v != nil {
		res["status"] = v
	}
	if recurred {
		res["next"] = cardAddrIn(after, b.Lanes[c.Lane].Title, c.Lane, c.Index)
	}
	return &Plan{Edits: es, Result: res}
}

func modAfter(cur string, mod *string) string {
	if mod != nil {
		return *mod
	}
	return cur
}

// cardDone reports whether a card's status counts as finished.
func (c *Ctx) cardDone(cd *Card) bool {
	return cd.HasCheckbox && c.statuses().Of(cd.Status).Done()
}
