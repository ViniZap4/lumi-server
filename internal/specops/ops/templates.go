package ops

// Templates and folder rules (docs/SPEC-TEMPLATES.md): the shared
// template renderer (`template.render`, vectors/templates), moment-style
// date formats with pt-BR names, folder rules (longest folder prefix
// wins), template path resolution, and the create path every op that
// makes a note from a template goes through (note.create, task.promote,
// card.promote, daily.open). Planners never read a clock: the date and
// time come from ctx.today / ctx.now.

import (
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// DefaultTemplatesFolder is the templates folder of a book that never
// chose one (book setting `templates.folder`).
const DefaultTemplatesFolder = "Modelos"

// MaxFolderRules bounds the book setting `rules`.
const MaxFolderRules = 50

// TemplatesConfig is the book setting `templates`.
type TemplatesConfig struct {
	Folder string `json:"folder"`
}

// FolderRule is one entry of the book setting `rules`.
type FolderRule struct {
	// Folder is a book-relative folder ("" = the book root, matches every note).
	Folder string `json:"folder"`
	// Template is the book path of the template new notes in the folder use.
	Template string `json:"template,omitempty"`
	// Name renders the file name ({{title}} = the name the user typed).
	Name string `json:"name,omitempty"`
	// Kind of the notes created in the folder: note | board | canvas.
	Kind string `json:"kind,omitempty"`
	// PromoteTarget marks the default folder of promoted tasks.
	PromoteTarget bool `json:"promote_target,omitempty"`
}

// TemplateNote is a template handed to a single-note planner
// (template.insert): the runner reads the note the args name.
type TemplateNote struct {
	Path string         `json:"path"`
	Text string         `json:"text"`
	Kind string         `json:"kind,omitempty"`
	Meta map[string]any `json:"meta,omitempty"` // external mode frontmatter
}

func (c *Ctx) templatesFolder() string {
	if c.Templates != nil {
		if f := strings.Trim(strings.TrimSpace(c.Templates.Folder), "/"); f != "" {
			return f
		}
	}
	return DefaultTemplatesFolder
}

var reCtxNow = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?`)

// clock is ctx.now's wall-clock time as HH:MM:SS, or "" without a clock.
func (c *Ctx) clock() string {
	m := reCtxNow.FindStringSubmatch(c.wallNow())
	if m == nil {
		return ""
	}
	h, _ := strconv.Atoi(m[2])
	mi, _ := strconv.Atoi(m[3])
	s := 0
	if m[4] != "" {
		s, _ = strconv.Atoi(m[4])
	}
	if h > 23 || mi > 59 || s > 59 {
		return ""
	}
	return m[2] + ":" + m[3] + ":" + pad2(s)
}

// ---- moment-style formats -------------------------------------------------------

var (
	reMomentTok = regexp.MustCompile(`\[[^\]]*\]|YYYY|YY|MMMM|MMM|MM|M|DD|D|dddd|ddd|HH|H|mm|ss`)
	ptMonths    = []string{"janeiro", "fevereiro", "março", "abril", "maio", "junho", "julho", "agosto", "setembro", "outubro", "novembro", "dezembro"}
	ptMonthsS   = []string{"jan", "fev", "mar", "abr", "mai", "jun", "jul", "ago", "set", "out", "nov", "dez"}
	ptDays      = []string{"domingo", "segunda-feira", "terça-feira", "quarta-feira", "quinta-feira", "sexta-feira", "sábado"}
	ptDaysS     = []string{"dom", "seg", "ter", "qua", "qui", "sex", "sáb"}
)

// FormatMoment renders a date (YYYY-MM-DD) and an optional clock
// (HH:MM or HH:MM:SS, "" = unknown) with a moment.js subset: YYYY YY
// MMMM MMM MM M DD D dddd ddd HH H mm ss and [literal], month and weekday
// names in pt-BR. ok is false when the date is invalid or the format
// needs a time and there is no clock.
func FormatMoment(date, clock, format string) (string, bool) {
	t, ok := parseDay(date)
	if !ok {
		return "", false
	}
	h, mi, s := 0, 0, 0
	hasClock := false
	if clock != "" {
		parts := strings.Split(clock, ":")
		if len(parts) < 2 || len(parts) > 3 {
			return "", false
		}
		var err error
		if h, err = strconv.Atoi(parts[0]); err != nil || h > 23 || h < 0 {
			return "", false
		}
		if mi, err = strconv.Atoi(parts[1]); err != nil || mi > 59 || mi < 0 {
			return "", false
		}
		if len(parts) == 3 {
			if s, err = strconv.Atoi(parts[2]); err != nil || s > 59 || s < 0 {
				return "", false
			}
		}
		hasClock = true
	}
	ok = true
	out := reMomentTok.ReplaceAllStringFunc(format, func(tok string) string {
		switch tok {
		case "YYYY":
			return strconv.Itoa(t.Year())
		case "YY":
			return pad2(t.Year() % 100)
		case "MMMM":
			return ptMonths[t.Month()-1]
		case "MMM":
			return ptMonthsS[t.Month()-1]
		case "MM":
			return pad2(int(t.Month()))
		case "M":
			return strconv.Itoa(int(t.Month()))
		case "DD":
			return pad2(t.Day())
		case "D":
			return strconv.Itoa(t.Day())
		case "dddd":
			return ptDays[t.Weekday()]
		case "ddd":
			return ptDaysS[t.Weekday()]
		case "HH", "H", "mm", "ss":
			if !hasClock {
				ok = false
				return tok
			}
			switch tok {
			case "HH":
				return pad2(h)
			case "H":
				return strconv.Itoa(h)
			case "mm":
				return pad2(mi)
			}
			return pad2(s)
		}
		return tok[1 : len(tok)-1]
	})
	if !ok {
		return "", false
	}
	return out, true
}

// ---- the renderer -------------------------------------------------------------

// TemplateVars are the values a template is rendered with.
type TemplateVars struct {
	Title string `json:"title"`
	// Date is the render date (YYYY-MM-DD): ctx.today, or the daily note's date.
	Date string `json:"date"`
	// Time is the clock (HH:MM[:SS]); "" = no clock: {{time}} and time
	// formats are left as written.
	Time string `json:"time,omitempty"`
	// DateFormat is the format of a bare {{date}} ("" = YYYY-MM-DD; the
	// daily format for daily notes).
	DateFormat string `json:"date_format,omitempty"`
	// Book is the book's name; "" = unknown: {{book}} is left as written.
	Book   string `json:"book,omitempty"`
	Folder string `json:"folder,omitempty"`
	Source string `json:"source,omitempty"`
	Task   string `json:"task,omitempty"`
	// Key and Project are a new issue's KEY-n and its project's title
	// (issue.create, card.promote into a project); "" = not an issue:
	// {{key}} / {{project}} are left as written.
	Key     string `json:"key,omitempty"`
	Project string `json:"project,omitempty"`
	// JSON escapes values for the inside of a JSON string (.canvas templates).
	JSON bool `json:"json,omitempty"`
}

var reTplVar = regexp.MustCompile(`\{\{([a-z]+)(:[^{}\r\n]*)?\}\}`)

// renderTemplate substitutes the placeholders of SPEC-TEMPLATES §2 in one
// pass (substituted values are never re-scanned) and removes every
// {{cursor}}; cursor is the byte offset of the first one in the output,
// or -1.
func renderTemplate(tpl string, v TemplateVars) (string, int) {
	var sb strings.Builder
	cursor := -1
	last := 0
	for _, m := range reTplVar.FindAllStringSubmatchIndex(tpl, -1) {
		name := tpl[m[2]:m[3]]
		hasFmt := m[4] >= 0
		f := ""
		if hasFmt {
			f = tpl[m[4]+1 : m[5]]
		}
		val, ok := "", true
		switch name {
		case "title", "book", "folder", "source", "task", "key", "project":
			if hasFmt {
				ok = false
				break
			}
			switch name {
			case "key":
				val, ok = v.Key, v.Key != ""
			case "project":
				val, ok = v.Project, v.Project != ""
			case "title":
				val = v.Title
			case "book":
				val, ok = v.Book, v.Book != ""
			case "folder":
				val = v.Folder
			case "source":
				val = v.Source
			case "task":
				val = v.Task
			}
			if ok && v.JSON {
				val = jsQuote(val)
				val = val[1 : len(val)-1]
			}
		case "date":
			if f == "" {
				f = v.DateFormat
				if f == "" {
					f = "YYYY-MM-DD"
				}
			}
			val, ok = FormatMoment(v.Date, v.Time, f)
		case "time":
			if f == "" {
				f = "HH:mm"
			}
			if v.Time == "" {
				ok = false
				break
			}
			val, ok = FormatMoment(v.Date, v.Time, f)
		case "cursor":
			if hasFmt {
				ok = false
				break
			}
			sb.WriteString(tpl[last:m[0]])
			if cursor < 0 {
				cursor = sb.Len()
			}
			last = m[1]
			continue
		default:
			ok = false
		}
		if !ok {
			continue // left as written
		}
		sb.WriteString(tpl[last:m[0]])
		sb.WriteString(val)
		last = m[1]
	}
	sb.WriteString(tpl[last:])
	return sb.String(), cursor
}

// RenderTemplate renders a template (the `template.render` function of
// SPEC-TEMPLATES §2). cursor is the UTF-16 offset of the first
// {{cursor}} in the output, or -1.
func RenderTemplate(tpl string, v TemplateVars) (string, int) {
	out, c := renderTemplate(tpl, v)
	if c >= 0 {
		c = Utf16Len(out[:c])
	}
	return out, c
}

// SanitizeFileName makes a rendered name safe as a file name: `/`, `\`
// and `:` become `-`; `* ? " < > | [ ] # ^` and control characters are
// dropped; whitespace runs collapse to one space; leading dots and
// surrounding spaces are trimmed; at most 120 characters (runes).
func SanitizeFileName(s string) string {
	var sb strings.Builder
	for _, r := range s {
		switch {
		case r == '/' || r == '\\' || r == ':':
			sb.WriteByte('-')
		case strings.ContainsRune(`*?"<>|[]#^`, r) || r < 0x20 || r == 0x7f:
		case unicode.IsSpace(r):
			sb.WriteByte(' ')
		default:
			sb.WriteRune(r)
		}
	}
	out := strings.Join(strings.Fields(sb.String()), " ")
	out = strings.TrimLeft(out, ". ")
	if utf8.RuneCountInString(out) > 120 {
		out = string([]rune(out)[:120])
	}
	return strings.TrimRight(out, " .")
}

// RuleFileName renders a rule's `name` pattern for a note titled
// v.Title; an empty result falls back to the sanitised title.
func RuleFileName(pattern string, v TemplateVars) string {
	v.JSON = false
	out, _ := renderTemplate(pattern, v)
	if n := SanitizeFileName(out); n != "" {
		return n
	}
	return SanitizeFileName(v.Title)
}

// ---- folder rules ------------------------------------------------------------

func ruleFolder(f string) string { return strings.Trim(strings.TrimSpace(f), "/") }

// MatchRule is the index of the rule for notes created in folder dir
// (book-relative, "" = root): the longest matching folder prefix (whole
// segments, canonically equivalent under NFC), the first on a tie; -1
// when none matches. Notes inside the templates folder match no rule.
func MatchRule(rules []FolderRule, dir, templatesFolder string) int {
	dir = NFDKey(strings.Trim(dir, "/"))
	if dir == "." {
		dir = ""
	}
	if tf := NFDKey(strings.Trim(templatesFolder, "/")); tf != "" && (dir == tf || strings.HasPrefix(dir, tf+"/")) {
		return -1
	}
	best, bestLen := -1, -1
	for i, r := range rules {
		f := NFDKey(ruleFolder(r.Folder))
		if f == "" || dir == f || strings.HasPrefix(dir, f+"/") {
			if len(f) > bestLen {
				best, bestLen = i, len(f)
			}
		}
	}
	return best
}

// PromoteRule is the index of the rule marked promote_target, or -1.
func PromoteRule(rules []FolderRule) int {
	for i, r := range rules {
		if r.PromoteTarget {
			return i
		}
	}
	return -1
}

func (c *Ctx) matchRule(dir string) *FolderRule {
	if i := MatchRule(c.Rules, dir, c.templatesFolder()); i >= 0 {
		r := c.Rules[i]
		r.Folder = ruleFolder(r.Folder)
		return &r
	}
	return nil
}

// ValidBookFolder reports whether p is a safe book-relative folder or
// file path: no empty, `.`/`..` or hidden segments, no backslash or NUL,
// at most 256 bytes. "" (the root) is valid.
func ValidBookFolder(p string) bool {
	p = strings.Trim(p, "/")
	if p == "" {
		return true
	}
	if len(p) > 256 || strings.ContainsAny(p, "\\\x00\r\n") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".") {
			return false
		}
	}
	return true
}

// TemplateSettingsError is a refused templates folder or rule.
type TemplateSettingsError struct {
	Rule    int // index of the bad rule, -1 for the templates folder or the list
	Message string
}

func (e *TemplateSettingsError) Error() string { return e.Message }

// NormalizeTemplateSettings validates and normalises the book settings
// `templates.folder` and `rules` (SPEC-TEMPLATES §3): folders trimmed of
// slashes, a template without an extension gets `.md`, kinds checked
// against the template's extension, at most 50 rules, unique folders, at
// most one promote target. The server's PATCH settings and the TUI's
// `.lumi/book.yaml` reader share it.
func NormalizeTemplateSettings(folder string, rules []FolderRule) (string, []FolderRule, error) {
	folder = ruleFolder(folder)
	if folder != "" && !ValidBookFolder(folder) {
		return "", nil, &TemplateSettingsError{-1, "invalid templates folder"}
	}
	if len(rules) > MaxFolderRules {
		return "", nil, &TemplateSettingsError{-1, "at most 50 folder rules"}
	}
	out := make([]FolderRule, 0, len(rules))
	seen := map[string]bool{}
	promote := false
	for i, r := range rules {
		bad := func(msg string) error { return &TemplateSettingsError{i, "rule " + strconv.Itoa(i+1) + ": " + msg} }
		r.Folder = ruleFolder(r.Folder)
		if !ValidBookFolder(r.Folder) {
			return "", nil, bad("invalid folder")
		}
		k := NFDKey(r.Folder)
		if seen[k] {
			return "", nil, bad("duplicate folder")
		}
		seen[k] = true
		r.Template = strings.TrimSpace(r.Template)
		tkind := ""
		if r.Template != "" {
			r.Template = strings.TrimPrefix(r.Template, "/")
			low := strings.ToLower(r.Template)
			switch {
			case strings.HasSuffix(low, ".canvas"):
				tkind = "canvas"
			case strings.HasSuffix(low, ".md"):
			default:
				r.Template += ".md"
			}
			if !ValidBookFolder(r.Template) || len(r.Template) > 512 {
				return "", nil, bad("invalid template path")
			}
		}
		r.Name = strings.TrimSpace(r.Name)
		if len(r.Name) > 200 || strings.ContainsAny(r.Name, "\r\n\x00") {
			return "", nil, bad("invalid name pattern")
		}
		r.Kind = strings.TrimSpace(r.Kind)
		switch r.Kind {
		case "", "note", "board":
			if tkind == "canvas" && r.Kind != "" {
				return "", nil, bad("a .canvas template makes canvases")
			}
		case "canvas":
			if r.Template != "" && tkind != "canvas" {
				return "", nil, bad("a canvas rule needs a .canvas template")
			}
		default:
			return "", nil, bad("kind is note, board or canvas")
		}
		if r.PromoteTarget {
			if promote {
				return "", nil, bad("only one folder can be the promote target")
			}
			promote = true
		}
		out = append(out, r)
	}
	return folder, out, nil
}

// ---- template resolution ---------------------------------------------------------

// TemplateCandidates lists the book paths a `template` argument may name,
// in lookup order: a path with a `/` is a book path; a bare name is
// looked up in the templates folder, then at the book root. Without an
// extension `.md` is tried before `.canvas`.
func TemplateCandidates(arg string, ctx Ctx) ([]string, *OpError) {
	arg = strings.TrimSpace(arg)
	if arg == "" || reBadPath.MatchString(arg) || strings.ContainsAny(arg, "\x00") {
		return nil, errf(ErrInvalidArgs, "invalid template %q", arg)
	}
	withExt := func(p string) []string {
		low := strings.ToLower(p)
		if strings.HasSuffix(low, ".md") || strings.HasSuffix(low, ".canvas") {
			return []string{p}
		}
		return []string{p + ".md", p + ".canvas"}
	}
	if strings.Contains(arg, "/") {
		return withExt(arg), nil
	}
	return append(withExt(ctx.templatesFolder()+"/"+arg), withExt(arg)...), nil
}

func resolveTemplate(in *MultiIn, arg string, ctx *Ctx) (string, NoteIn, *OpError) {
	cands, err := TemplateCandidates(arg, *ctx)
	if err != nil {
		return "", NoteIn{}, err
	}
	for _, p := range cands {
		if n, ok := in.Notes[p]; ok {
			return p, n, nil
		}
	}
	e := errf(ErrNotFound, "template %q not found", arg)
	e.Details = map[string]any{"template": arg}
	return "", NoteIn{}, e
}

// templateParts splits a template note into its body, its frontmatter
// (cleaned: id, created_at and updated_at dropped; a `title` kept only
// when it holds a placeholder, since a literal title is the template's
// own name) and its kind.
func templateParts(p string, n NoteIn, ctx *Ctx) (body string, meta map[string]any, kind string) {
	kind = n.Kind
	if strings.HasSuffix(strings.ToLower(p), ".canvas") {
		return n.Text, nil, "canvas"
	}
	var raw map[string]any
	if ctx.inline() {
		body = n.Text
		if b := findFrontmatter(n.Text); b.ok {
			raw = ReadFrontmatter(n.Text)
			body = n.Text[b.end:]
		}
		if kind == "" && IsKanbanText(n.Text) {
			kind = "board"
		}
	} else {
		body, raw = n.Text, n.Meta
		if kind == "" && raw["kanban-plugin"] != nil {
			kind = "board"
		}
	}
	if kind == "" {
		kind = "markdown"
	}
	for k, v := range raw {
		switch k {
		case "id", "created_at", "updated_at":
			continue
		case "title":
			if s, ok := v.(string); !ok || !strings.Contains(s, "{{") {
				continue
			}
		}
		if meta == nil {
			meta = map[string]any{}
		}
		meta[k] = v
	}
	return body, meta, kind
}

// renderMeta renders the placeholders of every string value (lists and
// flat maps included); values lumi cannot write back are dropped.
func renderMeta(meta map[string]any, v TemplateVars) map[string]any {
	v.JSON = false
	r := func(s string) string { out, _ := renderTemplate(s, v); return out }
	out := map[string]any{}
	for k, val := range meta {
		switch x := val.(type) {
		case string:
			val = r(x)
		case []any:
			c := make([]any, len(x))
			for i, it := range x {
				if s, ok := it.(string); ok {
					it = r(s)
				}
				c[i] = it
			}
			val = c
		case map[string]any:
			c := map[string]any{}
			for mk, it := range x {
				if s, ok := it.(string); ok {
					it = r(s)
				}
				c[mk] = it
			}
			val = c
		}
		if _, ok := renderMetaKey(k, val, "\n"); ok {
			out[k] = val
		}
	}
	return out
}

// mergeMeta is the template's frontmatter overridden by the op's own
// keys; `tags` are the union (template first).
func mergeMeta(tpl, own map[string]any) map[string]any {
	if len(tpl) == 0 && len(own) == 0 {
		return nil
	}
	out := map[string]any{}
	for k, v := range tpl {
		out[k] = v
	}
	for k, v := range own {
		if k == "tags" {
			if t, ok := out["tags"]; ok {
				out["tags"] = unionList(t, v)
				continue
			}
		}
		out[k] = v
	}
	return out
}

func asList(v any) []any {
	switch x := v.(type) {
	case []any:
		return x
	case []string:
		out := make([]any, len(x))
		for i := range x {
			out[i] = x[i]
		}
		return out
	case nil:
		return nil
	}
	return []any{v}
}

func unionList(a, b any) []any {
	out := []any{}
	seen := map[any]bool{}
	for _, v := range append(asList(a), asList(b)...) {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func checkTemplateMeta(m map[string]any) *OpError {
	if len(m) > 64 {
		return errf(ErrInvalidArgs, "the frontmatter has more than 64 keys")
	}
	size := 0
	for k, v := range m {
		s, _ := renderMetaKey(k, v, "\n")
		size += len(s)
	}
	if size > 8192 {
		return errf(ErrInvalidArgs, "the frontmatter exceeds 8 KB")
	}
	return nil
}

// ---- creating a note from a template -------------------------------------------

type tplCreate struct {
	path      string // final path, extension included
	kind      string // markdown | board | canvas
	tplPath   string
	tpl       *NoteIn // nil: no template
	vars      TemplateVars
	extra     string         // appended after the rendered body (markdown, board)
	fallback  string         // the body without a template
	own       map[string]any // the op's own frontmatter (wins)
	needBoard bool           // ensure kanban-plugin: board
}

// build is the create step and the caret ({{cursor}}) as a UTF-16 offset
// in the new note's text (-1 when the template has none).
func (c tplCreate) build(ctx *Ctx) (rawStep, int, *OpError) {
	body, cur := c.fallback, -1
	meta := c.own
	if c.tpl != nil {
		tb, tmeta, _ := templateParts(c.tplPath, *c.tpl, ctx)
		v := c.vars
		v.JSON = c.kind == "canvas"
		body, cur = renderTemplate(tb, v)
		meta = mergeMeta(renderMeta(tmeta, c.vars), c.own)
	}
	if c.extra != "" {
		if strings.TrimSpace(body) == "" {
			body = c.extra
		} else {
			trimmed := strings.TrimRight(body, "\r\n")
			if cur > len(trimmed) {
				cur = len(trimmed)
			}
			body = trimmed + "\n\n" + c.extra
		}
	}
	if c.kind == "canvas" {
		meta = nil
	} else if c.needBoard && meta["kanban-plugin"] == nil && !IsKanbanText(body) {
		m := map[string]any{"kanban-plugin": "board"}
		for k, v := range meta {
			m[k] = v
		}
		meta = m
	}
	if err := checkTemplateMeta(meta); err != nil {
		return rawStep{}, -1, err
	}
	st := createStep(c.path, c.kind, body, meta, ctx)
	if cur >= 0 {
		full := body
		if len(st.edits) > 0 {
			full = st.edits[0].Insert
		}
		// meta is only ever inserted before the body (the template's
		// frontmatter was split off), so the caret moves by its length
		cur = Utf16Len(full) - Utf16Len(body) + Utf16Len(body[:cur])
	}
	return st, cur, nil
}

func (c *Ctx) templateVars(title, folder string) TemplateVars {
	return TemplateVars{Title: title, Date: c.today(), Time: c.clock(), Book: c.Book, Folder: folder}
}

func dirOfPath(p string) string {
	d := path.Dir(p)
	if d == "." || d == "/" {
		return ""
	}
	return d
}

func extKind(kind string) string {
	if kind == "canvas" {
		return ".canvas"
	}
	return ".md"
}

func argKind(k string) (string, *OpError) {
	switch k {
	case "":
		return "", nil
	case "note", "markdown":
		return "markdown", nil
	case "board", "canvas":
		return k, nil
	}
	return "", errf(ErrInvalidArgs, "kind is note, board or canvas")
}

func sortedKeys(m map[string]NoteIn) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
