package ops

// Typed properties (docs/SPEC-PROPRIEDADES.md): which editor a frontmatter
// key gets (PropResolve: built-in issue fields, the book's `properties:`
// schema, well-known keys, inference from the value), how a note
// reference reads (NoteRef) and how a typed date reads (ParseDateInput).
// Pure; vectors/props/cases.json holds every port to it.

import (
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The property types.
const (
	PropText        = "text"
	PropNumber      = "number"
	PropDate        = "date"
	PropDatetime    = "datetime"
	PropCheckbox    = "checkbox"
	PropList        = "list"
	PropTags        = "tags"
	PropSelect      = "select"
	PropMultiselect = "multiselect"
	PropPerson      = "person"
	PropNote        = "note"
	PropStatus      = "status"
	PropLinks       = "links"  // an issue's external links (SPEC-PROJECTS §3.4): built-in only
	PropRaw         = "raw"    // a map or nested value: shown read-only as YAML
	PropHidden      = "hidden" // never a row (identity, op-owned or structural)
)

// PropTypes are the types a schema may name.
var PropTypes = map[string]bool{
	PropText: true, PropNumber: true, PropDate: true, PropDatetime: true, PropCheckbox: true, PropList: true,
	PropTags: true, PropSelect: true, PropMultiselect: true, PropPerson: true, PropNote: true,
}

// PropDesc is the resolved type of one key.
type PropDesc struct {
	Type string `json:"type"`
	// Multi: a list of persons or notes (multiselect, list and tags are lists by type).
	Multi bool `json:"multi,omitempty"`
	// Source: builtin | schema | known | inferred | default.
	Source string `json:"source"`
	// Options: a select's fixed set (schema), or the registry it reads
	// (`registry:issue_statuses`, `registry:issue_types`, `registry:priority`).
	Options []string `json:"options,omitempty"`
	// ReadOnly: shown, never edited here (a raw value, a non-ASCII key).
	ReadOnly bool `json:"readonly,omitempty"`
}

// PropCtx is what resolution reads.
type PropCtx struct {
	Issue  bool           // the note is an issue (`lumi: issue`)
	Schema map[string]any // the book settings' `properties:` (may be nil)
	Notes  []string       // the book's note paths (book-relative, `.md` kept)
}

// hiddenKeys never show as property rows: identity, op-owned and structural keys.
var hiddenKeys = map[string]bool{
	"id": true, "title": true, "lumi": true, "key": true, "rank": true, "trail": true, "carried": true, "closed_at": true,
	"released_at": true, "released_key": true, "created_at": true, "updated_at": true, "scope": true, "filter": true,
	"rules": true, "legacy": true, "legacy_key": true, "legacy_workflow": true, "kanban-plugin": true, "columns": true,
	"workflow": true, "cadence": true, "lumi-wip": true, "lumi-view": true, "lumi-flow": true,
}

// propIssueFields are the built-in fields of an issue (SPEC-PROJECTS-V2 §3, `issue.set`).
var propIssueFields = map[string]PropDesc{
	"status":   {Type: PropStatus, Options: []string{"registry:issue_statuses"}},
	"type":     {Type: PropSelect, Options: []string{"registry:issue_types"}},
	"priority": {Type: PropSelect, Options: []string{"registry:priority"}},
	"assignee": {Type: PropPerson},
	"start":    {Type: PropDate},
	"due":      {Type: PropDate},
	"target":   {Type: PropDate},
	"labels":   {Type: PropTags},
	"parent":   {Type: PropNote},
	"epic":     {Type: PropNote},
	"cycle":    {Type: PropNote},
	"release":  {Type: PropNote},
	"projects": {Type: PropNote, Multi: true},
	"est":      {Type: PropNumber},
	"links":    {Type: PropLinks},
}

// Write routes (SPEC-PROPRIEDADES §4): which op writes a property.
const (
	RouteIssueSet = "issue.set"
	RouteMetaSet  = "note.meta.set"
	// RouteIssueLink: issue.link.add / issue.link.remove, one op per link
	// (SPEC-PROJECTS §3.4, registry 1.12.0).
	RouteIssueLink = "issue.link"
)

// propIssueSetFields are the built-in issue fields issue.set writes
// (projects.model 2, planIssueSet2). `target` and `epic` resolve as
// built-ins but belong to projects.model 1 (issue.set refuses them with
// unsupported_model), so they are written as frontmatter keys.
var propIssueSetFields = map[string]bool{
	"status": true, "type": true, "priority": true, "assignee": true, "start": true, "due": true,
	"labels": true, "parent": true, "cycle": true, "release": true, "projects": true, "est": true,
}

// PropRoute is the op that writes key on a note (issue: the note is
// `lumi: issue`): RouteIssueSet for the built-in fields issue.set takes,
// RouteIssueLink for an issue's `links`, RouteMetaSet for every other key.
func PropRoute(key string, issue bool) string {
	if issue && propIssueSetFields[key] {
		return RouteIssueSet
	}
	if issue && key == IssueLinksKey {
		return RouteIssueLink
	}
	return RouteMetaSet
}

// rePropNumber is a typed number: an optional sign, at most 15 digits
// before and after the decimal mark (`.` or `,`), no leading zero (`0042`
// stays text, as in §2.5).
var rePropNumber = regexp.MustCompile(`^-?(?:0|[1-9]\d{0,14})(?:[.,]\d{1,15})?$`)

// PropCoerce types the inline text of a key that has no type yet (a new
// key with no schema entry, SPEC-PROPRIEDADES §9) the way inference reads
// a value (§2.5): `true` / `false` become a bool, a number (`,` read as
// `.`) a number; anything else is the text, trimmed.
func PropCoerce(s string) any {
	t := strings.TrimSpace(s)
	switch t {
	case "true":
		return true
	case "false":
		return false
	}
	if rePropNumber.MatchString(t) {
		if f, err := strconv.ParseFloat(strings.Replace(t, ",", ".", 1), 64); err == nil {
			return f
		}
	}
	return t
}

// knownKeys are typed on every note (Obsidian and SPEC-DATES conventions).
var knownKeys = map[string]PropDesc{
	"tags":       {Type: PropTags},
	"aliases":    {Type: PropList},
	"cssclasses": {Type: PropList},
	"remind":     {Type: PropDatetime},
	"recurrence": {Type: PropText},
}

// knownDateKeys are dates, or datetimes when the value carries a time (SPEC-DATES §1).
var knownDateKeys = map[string]bool{"due": true, "start": true, "end": true, "scheduled": true, "date": true, "target": true}

// PropResolve gives a key its type: built-in issue field > schema > known key > inference > text.
func PropResolve(key string, v any, c PropCtx) PropDesc {
	if hiddenKeys[key] || strings.HasPrefix(strings.ToLower(key), "lumi-") {
		return PropDesc{Type: PropHidden, Source: "builtin"}
	}
	ro := !MetaKeys[key] && !UserPropKey(key)
	mark := func(d PropDesc) PropDesc {
		if ro || d.Type == PropRaw {
			d.ReadOnly = true
		}
		return d
	}
	if c.Issue {
		if d, ok := propIssueFields[key]; ok {
			d.Source = "builtin"
			return mark(d)
		}
	}
	if d, ok := schemaDesc(c.Schema, key); ok {
		d.Source = "schema"
		return mark(d)
	}
	if d, ok := knownKeys[key]; ok {
		d.Source = "known"
		return mark(d)
	}
	if knownDateKeys[key] {
		d := PropDesc{Type: PropDate, Source: "known"}
		if s, ok := v.(string); ok {
			if _, hm := parseISODateTime(strings.TrimSpace(s)); hm != "" {
				d.Type = PropDatetime
			}
		}
		return mark(d)
	}
	d := PropInfer(v, c.Notes)
	return mark(d)
}

// schemaDesc reads one schema entry: `key: <type>` or `key: {type, options?, multi?}`.
// An unknown type or a malformed entry is ignored (resolution goes on).
func schemaDesc(schema map[string]any, key string) (PropDesc, bool) {
	raw, ok := schema[key]
	if !ok {
		return PropDesc{}, false
	}
	var d PropDesc
	switch x := raw.(type) {
	case string:
		d.Type = x
	case map[string]any:
		t, _ := x["type"].(string)
		d.Type = t
		if m, ok := x["multi"].(bool); ok && (t == PropPerson || t == PropNote) {
			d.Multi = m
		}
		if opts, ok := x["options"].([]any); ok && (t == PropSelect || t == PropMultiselect || t == PropList) {
			for _, o := range opts {
				if s, ok := propScalar(o); ok && s != "" {
					d.Options = append(d.Options, s)
				}
			}
		}
	default:
		return PropDesc{}, false
	}
	if !PropTypes[d.Type] {
		return PropDesc{}, false
	}
	return d, true
}

var (
	rePropPerson = regexp.MustCompile(`^@[A-Za-z0-9_.-]+$`)
)

// PropInfer types a value with no schema entry.
func PropInfer(v any, notes []string) PropDesc {
	d := PropDesc{Source: "inferred"}
	switch x := v.(type) {
	case nil:
		d.Type, d.Source = PropText, "default"
	case bool:
		d.Type = PropCheckbox
	case float64, int, int64:
		d.Type = PropNumber
	case string:
		d.Type = propInferString(x, notes)
		if d.Type == PropText {
			d.Source = "default"
		}
	case []any:
		d.Type = PropList
		if len(x) == 0 {
			return d
		}
		all := func(f func(string) bool) bool {
			for _, it := range x {
				s, ok := it.(string)
				if !ok || !f(s) {
					return false
				}
			}
			return true
		}
		switch {
		case all(func(s string) bool { return rePropPerson.MatchString(strings.TrimSpace(s)) }):
			d.Type, d.Multi = PropPerson, true
		case all(func(s string) bool { _, ok := NoteRef(s, notes); return ok && propRefLike(strings.TrimSpace(s)) }):
			d.Type, d.Multi = PropNote, true
		}
		for _, it := range x {
			if _, ok := propScalar(it); !ok {
				d.Type, d.Multi = PropRaw, false
			}
		}
	default:
		d.Type = PropRaw
	}
	return d
}

func propInferString(s string, notes []string) string {
	t := strings.TrimSpace(s)
	if t == "" {
		return PropText
	}
	if ValidDate(t) {
		return PropDate
	}
	if dd, hm := parseISODateTime(t); dd != "" && hm != "" {
		return PropDatetime
	}
	if rePropPerson.MatchString(t) {
		return PropPerson
	}
	if propRefLike(t) {
		if _, ok := NoteRef(t, notes); ok {
			return PropNote
		}
	}
	return PropText
}

// propRefLike: inference reads a value as a note only when it is written
// like one (a path, a `.md` name, a markdown link or a wikilink); a bare
// word that happens to name a note stays text.
func propRefLike(s string) bool {
	return strings.Contains(s, "/") || strings.HasSuffix(strings.ToLower(s), ".md") || rePropRefMD.MatchString(s) || rePropRefWiki.MatchString(s)
}

func propScalar(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		return strconv.FormatBool(x), true
	case float64:
		if x == math.Trunc(x) && math.Abs(x) < 1e15 {
			return strconv.FormatInt(int64(x), 10), true
		}
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case int:
		return strconv.Itoa(x), true
	}
	return "", false
}

var (
	rePropRefMD   = regexp.MustCompile(`^\[[^\]]*\]\((?:<([^>]+)>|([^)\s]+))\)$`)
	rePropRefWiki = regexp.MustCompile(`^\[\[([^\]|#]+)(?:#[^\]|]*)?(?:\|[^\]]*)?\]\]$`)
)

// NoteRef reads a property value as a note reference and returns the
// note's book-relative path. It accepts a book-relative path (with or
// without `.md`), a markdown link `[t](path.md)` / `[t](<path with spaces.md>)`
// and, read-only for Obsidian books, a wikilink `[[name]]`. A bare name or a
// wikilink resolves by its unique file stem (case-insensitive). lumi never
// writes the wikilink form (SPEC-PROPRIEDADES §6).
func NoteRef(v string, notes []string) (string, bool) {
	s := strings.TrimSpace(v)
	bare := true
	if m := rePropRefMD.FindStringSubmatch(s); m != nil {
		s = m[1] + m[2]
		if u, err := url.PathUnescape(s); err == nil {
			s = u
		}
		bare = false
	} else if m := rePropRefWiki.FindStringSubmatch(s); m != nil {
		s = strings.TrimSpace(m[1])
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "./"), "/")
	if s == "" {
		return "", false
	}
	has := map[string]bool{}
	for _, n := range notes {
		has[n] = true
	}
	if has[s] {
		return s, true
	}
	if !strings.HasSuffix(strings.ToLower(s), ".md") && has[s+".md"] {
		return s + ".md", true
	}
	if !bare || strings.Contains(s, "/") {
		return "", false
	}
	stem := strings.ToLower(strings.TrimSuffix(s, ".md"))
	found := ""
	for _, n := range notes {
		base := n[strings.LastIndexByte(n, '/')+1:]
		if strings.ToLower(strings.TrimSuffix(base, ".md")) == stem {
			if found != "" {
				return "", false // ambiguous
			}
			found = n
		}
	}
	return found, found != ""
}

// ---- date input -------------------------------------------------------------

var (
	rePropRel   = regexp.MustCompile(`^([+-])(\d{1,3})(d|w|s|sem)?$`)
	rePropDM    = regexp.MustCompile(`^(\d{1,2})/(\d{1,2})(?:/(\d{2}|\d{4}))?$`)
	rePropTime  = regexp.MustCompile(`^(.*?)\s*(?:^|\s|às\s|as\s|at\s)(\d{1,2}:\d{2})$`)
	propWeekday = map[string]time.Weekday{
		"dom": time.Sunday, "domingo": time.Sunday, "sun": time.Sunday, "sunday": time.Sunday,
		"seg": time.Monday, "segunda": time.Monday, "segunda-feira": time.Monday, "mon": time.Monday, "monday": time.Monday,
		"ter": time.Tuesday, "terça": time.Tuesday, "terca": time.Tuesday, "terça-feira": time.Tuesday, "terca-feira": time.Tuesday, "tue": time.Tuesday, "tues": time.Tuesday, "tuesday": time.Tuesday,
		"qua": time.Wednesday, "quarta": time.Wednesday, "quarta-feira": time.Wednesday, "wed": time.Wednesday, "wednesday": time.Wednesday,
		"qui": time.Thursday, "quinta": time.Thursday, "quinta-feira": time.Thursday, "thu": time.Thursday, "thur": time.Thursday, "thurs": time.Thursday, "thursday": time.Thursday,
		"sex": time.Friday, "sexta": time.Friday, "sexta-feira": time.Friday, "fri": time.Friday, "friday": time.Friday,
		"sáb": time.Saturday, "sab": time.Saturday, "sábado": time.Saturday, "sabado": time.Saturday, "sat": time.Saturday, "saturday": time.Saturday,
	}
)

// ParseDateInput reads what a person types in a date or datetime
// property (SPEC-PROPRIEDADES §8) relative to today (YYYY-MM-DD):
// hoje / today, amanhã / tomorrow, ontem / yesterday, ±N, ±Nd, ±Nw (±Ns,
// ±Nsem: weeks), a weekday (pt or en, the next one after today), DD/MM,
// DD/MM/AA, DD/MM/AAAA and ISO. withTime also takes a trailing H:MM
// ("amanhã 14:30", "sex às 9:00", a lone "14:30" = today) and an ISO
// datetime; the value is then `YYYY-MM-DDTHH:MM` (floating, SPEC-DATES
// §0), or the date alone when no time was typed. Without withTime a time
// is refused. ok is false for anything else.
func ParseDateInput(in, today string, withTime bool) (string, bool) {
	s := strings.ToLower(strings.Join(strings.Fields(in), " "))
	if s == "" || !ValidDate(today) {
		return "", false
	}
	if d, hm := parseISODateTime(strings.TrimSpace(in)); d != "" {
		if hm == "" {
			return d, true
		}
		if !withTime {
			return "", false
		}
		return d + "T" + hm, true
	}
	hm := ""
	if m := rePropTime.FindStringSubmatch(s); m != nil {
		t, ok := NormTime(m[2])
		if !ok {
			return "", false
		}
		hm = t
		s = strings.TrimSpace(m[1])
		s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(s, " às"), " as"), " at"))
		if s == "" {
			s = "hoje"
		}
	}
	if hm != "" && !withTime {
		return "", false
	}
	d, ok := propDateWord(s, today)
	if !ok {
		return "", false
	}
	if hm != "" {
		return d + "T" + hm, true
	}
	return d, true
}

func propDateWord(s, today string) (string, bool) {
	t0, _ := time.Parse("2006-01-02", today)
	day := func(t time.Time) (string, bool) { return t.Format("2006-01-02"), true }
	switch s {
	case "hoje", "today", "hj":
		return day(t0)
	case "amanhã", "amanha", "tomorrow":
		return day(t0.AddDate(0, 0, 1))
	case "ontem", "yesterday":
		return day(t0.AddDate(0, 0, -1))
	}
	if wd, ok := propWeekday[s]; ok {
		n := (int(wd) - int(t0.Weekday()) + 7) % 7
		if n == 0 {
			n = 7
		}
		return day(t0.AddDate(0, 0, n))
	}
	if m := rePropRel.FindStringSubmatch(s); m != nil {
		n, _ := strconv.Atoi(m[2])
		if m[3] == "w" || m[3] == "s" || m[3] == "sem" {
			n *= 7
		}
		if m[1] == "-" {
			n = -n
		}
		return day(t0.AddDate(0, 0, n))
	}
	if m := rePropDM.FindStringSubmatch(s); m != nil {
		y := t0.Year()
		if m[3] != "" {
			y, _ = strconv.Atoi(m[3])
			if len(m[3]) == 2 {
				y += 2000
			}
		}
		dd, _ := strconv.Atoi(m[1])
		mm, _ := strconv.Atoi(m[2])
		v := strconv.Itoa(y) + "-" + pad2(mm) + "-" + pad2(dd)
		if len(v) == 10 && ValidDate(v) {
			return v, true
		}
	}
	return "", false
}
