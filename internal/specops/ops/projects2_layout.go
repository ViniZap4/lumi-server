package ops

// Projects v2.1 (docs/SPEC-PROJECTS-V2.md §3.5, §3.6, §7.1): where lumi
// creates issues (the month shard, project rules), turning a note into an
// issue and back (issue.adopt / issue.release), moving issues into the
// layout create would use today (issue.relocate) and the incremental
// index contract (issue.list since). Everything is pure: the executor
// hands the instant (`ctx.now`) and the book timezone (`ctx.tz`) in.

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // the shard of a month end must not depend on the host's zone database
)

// ---- time: the book clock and the shard (§3.5) ------------------------------------

// DefaultTimezone is the book timezone when the setting is absent or a
// book file holds an invalid one (SPEC-DATES).
const DefaultTimezone = "America/Sao_Paulo"

// ValidTimezone reports whether tz is an IANA zone name the reference
// planners can load.
func ValidTimezone(tz string) bool {
	if tz == "" || tz == "Local" || strings.ContainsAny(tz, " \\") {
		return false
	}
	_, err := time.LoadLocation(tz)
	return err == nil
}

// BookLocation is the zone for tz, the default zone when tz is empty or invalid.
func BookLocation(tz string) *time.Location {
	if ValidTimezone(tz) {
		if l, err := time.LoadLocation(tz); err == nil {
			return l
		}
	}
	l, _ := time.LoadLocation(DefaultTimezone)
	return l
}

var reInstant = regexp.MustCompile(`^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?(Z|z|[+-]\d{2}(?::?\d{2})?)?`)

// ParseInstant reads a timestamp: RFC 3339 with a zone designator (an
// instant), a wall clock `YYYY-MM-DDTHH:MM[:SS]` (read in tz) or a plain
// date (midnight in tz).
func ParseInstant(s, tz string) (time.Time, bool) {
	loc := BookLocation(tz)
	s = strings.TrimSpace(s)
	if isoDate(s) {
		t, err := time.ParseInLocation("2006-01-02", s, loc)
		return t, err == nil
	}
	m := reInstant.FindStringSubmatch(s)
	if m == nil {
		return time.Time{}, false
	}
	atoi := func(x string) int { v, _ := strconv.Atoi(x); return v }
	y, mo, d, h, mi, sec := atoi(m[1]), atoi(m[2]), atoi(m[3]), atoi(m[4]), atoi(m[5]), atoi(m[6])
	if mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || sec > 59 {
		return time.Time{}, false
	}
	zone := m[7]
	if zone == "" {
		t := time.Date(y, time.Month(mo), d, h, mi, sec, 0, loc)
		if t.Day() != d { // 30 Feb and the like
			return time.Time{}, false
		}
		return t, true
	}
	var off int
	if zone != "Z" && zone != "z" {
		sign := 1
		if zone[0] == '-' {
			sign = -1
		}
		z := strings.ReplaceAll(zone[1:], ":", "")
		off = sign * (atoi(z[:2])*3600 + func() int {
			if len(z) >= 4 {
				return atoi(z[2:4]) * 60
			}
			return 0
		}())
	}
	t := time.Date(y, time.Month(mo), d, h, mi, sec, 0, time.FixedZone("", off))
	if t.Day() != d {
		return time.Time{}, false
	}
	return t.In(loc), true
}

// wallNow is ctx.now as the book's wall clock `YYYY-MM-DDTHH:MM:SS`
// ("" without a clock): a value with a zone designator is an instant and
// is converted to ctx.tz; one without is already the book's wall clock.
func (c *Ctx) wallNow() string {
	if strings.TrimSpace(c.Now) == "" {
		return ""
	}
	t, ok := ParseInstant(c.Now, c.TZ)
	if !ok {
		return ""
	}
	return t.Format("2006-01-02T15:04:05")
}

// instant is ctx.now in the book zone; ok is false without a clock.
func (c *Ctx) instant() (time.Time, bool) {
	if strings.TrimSpace(c.Now) == "" {
		return time.Time{}, false
	}
	return ParseInstant(c.Now, c.TZ)
}

// wallOrToday is the creation wall clock: ctx.now, else ctx.today at midnight.
func (c *Ctx) wallOrToday() string {
	if w := c.wallNow(); w != "" {
		return w
	}
	return c.today() + "T00:00:00"
}

// ShardFolder is `<root>/YYYY/MM` for an instant read in tz (§3.5).
func ShardFolder(root, instant, tz string) (string, bool) {
	t, ok := ParseInstant(instant, tz)
	if !ok {
		return "", false
	}
	return shardOf(root, t.In(BookLocation(tz))), true
}

func shardOf(root string, t time.Time) string {
	return path.Join(root, fmt.Sprintf("%04d", t.Year()), fmt.Sprintf("%02d", int(t.Month())))
}

// createdAtStamp is the RFC 3339 creation stamp written with the shard.
func (c *Ctx) createdAtStamp() string {
	if t, ok := c.instant(); ok {
		return t.Format(time.RFC3339)
	}
	return ""
}

var reShardTail = regexp.MustCompile(`^(.*/)?\d{4}/(0[1-9]|1[0-2])$`)

// ---- project rules (§3.6) -------------------------------------------------------------

var ruleDefaultKeys = map[string]bool{"type": true, "status": true, "priority": true, "labels": true,
	"parent": true, "assignee": true, "est": true, "cycle": true, "release": true}

var reFolderVar = regexp.MustCompile(`\{\{([a-z]+)(?::[^{}]*)?\}\}`)

// folderPatternError validates a folder pattern's shape: a relative path,
// no `..`/`.`/hidden segment, only the placeholders project, date and
// book. "" when valid.
func folderPatternError(p string) string {
	if p == "" || len(p) > 200 || strings.ContainsAny(p, "\\\x00\r\n") || strings.HasPrefix(p, "/") {
		return "a book-relative folder pattern"
	}
	for _, m := range reFolderVar.FindAllStringSubmatch(p, -1) {
		switch m[1] {
		case "project", "date", "book":
		default:
			return "the placeholder {{" + m[1] + "}} is not allowed in a folder pattern"
		}
	}
	for _, seg := range strings.Split(strings.Trim(p, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".") {
			return "no empty, dot or hidden segment"
		}
	}
	return ""
}

// NormalizeProjectRules validates the `rules` object of a project note
// (§3.6) and returns it in canonical form (labels as a list, est a
// number; `follow` per SPEC-QUADRO-VIVO §8.1). Unknown keys, a bad folder
// pattern, a non-note template path, a default or follow trigger with the
// wrong shape or an object over 2 KiB are errors; the registry ids inside
// `defaults` and `follow` are checked where they are used, because
// a registry can change under a stored rule.
func NormalizeProjectRules(v any) (map[string]any, string) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, "rules is an object"
	}
	if b, _ := json.Marshal(v); len(b) > 2048 {
		return nil, "rules is at most 2 KiB"
	}
	out := map[string]any{}
	for k, x := range m {
		switch k {
		case "folder":
			s, ok := x.(string)
			if !ok {
				return nil, "rules.folder is a string"
			}
			s = strings.Trim(strings.TrimSpace(s), "/")
			if msg := folderPatternError(s); msg != "" {
				return nil, "rules.folder: " + msg
			}
			out["folder"] = s
		case "template":
			s, ok := x.(string)
			if !ok || strings.TrimSpace(s) == "" || len(s) > 200 || reBadPath.MatchString(strings.TrimSpace(s)) || strings.ContainsAny(s, "\x00\r\n") {
				return nil, "rules.template is a book-relative note path"
			}
			out["template"] = strings.TrimSpace(s)
		case "defaults":
			d, ok := x.(map[string]any)
			if !ok {
				return nil, "rules.defaults is an object"
			}
			nd := map[string]any{}
			for dk, dv := range d {
				if !ruleDefaultKeys[dk] {
					return nil, "rules.defaults." + dk + " is not allowed"
				}
				switch dk {
				case "labels":
					ls := stringList(dv)
					if _, isList := dv.([]any); !isList {
						if _, isStr := dv.([]string); !isStr {
							return nil, "rules.defaults.labels is a list of strings"
						}
					}
					ls = normLabels(ls)
					if len(ls) > 20 {
						return nil, "rules.defaults.labels has at most 20 entries"
					}
					nd[dk] = anyList(ls)
				case "est":
					f, ok := numberArg(dv)
					if !ok {
						return nil, "rules.defaults.est is a number ≥ 0"
					}
					nd[dk] = f
				case "priority":
					s, ok := dv.(string)
					if !ok || !rePriority0.MatchString(s) {
						return nil, "rules.defaults.priority is p0 to p3"
					}
					nd[dk] = s
				default:
					s, ok := dv.(string)
					if !ok || strings.TrimSpace(s) == "" || len(s) > 200 || strings.ContainsAny(s, "\x00\r\n") {
						return nil, "rules.defaults." + dk + " is a non-empty string"
					}
					nd[dk] = strings.TrimSpace(s)
				}
			}
			if len(nd) > 0 {
				out["defaults"] = nd
			}
		case "follow":
			// SPEC-QUADRO-VIVO §8.1: false turns the book rule off for the
			// project; an object names triggers merged key by key over it,
			// null disabling one. Ids are checked against the registry
			// where the rule is used (an unknown id is ignored there).
			if b, ok := x.(bool); ok {
				if b {
					return nil, "rules.follow is false or an object"
				}
				out["follow"] = false
				continue
			}
			f, ok := x.(map[string]any)
			if !ok {
				return nil, "rules.follow is false or an object"
			}
			nf := map[string]any{}
			for fk, fv := range f {
				if fk != "started" && fk != "all_done" && fk != "reopened" {
					return nil, "rules.follow." + fk + " is not a known trigger"
				}
				if fv == nil {
					nf[fk] = nil
					continue
				}
				s, ok := fv.(string)
				if !ok || strings.TrimSpace(s) == "" || len(s) > 64 || strings.ContainsAny(s, "\x00\r\n") {
					return nil, "rules.follow." + fk + " is a status id or null"
				}
				nf[fk] = strings.TrimSpace(s)
			}
			out["follow"] = nf
		default:
			return nil, "rules." + k + " is not a known key"
		}
	}
	return out, ""
}

// projectRules is a project's rules as read at use.
type projectRules struct {
	folder, template string
	defaults         map[string]any
}

// rulesOf reads and re-validates the rules of a project note (an invalid
// object is ignored whole with a warning, never an error).
func rulesOf(p *lumiNote, warns *[]string) *projectRules {
	raw, has := p.meta["rules"]
	if !has || raw == nil {
		return nil
	}
	n, msg := NormalizeProjectRules(raw)
	if msg != "" {
		*warns = append(*warns, "rules_invalid:"+p.stem)
		return nil
	}
	if len(n) == 0 {
		return nil
	}
	r := &projectRules{}
	r.folder, _ = n["folder"].(string)
	r.template, _ = n["template"].(string)
	r.defaults, _ = n["defaults"].(map[string]any)
	return r
}

// renderFolderPattern renders a folder pattern for a creation wall clock:
// `{{project}}` is the rule project's file stem, the segments YYYY and MM
// alone are shorthand for {{date:YYYY}} and {{date:MM}}. The result is
// validated like any folder (no `..`, no hidden segment, not in the
// templates folder); ok is false when it is invalid.
func renderFolderPattern(pat, stem, wall string, ctx *Ctx) (string, bool) {
	if strings.HasPrefix(pat, "/") || folderPatternError(strings.Trim(pat, "/")) != "" {
		return "", false
	}
	segs := strings.Split(strings.Trim(pat, "/"), "/")
	for i, s := range segs {
		switch s {
		case "YYYY":
			segs[i] = "{{date:YYYY}}"
		case "MM":
			segs[i] = "{{date:MM}}"
		}
	}
	clock := ""
	if len(wall) >= 19 {
		clock = wall[11:19]
	}
	v := TemplateVars{Date: wall[:10], Time: clock, Book: ctx.Book, Project: stem}
	out, _ := renderTemplate(strings.Join(segs, "/"), v)
	out = strings.Trim(out, "/")
	if out == "" || strings.Contains(out, "{{") || folderPatternError(strings.ReplaceAll(out, "{{", "")) != "" {
		return "", false
	}
	tf := ctx.templatesFolder()
	if out == tf || strings.HasPrefix(out, tf+"/") {
		return "", false
	}
	return out, true
}

// RenderFolderPattern renders a rule folder pattern for a creation
// instant read in tz (the reference of §3.6): `{{project}}` is the
// project note's file stem, YYYY and MM alone are shorthand for the date
// placeholders; ok is false when the result is not a valid book folder or
// lies inside the templates folder (templatesFolder "" = Modelos).
func RenderFolderPattern(pattern, projectStem, instant, tz, templatesFolder string) (string, bool) {
	t, ok := ParseInstant(instant, tz)
	if !ok {
		return "", false
	}
	c := &Ctx{}
	if templatesFolder != "" {
		c.Templates = &TemplatesConfig{Folder: templatesFolder}
	}
	return renderFolderPattern(pattern, projectStem, t.In(BookLocation(tz)).Format("2006-01-02T15:04:05"), c)
}

// ---- issue fields from one layer (rule defaults, a template) ----------------------------

// issueFields are the settable fields of a new issue, from one source.
type issueFields struct {
	typ, status, priority, assignee, start, due string
	parent, cycle, release                      string
	est                                         *float64
	labels                                      *[]string
}

// layerFields validates a frontmatter-like map from a lower-precedence
// source (rule defaults, a template): an invalid or stale value is
// dropped and reported, never an error.
func (b *book) layerFields(raw map[string]any, src string, warns *[]string) issueFields {
	var f issueFields
	drop := func(field string) { *warns = append(*warns, src+"_dropped:"+field) }
	str := func(k string) string { return strings.TrimSpace(metaString(raw, k)) }
	if v := str("type"); v != "" {
		if t, ok := b.reg.Type(v); ok {
			f.typ = t.ID
		} else {
			drop("type")
		}
	}
	if v := str("status"); v != "" {
		if s, ok := b.reg.Status(v); ok {
			f.status = s.ID
		} else {
			drop("status")
		}
	}
	if v := str("priority"); v != "" {
		if rePriority0.MatchString(v) {
			f.priority = v
		} else {
			drop("priority")
		}
	}
	if v := strings.TrimPrefix(oneLine(str("assignee")), "@"); v != "" {
		f.assignee = v
	}
	for _, d := range []struct {
		k   string
		dst *string
	}{{"start", &f.start}, {"due", &f.due}} {
		if v := str(d.k); v != "" {
			if isoDate(v) {
				*d.dst = v
			} else {
				drop(d.k)
			}
		}
	}
	if v, ok := raw["est"]; ok {
		if n, ok := numberArg(v); ok {
			f.est = &n
		} else {
			drop("est")
		}
	}
	if v, ok := raw["labels"]; ok {
		ls := normLabels(stringList(v))
		f.labels = &ls
	}
	if v := str("parent"); v != "" {
		if _, err := b.findIssue(v); err == nil {
			f.parent = v
		} else {
			drop("parent")
		}
	}
	for _, r := range []struct {
		k, kind string
		dst     *string
	}{{"cycle", "cycle", &f.cycle}, {"release", "release", &f.release}} {
		if v := str(r.k); v != "" {
			if _, err := b.findNote(r.kind, v); err == nil {
				*r.dst = v
			} else {
				drop(r.k)
			}
		}
	}
	return f
}

// overlay fills the fields still empty in f from lower.
func (f issueFields) overlay(lower issueFields) issueFields {
	pick := func(a, b string) string {
		if a != "" {
			return a
		}
		return b
	}
	f.typ, f.status, f.priority = pick(f.typ, lower.typ), pick(f.status, lower.status), pick(f.priority, lower.priority)
	f.assignee, f.start, f.due = pick(f.assignee, lower.assignee), pick(f.start, lower.start), pick(f.due, lower.due)
	f.parent, f.cycle, f.release = pick(f.parent, lower.parent), pick(f.cycle, lower.cycle), pick(f.release, lower.release)
	if f.est == nil {
		f.est = lower.est
	}
	if f.labels == nil {
		f.labels = lower.labels
	}
	return f
}

// opOwnedKeys are the template keys an issue create ignores (§3.6).
var opOwnedKeys = map[string]bool{"lumi": true, "key": true, "rank": true, "closed_at": true, "created_at": true,
	"released_key": true, "legacy_key": true, "id": true}

// ---- issue.adopt (§7.1) -----------------------------------------------------------------

func planIssueAdopt(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Note     string    `json:"note"`
		Project  string    `json:"project"`
		Type     string    `json:"type"`
		Status   string    `json:"status"`
		Priority string    `json:"priority"`
		Est      *any      `json:"est"`
		Assignee string    `json:"assignee"`
		Start    string    `json:"start"`
		Due      string    `json:"due"`
		Cycle    string    `json:"cycle"`
		Release  string    `json:"release"`
		Labels   *[]string `json:"labels"`
		Parent   string    `json:"parent"`
		Before   string    `json:"before"`
		After    string    `json:"after"`
		Relocate bool      `json:"relocate"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	np, nerr := b.adoptTarget(a.Note)
	if nerr != nil {
		return nil, nil, nerr
	}
	n := in.Notes[np]
	meta := noteMeta(n, ctx)
	if meta == nil {
		meta = map[string]any{}
	}
	var warns []string
	kind, _ := meta["lumi"].(string)
	switch kind {
	case "", "issue":
	default:
		return nil, nil, errf(ErrInvalidArgs, "%s is a lumi: %s note", np, kind)
	}
	if n.Kind == "board" || kindOfPath(np, n.Text) == "board" || meta["kanban-plugin"] != nil {
		return nil, nil, errf(ErrInvalidArgs, "%s is a Kanban board", np)
	}
	if tf := ctx.templatesFolder(); strings.HasPrefix(np, tf+"/") {
		return nil, nil, errf(ErrInvalidArgs, "%s is in the templates folder", np)
	}
	// explicit arguments, validated strictly
	ex := issueFields{}
	if a.Type != "" {
		t, ok := b.reg.Type(a.Type)
		if !ok {
			return nil, nil, errf(ErrInvalidArgs, "unknown type %q", a.Type)
		}
		ex.typ = t.ID
	}
	if a.Status != "" {
		s, ok := b.reg.Status(a.Status)
		if !ok {
			return nil, nil, errf(ErrInvalidArgs, "unknown status %q", a.Status)
		}
		ex.status = s.ID
	}
	if a.Priority != "" && !rePriority0.MatchString(a.Priority) {
		return nil, nil, errf(ErrInvalidArgs, "priority is p0 to p3")
	}
	ex.priority = a.Priority
	for _, d := range []struct{ n, v string }{{"start", a.Start}, {"due", a.Due}} {
		if e := optDate(d.n, d.v); e != nil {
			return nil, nil, e
		}
	}
	ex.start, ex.due = a.Start, a.Due
	ex.assignee = strings.TrimPrefix(oneLine(a.Assignee), "@")
	if a.Est != nil {
		f, ok := numberArg(*a.Est)
		if !ok {
			return nil, nil, errf(ErrInvalidArgs, "est is a number ≥ 0")
		}
		ex.est = &f
	}
	if a.Labels != nil {
		ls := normLabels(*a.Labels)
		ex.labels = &ls
	}
	ex.parent, ex.cycle, ex.release = a.Parent, a.Cycle, a.Release
	for _, r := range []struct{ kind, arg string }{{"cycle", a.Cycle}, {"release", a.Release}} {
		if r.arg == "" {
			continue
		}
		if _, e := b.findNote(r.kind, r.arg); e != nil {
			return nil, nil, e
		}
	}
	if a.Parent != "" {
		if _, e := b.findIssue(a.Parent); e != nil {
			return nil, nil, e
		}
	}
	// the project: argument, else the call's context; the overview is refused
	var adoptProjects []*lumiNote
	pname := a.Project
	if pname == "" {
		pname = ctx.Project
	}
	if pname != "" {
		ps, perr := b.projectTargets([]string{pname})
		if perr != nil {
			return nil, nil, perr
		}
		adoptProjects = ps
	}
	// the note's own project links, kept (set union with the call's project)
	existing := metaStrings(meta["projects"])
	if len(adoptProjects) == 0 && len(existing) == 0 {
		return nil, nil, errf(ErrInvalidArgs, "project is required (the note has no projects)")
	}
	pt := newPatch(meta)
	res := map[string]any{}
	replaced := map[string]any{}
	if kind == "" {
		pt.put("lumi", "issue")
	}
	// title
	if metaString(meta, "title") == "" {
		pt.put("title", adoptTitle(n.Text, np, ctx))
	}
	// key: always from the counter; a pre-existing key becomes legacy_key
	oldKey := metaString(meta, "key")
	wasIssue := kind == "issue"
	needKey := !wasIssue || oldKey == ""
	var seq int
	var newKey string
	if needKey {
		prefix, perr := b.prefix()
		if perr != nil {
			return nil, nil, perr
		}
		newKey, seq = b.nextKey(prefix, 0)
		pt.put("key", newKey)
		if oldKey != "" && !wasIssue {
			if metaString(meta, "legacy_key") == "" {
				pt.put("legacy_key", oldKey)
			}
			res["legacy_key"] = oldKey
		}
	}
	// existing values: valid are kept, invalid replaced (reported)
	ruleProject := (*lumiNote)(nil)
	if len(adoptProjects) > 0 {
		ruleProject = adoptProjects[0]
	} else if rs := b.resolveProjectRefs(np, existing); len(rs) > 0 {
		ruleProject = rs[0]
	}
	var ruleFields issueFields
	if ruleProject != nil {
		if r := rulesOf(ruleProject, &warns); r != nil && r.defaults != nil {
			ruleFields = b.layerFields(r.defaults, "default", &warns)
		}
	}
	own := b.validOwn(meta, &replaced)
	f := ex.overlay(own).overlay(ruleFields)
	reg := b.reg
	if f.typ == "" {
		f.typ = reg.DefaultType().ID
	}
	if f.status == "" {
		f.status = reg.DefaultStatus().ID
	}
	// parent: level rule against the final type (explicit error; others dropped)
	typ, _ := reg.Type(f.typ)
	if f.parent != "" {
		p, perr := b.findIssue(f.parent)
		if perr == nil {
			perr = b.checkParent(&issueRow{path: np}, typ.Level, p)
		}
		if perr != nil {
			if a.Parent != "" {
				return nil, nil, perr
			}
			if metaString(meta, "parent") != "" && f.parent == metaString(meta, "parent") {
				replaced["parent"] = meta["parent"]
			} else {
				warns = append(warns, "default_dropped:parent")
			}
			f.parent = ""
		}
	}
	setIf := func(k, v string) {
		if v != "" && metaString(meta, k) != v {
			pt.put(k, v)
		}
	}
	if cur := metaString(meta, "type"); cur != f.typ {
		pt.put("type", f.typ)
	}
	if cur := metaString(meta, "status"); cur != f.status {
		pt.put("status", f.status)
	}
	setIf("priority", f.priority)
	setIf("assignee", f.assignee)
	setIf("start", f.start)
	setIf("due", f.due)
	if f.est != nil {
		if cur, ok := metaNumber(meta, "est"); !ok || cur != *f.est {
			pt.put("est", *f.est)
		}
	}
	if f.labels != nil && len(*f.labels) > 0 && !equalStrings(stringList(meta["labels"]), *f.labels) {
		pt.put("labels", anyList(*f.labels))
	}
	link := func(kind, arg string) any {
		nn, e := b.findNote(kind, arg)
		if e != nil {
			return nil
		}
		return refPath(nn.path)
	}
	if f.parent != "" {
		p, _ := b.findIssue(f.parent)
		if p != nil {
			if w := refPath(p.path); metaString(meta, "parent") != w && !b.sameRef("issue", np, metaString(meta, "parent"), p.path) {
				pt.put("parent", w)
			}
		}
	}
	for _, r := range []struct{ field, kind, arg string }{{"cycle", "cycle", f.cycle}, {"release", "release", f.release}} {
		if r.arg == "" {
			continue
		}
		nn, e := b.findNote(r.kind, r.arg)
		if e != nil {
			continue
		}
		if !b.sameRef(r.kind, np, metaString(meta, r.field), nn.path) {
			pt.put(r.field, link(r.kind, r.arg))
		}
	}
	// projects: union of the existing (overview dropped) and the call's
	kept, dropOverview := b.keepProjects(np, existing)
	if dropOverview {
		replaced["projects"] = meta["projects"]
	}
	final := append([]any{}, kept...)
	for _, p := range adoptProjects {
		if !b.hasProjectRef(np, final, p.path) {
			final = append(final, refPath(p.path))
		}
	}
	if len(final) == 0 {
		return nil, nil, errf(ErrInvalidArgs, "project is required (the note has no projects)")
	}
	if !equalAny(final, anyListOf(meta["projects"])) {
		// the list is one value: its resolvable entries are written as
		// canonical paths, unresolvable ones stay as written (§3.4)
		for i, e := range final {
			if s, ok := e.(string); ok {
				if r := b.resolve("project", np, s); r.Path != "" {
					final[i] = refPath(r.Path)
				}
			}
		}
		pt.put("projects", final)
	}
	// rank
	var extra []rawStep
	rk := metaString(meta, "rank")
	if !ValidRank(rk) || a.Before != "" || a.After != "" {
		self := &issueRow{path: np}
		var firstProject string
		if len(adoptProjects) > 0 {
			firstProject = adoptProjects[0].path
		} else if rs := b.resolveProjectRefs(np, existing); len(rs) > 0 {
			firstProject = rs[0].path
		}
		cat, _ := reg.Category(f.status)
		nr, ex2, rerr := b.placeRank(self, func() string {
			if newKey != "" {
				return newKey
			}
			return oldKey
		}(), a.Before, a.After, func(ord []*issueRow) (string, string) {
			return endOfView(ord, firstProject, cat)
		})
		if rerr != nil {
			return nil, nil, rerr
		}
		extra = ex2
		rk = nr
		pt.put("rank", nr)
	}
	// closed_at follows the state rule
	if closedBefore := metaString(meta, "closed_at"); CategoryClosed(categoryOf(reg, f.status)) {
		if closedBefore == "" {
			pt.put("closed_at", b.today)
		}
	} else if closedBefore != "" {
		pt.put("closed_at", nil)
	}
	// an invalid value with no replacement is removed (revert restores it)
	for k := range replaced {
		if k == "projects" {
			continue
		}
		if _, set := pt.set[k]; !set {
			pt.put(k, nil)
		}
	}
	steps := extra
	if st := b.patchStep(np, pt); st != nil {
		steps = append(steps, *st)
	}
	key := newKey
	if key == "" {
		key = oldKey
	}
	res["path"], res["key"], res["rank"] = np, key, rk
	if seq > 0 {
		res["seq"] = seq
	}
	if len(replaced) > 0 {
		res["replaced"] = replaced
	}
	if len(warns) > 0 {
		res["rule_warnings"] = warns
	}
	if a.Relocate {
		wall, src := adoptInstant(in, np, meta, ctx)
		target, ok := b.issueTargetDir(np, meta, wall, src != "", &warns)
		if ok {
			to := path.Join(target, path.Base(np))
			switch {
			case to == np:
				res["moved"] = false
			case in.exists(to):
				res["moved"], res["conflict"] = false, to
			default:
				// the move is planned over the book as it is after the patch
				working, werr := workingBook(in, ctx, steps)
				if werr != nil {
					return nil, nil, werr
				}
				mraw, _ := json.Marshal(map[string]any{"path": np, "to": to})
				ms, _, merr := planNoteMove(working, mraw, ctx)
				if merr != nil {
					return nil, nil, merr
				}
				steps = append(steps, ms...)
				res["moved"], res["path"] = true, to
			}
		} else {
			res["moved"] = false
		}
	}
	return steps, res, nil
}

func categoryOf(reg *IssueRegistry, status string) string {
	c, _ := reg.Category(status)
	return c
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func anyListOf(v any) []any {
	switch x := v.(type) {
	case []any:
		return x
	case nil:
		return nil
	}
	return []any{v}
}

func equalAny(a, b []any) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if fmt.Sprint(a[i]) != fmt.Sprint(b[i]) {
			return false
		}
	}
	return true
}

// adoptTarget resolves the `note` argument: a path (with or without .md)
// or a wikilink target, among the notes handed over.
func (b *book) adoptTarget(arg string) (string, *OpError) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return "", errf(ErrInvalidArgs, "note is required")
	}
	name := arg
	if n, link := refName(arg); n != "" {
		name = n
		_ = link
	}
	cands := []string{name, name + ".md"}
	for _, c := range cands {
		if _, ok := b.in.Notes[c]; ok && strings.HasSuffix(c, ".md") {
			return c, nil
		}
	}
	if ix := b.all; ix != nil {
		if p, _, ok := ix.Resolve("", name, nil); ok {
			if _, in := b.in.Notes[p]; in && strings.HasSuffix(p, ".md") {
				return p, nil
			}
		}
	}
	return "", errf(ErrNotFound, "note %q not found", arg)
}

// adoptTitle is the first H1, else the file stem.
func adoptTitle(text, p string, ctx *Ctx) string {
	body := text
	if ctx.inline() {
		body = text[bodyStart(text, ctx):]
	}
	for _, l := range strings.Split(normEOL(body), "\n") {
		if strings.HasPrefix(l, "# ") {
			if t := oneLine(strings.TrimSpace(l[2:])); t != "" {
				return t
			}
		}
	}
	return linkStem(p)
}

// validOwn reads the note's own fields that are valid and keeps them;
// invalid ones are left out and named in replaced.
func (b *book) validOwn(meta map[string]any, replaced *map[string]any) issueFields {
	var f issueFields
	bad := func(k string) { (*replaced)[k] = meta[k] }
	if v := metaString(meta, "type"); v != "" {
		if t, ok := b.reg.Type(v); ok {
			f.typ = t.ID
		} else {
			bad("type")
		}
	}
	if v := metaString(meta, "status"); v != "" {
		if s, ok := b.reg.Status(v); ok {
			f.status = s.ID
		} else {
			bad("status")
		}
	}
	if v := metaString(meta, "priority"); v != "" {
		if rePriority0.MatchString(v) {
			f.priority = v
		} else {
			bad("priority")
		}
	}
	f.assignee = strings.TrimPrefix(oneLine(metaString(meta, "assignee")), "@")
	for _, d := range []struct {
		k   string
		dst *string
	}{{"start", &f.start}, {"due", &f.due}} {
		if v := metaString(meta, d.k); v != "" {
			if isoDate(v) {
				*d.dst = v
			} else {
				bad(d.k)
			}
		}
	}
	if _, has := meta["est"]; has {
		if n, ok := metaNumber(meta, "est"); ok && n >= 0 {
			f.est = &n
		} else {
			bad("est")
		}
	}
	if _, has := meta["labels"]; has {
		ls := stringList(meta["labels"])
		f.labels = &ls
	}
	if v := metaString(meta, "parent"); v != "" {
		if _, e := b.findIssue(v); e == nil {
			f.parent = v
		} else {
			bad("parent")
		}
	}
	for _, r := range []struct {
		k, kind string
		dst     *string
	}{{"cycle", "cycle", &f.cycle}, {"release", "release", &f.release}} {
		if v := metaString(meta, r.k); v != "" {
			if _, e := b.findNote(r.kind, v); e == nil {
				*r.dst = v
			} else {
				bad(r.k)
			}
		}
	}
	return f
}

// sameRef reports whether the written reference already resolves to want.
func (b *book) sameRef(kind, from, raw, want string) bool {
	if raw == "" {
		return false
	}
	r := b.resolve(kind, from, raw)
	return r.Path == want
}

// resolveProjectRefs resolves the note's own `projects` entries.
func (b *book) resolveProjectRefs(from string, raws []string) []*lumiNote {
	var out []*lumiNote
	for _, raw := range raws {
		r := b.resolve("project", from, raw)
		if r.Path == "" {
			continue
		}
		if n := b.noteOf("project", r.Path); n != nil && !n.overall {
			out = append(out, n)
		}
	}
	return out
}

// keepProjects keeps the note's own project entries as written, dropping
// an entry that resolves to the overview (the second result).
func (b *book) keepProjects(from string, raws []string) ([]any, bool) {
	var out []any
	dropped := false
	for _, raw := range raws {
		r := b.resolve("project", from, raw)
		if r.Path != "" {
			if n := b.noteOf("project", r.Path); n != nil && n.overall {
				dropped = true
				continue
			}
		}
		out = append(out, raw)
	}
	return out, dropped
}

func (b *book) hasProjectRef(from string, entries []any, projectPath string) bool {
	for _, e := range entries {
		s, _ := e.(string)
		if b.resolve("project", from, s).Path == projectPath {
			return true
		}
	}
	return false
}

// workingBook is the book after the steps planned so far.
func workingBook(in *MultiIn, ctx *Ctx, steps []rawStep) (*MultiIn, *OpError) {
	if len(steps) == 0 {
		return in, nil
	}
	ws, werr := wireSteps(in, steps)
	if werr != nil {
		return nil, werr
	}
	after, err := ApplyMultiOutput(in.Notes, &MultiOutput{Steps: ws})
	if err != nil {
		return nil, errf("internal", "applying a partial plan: %v", err)
	}
	w := &MultiIn{Notes: after, Paths: in.Paths}
	return w, nil
}

// ---- issue.release (§7.1) --------------------------------------------------------------

var releaseStrip = []string{"type", "status", "projects", "parent", "rank", "cycle", "release", "closed_at"}

func planIssueRelease(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Issue  string `json:"issue"`
		Strip  *bool  `json:"strip"`
		Orphan bool   `json:"orphan"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	strip := a.Strip == nil || *a.Strip
	// a non-issue is a no-op, not an error
	r, ferr := b.findIssue(a.Issue)
	if ferr != nil {
		if ferr.Code == ErrWrongKind {
			return nil, map[string]any{"path": mdPath(strings.TrimSpace(a.Issue)), "released": false}, nil
		}
		// a retry by the key of an issue that was already released is a no-op
		if ferr.Code == ErrNotFound && reKeyArg.MatchString(strings.TrimSpace(a.Issue)) {
			for _, p := range SortedKeys(in.Notes) {
				if metaString(noteMeta(in.Notes[p], ctx), "released_key") == strings.TrimSpace(a.Issue) {
					return nil, map[string]any{"path": p, "released": false}, nil
				}
			}
		}
		return nil, nil, ferr
	}
	ch := b.children()[r]
	var steps []rawStep
	if len(ch) > 0 {
		if !a.Orphan {
			e := errf(ErrConflict, "%s has %d children (orphan: true clears their parent)", r.key, len(ch))
			e.Details = map[string]any{"children": len(ch)}
			return nil, nil, e
		}
		if len(ch) > 500 {
			return nil, nil, errf(ErrConflict, "%s has more than 500 children", r.key)
		}
		sorted := append([]*issueRow(nil), ch...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i].path < sorted[j].path })
		for _, c := range sorted {
			pt := newPatch(c.meta)
			pt.put("parent", nil)
			if st := b.patchStep(c.path, pt); st != nil {
				steps = append(steps, *st)
			}
		}
	}
	pt := newPatch(r.meta)
	pt.put("lumi", nil)
	if r.key != "" {
		pt.put("released_key", r.key)
	}
	pt.put("key", nil)
	if strip {
		for _, k := range releaseStrip {
			pt.put(k, nil)
		}
	}
	if st := b.patchStep(r.path, pt); st != nil {
		steps = append(steps, *st)
	}
	return steps, map[string]any{"path": r.path, "released": true, "key": r.key, "orphaned": len(ch)}, nil
}

// ---- issue.relocate (§7 table) ---------------------------------------------------------

// RelocateBatch is the bound of one issue.relocate request: moved notes
// plus the notes whose links the moves rewrite.
const RelocateBatch = 500

// adoptInstant is the creation instant of a note: frontmatter created_at,
// else the server row's created_at, else mtime; the source names which.
func adoptInstant(in *MultiIn, p string, meta map[string]any, ctx *Ctx) (wall, source string) {
	try := func(s, src string) bool {
		if strings.TrimSpace(s) == "" {
			return false
		}
		if t, ok := ParseInstant(s, ctx.TZ); ok {
			wall, source = t.In(BookLocation(ctx.TZ)).Format("2006-01-02T15:04:05"), src
			return true
		}
		return false
	}
	n := in.Notes[p]
	if try(metaString(meta, "created_at"), "created_at") || try(n.CreatedAt, "row") || try(n.MTime, "mtime") {
		return wall, source
	}
	return "", ""
}

// issueTargetDir is the folder issue.create would use for this note today:
// the rule folder of its first resolvable project, else the default shard,
// both from the creation wall clock. ok is false without an instant.
func (b *book) issueTargetDir(p string, meta map[string]any, wall string, haveWall bool, warns *[]string) (string, bool) {
	if !haveWall || wall == "" {
		return "", false
	}
	root := b.ctx.folder("issue")
	for _, pr := range b.resolveProjectRefs(p, metaStrings(meta["projects"])) {
		if r := rulesOf(pr, warns); r != nil && r.folder != "" {
			if dir, ok := renderFolderPattern(r.folder, pr.stem, wall, b.ctx); ok {
				return dir, true
			}
			*warns = append(*warns, "folder_invalid:"+pr.stem)
		}
		break // only the first resolvable project
	}
	t, ok := ParseInstant(wall, b.ctx.TZ)
	if !ok {
		return "", false
	}
	return shardOf(root, t), true
}

// placedInShard: under from=any an issue inside a well-formed month shard
// of the issues root or of its rule folder prefix counts as placed.
func (b *book) placedInShard(dir, target string) bool {
	if reShardTail.MatchString(dir) {
		root := b.ctx.folder("issue")
		if strings.HasPrefix(dir, root+"/") {
			return true
		}
		if m := reShardTail.FindStringSubmatch(target); m != nil && m[1] != "" && strings.HasPrefix(dir, m[1]) {
			return true
		}
	}
	return false
}

type relocateMove struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Source string `json:"source"`
}

func planIssueRelocate(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Issues []string `json:"issues"`
		From   string   `json:"from"`
		DryRun bool     `json:"dry_run"`
		After  string   `json:"after"`
		Limit  int      `json:"limit"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	bound := RelocateBatch
	if a.Limit < 0 || a.Limit > RelocateBatch {
		return nil, nil, errf(ErrInvalidArgs, "limit is 1 to %d", RelocateBatch)
	}
	if a.Limit > 0 {
		bound = a.Limit
	}
	switch a.From {
	case "", "flat", "any":
	default:
		return nil, nil, errf(ErrInvalidArgs, "from is flat or any")
	}
	if a.From == "any" && len(a.Issues) > 0 {
		return nil, nil, errf(ErrInvalidArgs, "from: any selects by itself; pass issues or from, not both")
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	explicit := len(a.Issues) > 0
	var cand []*issueRow
	if explicit {
		seen := map[string]bool{}
		for _, ref := range a.Issues {
			r, e := b.findIssue(ref)
			if e != nil {
				return nil, nil, e
			}
			if !seen[r.path] {
				seen[r.path] = true
				cand = append(cand, r)
			}
		}
	} else {
		root := ctx.folder("issue")
		for _, r := range b.rows {
			if a.From == "any" || path.Dir(r.path) == root {
				cand = append(cand, r)
			}
		}
	}
	sort.Slice(cand, func(i, j int) bool { return cand[i].path < cand[j].path })
	moves := []relocateMove{}
	conflicts := []map[string]string{}
	skipped, rewritten, used := 0, 0, 0
	var next string
	working := in
	var allSteps []rawStep
	for i, r := range cand {
		if a.After != "" && r.path <= a.After {
			continue
		}
		var warns []string
		wall, src := adoptInstant(in, r.path, r.meta, ctx)
		target, ok := b.issueTargetDir(r.path, r.meta, wall, wall != "", &warns)
		if !ok {
			skipped++
			continue
		}
		dir := path.Dir(r.path)
		if dir == "." {
			dir = ""
		}
		if dir == target {
			skipped++
			continue
		}
		if !explicit && a.From == "any" && b.placedInShard(dir, target+"/"+path.Base(r.path)) {
			skipped++
			continue
		}
		to := path.Join(target, path.Base(r.path))
		if working.exists(to) {
			conflicts = append(conflicts, map[string]string{"path": r.path, "to": to})
			continue
		}
		mraw, _ := json.Marshal(map[string]any{"path": r.path, "to": to})
		ms, mres, merr := planNoteMove(working, mraw, ctx)
		if merr != nil {
			return nil, nil, merr
		}
		cost := len(ms)
		if used > 0 && used+cost > bound {
			next = lastMoved(moves)
			break
		}
		moves = append(moves, relocateMove{From: r.path, To: to, Source: src})
		used += cost
		if rw, ok := mres.(map[string]any)["rewritten"].([]rewriteCount); ok {
			rewritten += len(rw)
		}
		if !a.DryRun {
			allSteps = append(allSteps, ms...)
			w, werr := workingBook(working, ctx, ms)
			if werr != nil {
				return nil, nil, werr
			}
			working = w
		} else {
			// a dry run still tracks the paths so collisions between the batch's own moves show
			w, werr := workingBook(working, ctx, ms)
			if werr != nil {
				return nil, nil, werr
			}
			working = w
		}
		if used >= bound && i < len(cand)-1 {
			next = r.path
			break
		}
	}
	res := map[string]any{"moves": moves, "skipped": skipped, "conflicts": conflicts, "rewritten": rewritten, "dry_run": a.DryRun}
	if next != "" {
		res["next"] = next
	}
	if a.DryRun {
		return nil, res, nil
	}
	return allSteps, res, nil
}

func lastMoved(ms []relocateMove) string {
	if len(ms) == 0 {
		return ""
	}
	return ms[len(ms)-1].From
}

// ---- issue.list since: the index delta contract (§3.5) ---------------------------------

// IndexNote is one note as the server index knows it: the current state
// of a live note, or a tombstone (Deleted) after a delete.
type IndexNote struct {
	ID        string `json:"id"`
	Path      string `json:"path,omitempty"`
	Kind      string `json:"kind,omitempty"` // issue | project | cycle | release | "" (plain)
	ChangeSeq int    `json:"change_seq"`
	Deleted   bool   `json:"deleted,omitempty"`
}

// IndexDelta is the answer of `issue.list {since}`: rows in `seq` order,
// the ids to forget, the cursor to send next (Head) and whether more
// follow. Resync is true (HTTP 410 resync_required) when since is below
// the tombstone floor.
type IndexDelta struct {
	Rows    []IndexNote `json:"rows"`
	Removed []string    `json:"removed"`
	Head    int         `json:"head"`
	More    bool        `json:"more"`
	Resync  bool        `json:"resync,omitempty"`
}

// ComputeIndexDelta is the reference of `issue.list {since}`: a note
// changed after `since` is a row when it is an indexed kind, and a
// removed id when it was deleted or is no longer an indexed kind (an
// issue released, a hand edit removing `lumi:`). Events are cut at
// `limit` by seq and never split a seq; Head is the last seq returned
// when more follows, else the server head.
func ComputeIndexDelta(notes []IndexNote, since, head, tombstoneFloor, limit int) IndexDelta {
	if since < tombstoneFloor {
		return IndexDelta{Rows: []IndexNote{}, Removed: []string{}, Head: head, Resync: true}
	}
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	var ev []IndexNote
	for _, n := range notes {
		if n.ChangeSeq > since {
			ev = append(ev, n)
		}
	}
	sort.SliceStable(ev, func(i, j int) bool {
		if ev[i].ChangeSeq != ev[j].ChangeSeq {
			return ev[i].ChangeSeq < ev[j].ChangeSeq
		}
		return ev[i].ID < ev[j].ID
	})
	out := IndexDelta{Rows: []IndexNote{}, Removed: []string{}, Head: head}
	cut := len(ev)
	if len(ev) > limit {
		cut = limit
		for cut > 0 && cut < len(ev) && ev[cut].ChangeSeq == ev[cut-1].ChangeSeq {
			cut-- // never split one seq across pages
		}
		if cut == 0 { // one seq holds more than limit events: take it whole
			cut = limit
			for cut < len(ev) && ev[cut].ChangeSeq == ev[cut-1].ChangeSeq {
				cut++
			}
		}
		out.More = cut < len(ev)
	}
	for _, n := range ev[:cut] {
		switch {
		case n.Deleted, !indexedKind(n.Kind):
			out.Removed = append(out.Removed, n.ID)
		default:
			out.Rows = append(out.Rows, n)
		}
	}
	if out.More {
		out.Head = ev[cut-1].ChangeSeq
	}
	return out
}

func indexedKind(k string) bool {
	switch k {
	case "issue", "project", "cycle", "release":
		return true
	}
	return false
}
