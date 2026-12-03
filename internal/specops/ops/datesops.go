package ops

// Date ops (docs/SPEC-DATES.md §3): date.set, agenda.read, daily.open
// and the canvas timeline layout. The token reader is dates.go.

import (
	"encoding/json"
	"math"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DailyConfig is a book's daily-note setting (SPEC-DATES §5). The
// executor fills Ctx.Daily from the book settings; local books read
// `.lumi/book.yaml`.
type DailyConfig struct {
	Folder   string `json:"folder"`             // "" = book root
	Format   string `json:"format,omitempty"`   // moment subset: YYYY YY MM M DD D [literal]; "/" makes folders
	Template string `json:"template,omitempty"` // book-relative path of the template note
}

// DefaultDaily is the setting of a book that never chose one.
var DefaultDaily = DailyConfig{Folder: "Diário", Format: "YYYY-MM-DD"}

func (c *Ctx) daily() DailyConfig {
	if c.Daily == nil {
		return DefaultDaily
	}
	d := *c.Daily
	if d.Format == "" {
		d.Format = DefaultDaily.Format
	}
	d.Folder = strings.Trim(d.Folder, "/")
	return d
}

// ---- daily-note paths ------------------------------------------------------

var reDailyTok = regexp.MustCompile(`\[[^\]]*\]|YYYY|YY|MM|M|DD|D`)

// FormatDaily renders date (YYYY-MM-DD) with a daily format.
func FormatDaily(date, format string) string {
	t, ok := parseDay(date)
	if !ok {
		return ""
	}
	return reDailyTok.ReplaceAllStringFunc(format, func(tok string) string {
		switch tok {
		case "YYYY":
			return strconv.Itoa(t.Year())
		case "YY":
			return pad2(t.Year() % 100)
		case "MM":
			return pad2(int(t.Month()))
		case "M":
			return strconv.Itoa(int(t.Month()))
		case "DD":
			return pad2(t.Day())
		case "D":
			return strconv.Itoa(t.Day())
		}
		return tok[1 : len(tok)-1]
	})
}

// DailyPath is the book-relative path of the daily note for date.
func DailyPath(date string, cfg DailyConfig) string {
	if cfg.Format == "" {
		cfg.Format = DefaultDaily.Format
	}
	p := FormatDaily(date, cfg.Format) + ".md"
	if f := strings.Trim(cfg.Folder, "/"); f != "" {
		p = f + "/" + p
	}
	return p
}

// DailyDate reports the date of a daily note at p, or ok=false.
func DailyDate(p string, cfg DailyConfig) (string, bool) {
	if cfg.Format == "" {
		cfg.Format = DefaultDaily.Format
	}
	folder := strings.Trim(cfg.Folder, "/")
	if folder != "" {
		if !strings.HasPrefix(p, folder+"/") {
			return "", false
		}
		p = p[len(folder)+1:]
	}
	if !strings.HasSuffix(p, ".md") {
		return "", false
	}
	p = strings.TrimSuffix(p, ".md")
	var re strings.Builder
	re.WriteString("^")
	var groups []string
	last := 0
	for _, m := range reDailyTok.FindAllStringIndex(cfg.Format, -1) {
		re.WriteString(regexp.QuoteMeta(cfg.Format[last:m[0]]))
		tok := cfg.Format[m[0]:m[1]]
		switch tok {
		case "YYYY":
			re.WriteString(`(\d{4})`)
		case "YY", "MM", "DD":
			re.WriteString(`(\d{2})`)
		case "M", "D":
			re.WriteString(`(\d{1,2})`)
		default:
			re.WriteString(regexp.QuoteMeta(tok[1 : len(tok)-1]))
			last = m[1]
			continue
		}
		groups = append(groups, tok)
		last = m[1]
	}
	re.WriteString(regexp.QuoteMeta(cfg.Format[last:]))
	re.WriteString("$")
	rx, err := regexp.Compile(re.String())
	if err != nil {
		return "", false
	}
	m := rx.FindStringSubmatch(p)
	if m == nil {
		return "", false
	}
	y, mo, d := -1, -1, -1
	for i, g := range groups {
		n, _ := strconv.Atoi(m[i+1])
		switch g {
		case "YYYY":
			y = n
		case "YY":
			y = 2000 + n
		case "MM", "M":
			mo = n
		case "DD", "D":
			d = n
		}
	}
	if y < 0 || mo < 0 || d < 0 {
		return "", false
	}
	s := strconv.Itoa(y) + "-" + pad2(mo) + "-" + pad2(d)
	if len(s) != 10 || !ValidDate(s) {
		return "", false
	}
	// The path must be exactly the canonical rendering (no 2026-12-1 for DD).
	if FormatDaily(s, cfg.Format) != p {
		return "", false
	}
	return s, true
}

// ---- date.set ---------------------------------------------------------------

type dateTarget struct {
	ID   string `json:"id"`
	Lane string `json:"lane"`
	H    string `json:"h"`
	I    *int   `json:"i"`
	N    *int   `json:"n"`
	Node string `json:"node"`
	Note bool   `json:"note"`
}

var dateFields = map[string]bool{"due": true, "scheduled": true, "start": true, "end": true, "date": true, "time": true, "remind": true, "recurrence": true}

type seg struct {
	s   string
	off int
}

var reRemindValue = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})(?: (\d{1,2}:\d{2}))?$`)

// validDateValue checks a date.set value for a field and normalises it.
func validDateValue(field, v string, note bool) (string, *OpError) {
	switch field {
	case "due", "scheduled", "start", "end", "date":
		if note {
			if d, t := parseISODateTime(v); d != "" {
				if t != "" {
					return d + "T" + t, nil
				}
				return d, nil
			}
			return "", errf(ErrInvalidArgs, "%s must be YYYY-MM-DD or YYYY-MM-DDTHH:MM", field)
		}
		if !ValidDate(v) {
			return "", errf(ErrInvalidArgs, "%s must be YYYY-MM-DD", field)
		}
		return v, nil
	case "time":
		hm, ok := NormTime(v)
		if !ok {
			return "", errf(ErrInvalidArgs, "time must be HH:MM")
		}
		return hm, nil
	case "remind":
		m := reRemindValue.FindStringSubmatch(strings.Replace(v, "T", " ", 1))
		if m == nil || !ValidDate(m[1]) {
			return "", errf(ErrInvalidArgs, "remind must be YYYY-MM-DD or YYYY-MM-DD HH:MM")
		}
		if m[2] == "" {
			return m[1], nil
		}
		hm, ok := NormTime(m[2])
		if !ok {
			return "", errf(ErrInvalidArgs, "remind time must be HH:MM")
		}
		if note {
			return m[1] + "T" + hm, nil
		}
		return m[1] + " " + hm, nil
	case "recurrence":
		v = strings.Join(strings.Fields(v), " ")
		if _, ok := ParseRecurrence(v); !ok {
			return "", errf(ErrInvalidArgs, "recurrence must be a rule like \"every week\"")
		}
		return v, nil
	}
	return "", errf(ErrInvalidArgs, "unknown field %q", field)
}

// canonicalDateToken is the token date.set appends (SPEC-DATES §2).
func canonicalDateToken(field, v, form string) string {
	switch field {
	case "due":
		if form == "card" {
			return "@{" + v + "}"
		}
		return "📅 " + v
	case "scheduled":
		return "⏳ " + v
	case "start":
		return "🛫 " + v
	case "time":
		return "@@{" + v + "}"
	case "remind":
		return "(@" + v + ")"
	case "recurrence":
		return "🔁 " + v
	}
	return ""
}

type segTok struct {
	DateToken
	seg int
}

// planDateOnSegs sets field on a task line, a card or a canvas node text
// (segs: the content lines, absolute offsets; appends go to segs[0]).
// form is task|card|node. val == nil clears.
func planDateOnSegs(segs []seg, field string, val *string, form string) ([]Edit, *OpError) {
	var toks []segTok
	for i, s := range segs {
		for _, t := range ParseDateTokens(s.s) {
			toks = append(toks, segTok{t, i})
		}
	}
	find := func(f string, pred func(segTok) bool) *segTok {
		for i := range toks {
			if toks[i].Field == f && (pred == nil || pred(toks[i])) {
				return &toks[i]
			}
		}
		return nil
	}
	abs := func(t *segTok, s, e int, ins string) Edit {
		o := segs[t.seg].off
		return Edit{o + s, o + e, ins}
	}
	remove := func(t *segTok) Edit {
		s, e := tokenRemoval(segs[t.seg].s, Token{Start: t.Start, End: t.End})
		return abs(t, s, e, "")
	}
	appendTok := func(tok string) Edit {
		line := segs[0].s
		p := appendPoint(line)
		ins := tok
		if p > 0 {
			ins = " " + ins
		}
		return Edit{segs[0].off + p, segs[0].off + p, ins}
	}
	var es []Edit
	switch field {
	case "due", "scheduled", "start", "recurrence":
		t := find(field, nil)
		switch {
		case t == nil && val == nil:
		case t == nil:
			es = append(es, appendTok(canonicalDateToken(field, *val, form)))
		case val == nil:
			es = append(es, remove(t))
		default:
			es = append(es, abs(t, t.VStart, t.VEnd, *val))
		}
	case "remind":
		t := find("remind", nil)
		switch {
		case t == nil && val == nil:
		case t == nil:
			es = append(es, appendTok(canonicalDateToken("remind", *val, form)))
		case val == nil:
			es = append(es, remove(t))
		default:
			end := t.VEnd
			if t.TEnd >= 0 {
				end = t.TEnd
			}
			v := *val
			if t.Form != "reminder" && t.TStart >= 0 && t.TStart > t.VEnd && segs[t.seg].s[t.VEnd] == 'T' {
				v = strings.Replace(v, " ", "T", 1)
			}
			es = append(es, abs(t, t.VStart, end, v))
		}
	case "time":
		if t := find("time", nil); t != nil || form == "card" {
			switch {
			case t == nil && val == nil:
			case t == nil:
				es = append(es, appendTok(canonicalDateToken("time", *val, form)))
			case val == nil:
				es = append(es, remove(t))
			default:
				es = append(es, abs(t, t.VStart, t.VEnd, *val))
			}
			break
		}
		// Tasks have no time: the time lives on a timed due (Dataview) or
		// in the reminder token (SPEC-DATES §2).
		if t := find("due", func(t segTok) bool { return t.TStart >= 0 }); t != nil {
			if val == nil {
				es = append(es, abs(t, t.VEnd, t.TEnd, ""))
			} else {
				es = append(es, abs(t, t.TStart, t.TEnd, *val))
			}
			break
		}
		if t := find("remind", nil); t != nil {
			switch {
			case val == nil && t.TStart >= 0:
				es = append(es, abs(t, t.VEnd, t.TEnd, ""))
			case val == nil:
			case t.TStart >= 0:
				es = append(es, abs(t, t.TStart, t.TEnd, *val))
			default:
				es = append(es, abs(t, t.VEnd, t.VEnd, " "+*val))
			}
			break
		}
		if val == nil {
			break
		}
		due := find("due", nil)
		if due == nil {
			return nil, errf(ErrInvalidArgs, "a time needs a due date (set due first, or set remind)")
		}
		es = append(es, appendTok(canonicalDateToken("remind", due.Value+" "+*val, form)))
	default:
		return nil, errf(ErrInvalidArgs, "field %q does not apply here", field)
	}
	out := es[:0]
	for _, e := range es {
		if e.From == e.To {
			out = append(out, e)
			continue
		}
		cur := ""
		for _, s := range segs {
			if e.From >= s.off && e.To <= s.off+len(s.s) {
				cur = s.s[e.From-s.off : e.To-s.off]
			}
		}
		if t, ok := DiffRange(cur, e.Insert, e.From); ok {
			out = append(out, t)
		}
	}
	return out, nil
}

func planDateSet(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Target dateTarget      `json:"target"`
		Field  string          `json:"field"`
		Value  json.RawMessage `json:"value"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if len(a.Value) == 0 {
		return nil, errf(ErrInvalidArgs, "value is required (null clears)")
	}
	tg := a.Target
	isNote := tg.Note
	var val *string
	if strings.TrimSpace(string(a.Value)) != "null" {
		var s string
		if json.Unmarshal(a.Value, &s) != nil {
			return nil, errf(ErrInvalidArgs, "value must be a string or null")
		}
		v, err := validDateValue(a.Field, strings.TrimSpace(s), isNote)
		if err != nil {
			return nil, err
		}
		val = &v
	} else if !dateFields[a.Field] {
		return nil, errf(ErrInvalidArgs, "unknown field %q", a.Field)
	}
	switch {
	case isNote:
		if tg.ID != "" || tg.H != "" || tg.Node != "" {
			return nil, errf(ErrInvalidArgs, "target: note takes no address")
		}
		if ctx.Kind == "canvas" {
			return nil, errf(ErrWrongKind, "canvas notes have no frontmatter")
		}
		if a.Field == "time" {
			return nil, errf(ErrInvalidArgs, "notes take a datetime due (YYYY-MM-DDTHH:MM), not time")
		}
		p := MetaPatch{}
		if val == nil {
			if _, ok := currentMeta(text, ctx)[a.Field]; ok {
				p.Unset = []string{a.Field}
			}
		} else {
			p.Set = map[string]any{a.Field: *val}
		}
		plan := &Plan{}
		withMeta(text, ctx, plan, p)
		meta := map[string]any{}
		for k, v := range currentMeta(text, ctx) {
			meta[k] = v
		}
		for k, v := range p.Set {
			meta[k] = v
		}
		for _, k := range p.Unset {
			delete(meta, k)
		}
		plan.Result = map[string]any{"target": map[string]any{"note": true}, "dates": FrontmatterDates(meta)}
		return plan, nil
	case a.Field == "end" || a.Field == "date":
		return nil, errf(ErrInvalidArgs, "%s applies to notes only ({\"note\": true})", a.Field)
	case tg.Node != "":
		if ctx.Kind != "canvas" {
			return nil, errf(ErrWrongKind, "node targets apply to canvases")
		}
		p, err := needCanvas(text, ctx)
		if err != nil {
			return nil, err
		}
		n := p.node(tg.Node)
		if n == nil {
			return nil, staleCanvas(p, "node %q not found", tg.Node)
		}
		tv := n.raw.get("text")
		if n.typ != "text" || !tv.isStr() {
			return nil, errf(ErrInvalidArgs, "dates live in text nodes")
		}
		nt := tv.s
		var segs []seg
		off := 0
		for _, l := range strings.Split(nt, "\n") {
			segs = append(segs, seg{strings.TrimSuffix(l, "\r"), off})
			off += len(l) + 1
		}
		es, oerr := planDateOnSegs(segs, a.Field, val, "node")
		if oerr != nil {
			return nil, oerr
		}
		newText := Apply(nt, mustNorm(nt, es))
		plan := &Plan{Result: map[string]any{"target": map[string]any{"node": tg.Node}, "dates": nodeDates(newText)}}
		if newText == nt {
			return plan, nil
		}
		out := n.raw.clone()
		out.set("text", jstr(newText))
		d := p.data
		d.nodes = append([]*jval(nil), d.nodes...)
		for i, r := range d.nodes {
			if r == n.raw {
				d.nodes[i] = out
			}
		}
		plan.Edits = commitCanvas(text, p, d)
		return plan, nil
	case ctx.Kind == "canvas":
		return nil, errf(ErrInvalidArgs, "canvas targets are {\"node\": id}")
	case ctx.Kind == "board":
		if tg.N != nil {
			return nil, errf(ErrInvalidArgs, "card targets are {id} or {lane, h, i}")
		}
		b, err := needBoard(text, ctx)
		if err != nil {
			return nil, err
		}
		ca := CardAddr{ID: tg.ID, Lane: tg.Lane, H: tg.H}
		if tg.I != nil {
			ca.I = *tg.I
		}
		c, err := resolveCard(b, ctx, ca)
		if err != nil {
			return nil, err
		}
		segs := cardSegs(b, c)
		es, oerr := planDateOnSegs(segs, a.Field, val, "card")
		if oerr != nil {
			return nil, oerr
		}
		after := Apply(b.Text, mustNorm(b.Text, es))
		ab := ParseKanban(after)
		nc := ab.Lanes[c.Lane].Cards[c.Index]
		return &Plan{Edits: es, Result: map[string]any{"target": addrOf(ab, nc), "dates": cardDates(ab, nc)}}, nil
	default:
		if tg.Lane != "" || tg.I != nil {
			return nil, errf(ErrInvalidArgs, "task targets are {id} or {h, n}")
		}
		if err := needMarkdown(ctx); err != nil {
			return nil, err
		}
		la := LineAddr{ID: tg.ID, H: tg.H}
		if tg.N != nil {
			la.N = *tg.N
		}
		ls := scanMarkdown(text)
		i, err := resolveLine(text, ls, la, isTask, ctx)
		if err != nil {
			return nil, err
		}
		l := ls[i]
		es, oerr := planDateOnSegs([]seg{{text[l.contentStart:l.cEnd], l.contentStart}}, a.Field, val, "task")
		if oerr != nil {
			return nil, oerr
		}
		after := Apply(text, mustNorm(text, es))
		als := scanMarkdown(after)
		return &Plan{Edits: es, Result: map[string]any{"target": lineAddrOf(als, i, isTask), "dates": DatesOf(als[i].s)}}, nil
	}
}

// cardSegs: the card's first line after the checkbox, then its
// continuation lines (absolute offsets, CR stripped).
func cardSegs(b *Board, c *Card) []seg {
	var segs []seg
	pos := c.TextStart
	for pos <= c.TextEnd {
		_, ce, next := lineAt(b.Text, pos)
		if ce > c.TextEnd {
			ce = c.TextEnd
		}
		segs = append(segs, seg{b.Text[pos:ce], pos})
		if next <= pos || next > c.TextEnd {
			break
		}
		pos = next
	}
	return segs
}

func cardDates(b *Board, c *Card) Dates {
	var d Dates
	for _, s := range cardSegs(b, c) {
		d.merge(DatesOf(s.s))
	}
	return d
}

func nodeDates(text string) Dates {
	var d Dates
	for _, l := range strings.Split(text, "\n") {
		d.merge(DatesOf(strings.TrimSuffix(l, "\r")))
	}
	return d
}

// ---- agenda ------------------------------------------------------------------

// AgendaItem is one dated (or undated) thing in a book (SPEC-DATES §3.2).
type AgendaItem struct {
	Kind       string   `json:"kind"` // task|card|canvas|note|daily
	Note       string   `json:"note"`
	Addr       any      `json:"addr,omitempty"`
	Line       int      `json:"line,omitempty"` // 1-based source line (tasks, cards)
	Order      int      `json:"order"`          // document order inside the note
	Title      string   `json:"title"`
	Date       string   `json:"date,omitempty"` // the primary date the item is filed under
	Due        string   `json:"due,omitempty"`
	Scheduled  string   `json:"scheduled,omitempty"`
	Start      string   `json:"start,omitempty"`
	End        string   `json:"end,omitempty"`
	Time       string   `json:"time,omitempty"`
	Remind     string   `json:"remind,omitempty"`
	Recurrence string   `json:"recurrence,omitempty"`
	Done       bool     `json:"done"`
	Overdue    bool     `json:"overdue,omitempty"`
	Lane       string   `json:"lane,omitempty"`
	Board      string   `json:"board,omitempty"`
	Priority   string   `json:"priority,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	Assignees  []string `json:"assignees,omitempty"`
	Color      string   `json:"color,omitempty"` // canvas node colour
	// Status is the task/card marker when it is not plain GFM
	// (SPEC-PROJECTS §2): IN_PROGRESS shows as "em andamento".
	Status *StatusView `json:"status,omitempty"`
	// LinkedNote is the note a task or card links to when that note is
	// an agenda item of its own with the same due or remind (a promoted
	// item, SPEC-DATES §3.2): the note's item is folded into this one.
	LinkedNote string `json:"linked_note,omitempty"`
	// links are the item's link targets as written (LinkAgenda resolves
	// them against the book's paths).
	links []agendaLink
	// status is a note item's frontmatter status (CloseAgendaByWorkflow
	// closes it when it is its project's last workflow lane).
	status string
}

// agendaLink is one link of a task or card's text, unresolved.
type agendaLink struct {
	wiki   bool
	target string // wikilink target or markdown destination
}

// itemLinks lists the non-embed links of a task or card's text.
func itemLinks(text string) []agendaLink {
	var out []agendaLink
	for _, l := range ScanLinks(text, 0) {
		if l.Embed {
			continue
		}
		if l.Wiki {
			out = append(out, agendaLink{wiki: true, target: l.Target})
		} else {
			out = append(out, agendaLink{target: l.Dest})
		}
	}
	return out
}

func (it *AgendaItem) setDates(d Dates) {
	it.Due, it.Scheduled, it.Start, it.End = d.Due, d.Scheduled, d.Start, d.End
	it.Time, it.Remind, it.Recurrence, it.Priority = d.Time, d.Remind, d.Recurrence, d.Priority
	it.Date = d.Primary()
	// A task's time is its reminder's when that falls on the filed date.
	if it.Time == "" && len(d.Remind) == 16 && d.Remind[:10] == it.Date {
		it.Time = d.Remind[11:]
	}
}

var reWS = regexp.MustCompile(`[ \t]+`)

// agendaTitle strips date and metadata tokens from a line of prose.
func agendaTitle(s string) (title string, tags, people []string) {
	var cut []Edit
	for _, t := range ParseDateTokens(s) {
		cut = append(cut, Edit{t.Start, t.End, ""})
	}
	for _, t := range ParseTokens(s) {
		switch t.Field {
		case "tag":
			tags = append(tags, t.Value)
		case "assignee":
			people = append(people, t.Value)
		}
		cut = append(cut, Edit{t.Start, t.End, ""})
	}
	// links read as their labels: [label](dest) → label, [[t|alias]] →
	// alias, [[t]] → t, [[#h]] → h (embeds stay as written)
	for _, l := range ScanLinks(s, 0) {
		if l.Embed {
			continue
		}
		cut = append(cut, Edit{l.Start, l.End, linkLabelText(l)})
	}
	sort.SliceStable(cut, func(i, j int) bool { return cut[i].From < cut[j].From })
	var b strings.Builder
	last := 0
	for _, e := range cut {
		if e.From < last {
			if e.To > last {
				last = e.To
			}
			continue
		}
		b.WriteString(s[last:e.From])
		b.WriteString(e.Insert)
		last = e.To
	}
	b.WriteString(s[last:])
	return strings.TrimSpace(reWS.ReplaceAllString(b.String(), " ")), tags, people
}

// linkLabelText is what a link reads as in plain text.
func linkLabelText(l LinkRef) string {
	switch {
	case !l.Wiki:
		return unescapeMD(l.Label)
	case l.HasAlias && strings.TrimSpace(l.Alias) != "":
		return strings.TrimSpace(l.Alias)
	case l.Target != "":
		return l.Target
	}
	return l.Frag
}

func agendaNoteTitle(p string, meta map[string]any) string {
	if t, ok := meta["title"].(string); ok && strings.TrimSpace(t) != "" {
		return strings.TrimSpace(t)
	}
	base := path.Base(p)
	if i := strings.LastIndexByte(base, '.'); i > 0 {
		base = base[:i]
	}
	return base
}

// AgendaNote lists every agenda item of one note, unfiltered (the server
// keeps this per note in its index). ctx supplies the frontmatter mode
// and the daily setting.
func AgendaNote(p string, n NoteIn, ctx Ctx) []AgendaItem {
	nc := noteCtx(&ctx, p, n)
	var out []AgendaItem
	order := 0
	add := func(it AgendaItem) {
		it.Note = p
		it.Order = order
		order++
		out = append(out, it)
	}
	text := n.Text
	var meta map[string]any
	if nc.Kind != "canvas" {
		meta = noteMeta(n, nc)
	}
	if day, ok := DailyDate(p, nc.daily()); ok {
		add(AgendaItem{Kind: "daily", Title: agendaNoteTitle(p, nil), Date: day, Addr: map[string]any{"note": true}})
	} else if fd := FrontmatterDates(meta); !fd.IsZero() {
		it := AgendaItem{Kind: "note", Title: agendaNoteTitle(p, meta), Addr: map[string]any{"note": true}}
		it.setDates(fd)
		if it.Date == "" && fd.End != "" {
			it.Date = fd.End
		}
		if s, ok := meta["status"].(string); ok {
			it.status = s
			it.Done = StatusCloses(s, nil)
		}
		add(it)
	}
	switch nc.Kind {
	case "board":
		b := ParseKanban(text)
		board := agendaNoteTitle(p, meta)
		for _, l := range b.Lanes {
			for _, c := range l.Cards {
				segs := cardSegs(b, c)
				d := cardDates(b, c)
				title, tags, people := agendaTitle(segs[0].s)
				it := AgendaItem{Kind: "card", Addr: addrOf(b, c), Line: strings.Count(text[:c.Start], "\n") + 1,
					Title: title, Tags: tags, Assignees: people, Lane: l.Title, Board: board,
					Done:  nc.cardDone(c) || l.Complete || d.Done != "" || d.Cancelled != "",
					links: itemLinks(text[c.TextStart:c.TextEnd])}
				if c.HasCheckbox {
					st := nc.statuses().Of(c.Status)
					if !st.IsTask() {
						continue // NON_TASK markers are not agenda items
					}
					it.Status = statusView(nc.statuses(), c.Status, c.Modifier)
				}
				it.setDates(d)
				add(it)
			}
		}
	case "canvas":
		cp, err := parseCanvasText(text)
		if err != nil {
			return out
		}
		for _, nd := range cp.nodes {
			tv := nd.raw.get("text")
			if nd.typ != "text" || !tv.isStr() {
				continue
			}
			d := nodeDates(tv.s)
			if d.IsZero() && d.Recurrence == "" {
				continue // undated text nodes are not agenda items
			}
			first := ""
			for _, l := range strings.Split(tv.s, "\n") {
				if strings.TrimSpace(l) != "" {
					first = strings.TrimSuffix(l, "\r")
					break
				}
			}
			first = strings.TrimLeft(first, "# ")
			first = strings.TrimPrefix(strings.TrimPrefix(first, "- [ ] "), "- [x] ")
			title, tags, people := agendaTitle(first)
			it := AgendaItem{Kind: "canvas", Addr: map[string]any{"node": nd.id}, Title: title, Tags: tags, Assignees: people,
				Done: d.Done != "" || d.Cancelled != "", Color: nd.raw.get("color").strOr("")}
			it.setDates(d)
			add(it)
		}
	default:
		ls := scanMarkdown(text)
		for i, l := range ls {
			if !isTask(l) {
				continue
			}
			d := DatesOf(l.s)
			title, tags, people := agendaTitle(text[l.contentStart:l.cEnd])
			st := nc.statuses().Of(l.status)
			if !st.IsTask() {
				continue // NON_TASK markers are not agenda items
			}
			it := AgendaItem{Kind: "task", Addr: lineAddrOf(ls, i, isTask), Line: i + 1, Title: title, Tags: tags, Assignees: people,
				Done: st.Done() || d.Done != "" || d.Cancelled != "", Status: statusView(nc.statuses(), l.status, l.mod),
				links: itemLinks(text[l.contentStart:l.cEnd])}
			it.setDates(d)
			add(it)
		}
	}
	return out
}

// ProjectWorkflow is the folder and workflow lanes of a project note: p
// is <dir>/project.md (or project.md at the root) with `lumi: project`
// and a non-empty `workflow`. ctx supplies the frontmatter mode.
func ProjectWorkflow(p string, n NoteIn, ctx Ctx) (dir string, workflow []string, ok bool) {
	if p != "project.md" && !strings.HasSuffix(p, "/project.md") {
		return "", nil, false
	}
	meta := noteMeta(n, noteCtx(&ctx, p, n))
	if v, _ := meta["lumi"].(string); v != "project" {
		return "", nil, false
	}
	wf := stringList(meta["workflow"])
	if len(wf) == 0 {
		return "", nil, false
	}
	return dirOfPath(p), wf, true
}

// CloseAgendaByWorkflow marks done every "note" item whose frontmatter
// status is the last (Complete) lane of the workflow of the nearest
// project enclosing it (SPEC-DATES §3.2, SPEC-PROJECTS §1). workflows
// maps a project folder ("" = the book root) to its lanes
// (ProjectWorkflow). Run it over every item of the book before
// FilterAgenda.
func CloseAgendaByWorkflow(items []AgendaItem, workflows map[string][]string) {
	if len(workflows) == 0 {
		return
	}
	for i := range items {
		it := &items[i]
		if it.Kind != "note" || it.Done || it.status == "" {
			continue
		}
		best, found := "", false
		for d := range workflows {
			if (d == "" || strings.HasPrefix(it.Note, d+"/")) && (!found || len(d) > len(best)) {
				best, found = d, true
			}
		}
		if found && StatusCloses(it.status, workflows[best]) {
			it.Done = true
		}
	}
}

// AgendaQuery is agenda.read's args.
type AgendaQuery struct {
	From    string   `json:"from"`
	To      string   `json:"to"`
	Include []string `json:"include,omitempty"` // tasks|cards|canvas|notes|daily (default all)
	Done    bool     `json:"done,omitempty"`    // include done items
	Overdue *bool    `json:"overdue,omitempty"` // include undone items due before from (default true)
	Undated bool     `json:"undated,omitempty"` // include undated tasks and cards
	Limit   int      `json:"limit,omitempty"`   // default and max 2000
}

// ParseAgendaQuery decodes and checks agenda.read's args.
func ParseAgendaQuery(raw json.RawMessage) (AgendaQuery, *OpError) {
	var q AgendaQuery
	if err := decodeArgs(raw, &q); err != nil {
		return q, err
	}
	if !ValidDate(q.From) || !ValidDate(q.To) || q.To < q.From {
		return q, errf(ErrInvalidArgs, "from and to are YYYY-MM-DD with from ≤ to")
	}
	fa, _ := parseDay(q.From)
	if tb, _ := parseDay(q.To); tb.Sub(fa) > 366*24*time.Hour {
		return q, errf(ErrInvalidArgs, "the window is at most 366 days")
	}
	for _, k := range q.Include {
		if !agendaKinds[k] {
			return q, errf(ErrInvalidArgs, "include: unknown kind %q", k)
		}
	}
	if q.Limit <= 0 || q.Limit > 2000 {
		q.Limit = 2000
	}
	return q, nil
}

var agendaKinds = map[string]bool{"tasks": true, "cards": true, "canvas": true, "notes": true, "daily": true}
var kindGroup = map[string]string{"task": "tasks", "card": "cards", "canvas": "canvas", "note": "notes", "daily": "daily"}

// LinkAgenda sets LinkedNote on every task and card whose text links
// (wikilink or markdown link, resolved by the shared resolver relative to
// the item's note) to a note that is a "note" agenda item with the same
// due or the same remind (SPEC-DATES §3.2, dedupe). paths are the book's
// files (the resolver's index). Run it over every item of the book before
// FilterAgenda, which then drops the linked notes' own items.
func LinkAgenda(items []AgendaItem, paths []string) {
	notes := map[string]int{}
	for i := range items {
		if items[i].Kind == "note" {
			notes[items[i].Note] = i
		}
	}
	if len(notes) == 0 {
		return
	}
	var ix *LinkIndex
	for i := range items {
		it := &items[i]
		it.LinkedNote = ""
		if (it.Kind != "task" && it.Kind != "card") || len(it.links) == 0 {
			continue
		}
		if ix == nil {
			ix = NewLinkIndex(paths)
		}
		for _, l := range it.links {
			var p string
			var ok bool
			if l.wiki {
				p, _, ok = ix.Resolve(it.Note, l.target, nil)
			} else {
				p, ok = ix.ResolveMarkdown(it.Note, l.target)
			}
			if !ok || p == it.Note {
				continue
			}
			j, isNote := notes[p]
			if !isNote {
				continue
			}
			n := &items[j]
			if (it.Due != "" && it.Due == n.Due) || (it.Remind != "" && it.Remind == n.Remind) {
				it.LinkedNote = p
				break
			}
		}
	}
}

// FilterAgenda selects and sorts items for a query (SPEC-DATES §3.2). A
// "note" item is dropped when a selected task or card stands for it
// (LinkedNote, set by LinkAgenda).
func FilterAgenda(items []AgendaItem, q AgendaQuery, today string) map[string]any {
	inc := map[string]bool{}
	for _, k := range q.Include {
		inc[k] = true
	}
	overdue := q.Overdue == nil || *q.Overdue
	in := func(d string) bool { return d != "" && d[:10] >= q.From && d[:10] <= q.To }
	var out []AgendaItem
	for _, it := range items {
		if len(inc) > 0 && !inc[kindGroup[it.Kind]] {
			continue
		}
		if it.Done && !q.Done {
			continue
		}
		it.Overdue = !it.Done && it.Due != "" && it.Due < today
		ok := false
		dated := false
		for _, d := range []string{it.Due, it.Scheduled, it.Start, it.End, it.Date, it.Remind} {
			if d != "" {
				dated = true
				ok = ok || in(d)
			}
		}
		// spans (start/date … due/end) that cross the window
		s, e := it.Start, it.Due
		if s == "" {
			s = it.Date
		}
		if it.End != "" {
			e = it.End
		}
		if s != "" && e != "" && s <= q.To && e >= q.From {
			ok = true
		}
		if !ok && overdue && !it.Done && it.Due != "" && it.Due < q.From {
			ok = true
			it.Date = it.Due
		}
		if !ok && !dated && q.Undated && (it.Kind == "task" || it.Kind == "card") {
			ok = true
		}
		if ok {
			out = append(out, it)
		}
	}
	linked := map[string]bool{}
	for _, it := range out {
		if it.LinkedNote != "" {
			linked[it.LinkedNote] = true
		}
	}
	if len(linked) > 0 {
		kept := out[:0]
		for _, it := range out {
			if it.Kind == "note" && linked[it.Note] {
				continue
			}
			kept = append(kept, it)
		}
		out = kept
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.Date == "") != (b.Date == "") {
			return a.Date != ""
		}
		if a.Date != b.Date {
			return a.Date < b.Date
		}
		if a.Time != b.Time {
			return a.Time < b.Time // all-day ("") first
		}
		if a.Note != b.Note {
			return a.Note < b.Note
		}
		return a.Order < b.Order
	})
	res := map[string]any{"from": q.From, "to": q.To, "today": today}
	if len(out) > q.Limit {
		out = out[:q.Limit]
		res["truncated"] = true
	}
	if out == nil {
		out = []AgendaItem{}
	}
	res["items"] = out
	return res
}

func planAgendaRead(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	q, err := ParseAgendaQuery(raw)
	if err != nil {
		return nil, nil, err
	}
	keys := make([]string, 0, len(in.Notes))
	for k := range in.Notes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var all []AgendaItem
	wfs := map[string][]string{}
	for _, k := range keys {
		all = append(all, AgendaNote(k, in.Notes[k], *ctx)...)
		if d, wf, ok := ProjectWorkflow(k, in.Notes[k], *ctx); ok {
			wfs[d] = wf
		}
	}
	CloseAgendaByWorkflow(all, wfs)
	LinkAgenda(all, linkFiles(in))
	return nil, FilterAgenda(all, q, ctx.today()), nil
}

// ---- daily.open ----------------------------------------------------------------

// RenderDailyTemplate substitutes {{date}} (in the daily format),
// {{date:FORMAT}} and {{title}} through the shared renderer (no clock:
// {{time}} is left as written; {{cursor}} is removed).
func RenderDailyTemplate(s, date, format, title string) string {
	out, _ := RenderTemplate(s, TemplateVars{Title: title, Date: date, DateFormat: format})
	return out
}

func planDailyOpen(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Date     string `json:"date"`
		Template string `json:"template"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if a.Date == "" {
		a.Date = ctx.today()
	}
	if !ValidDate(a.Date) {
		return nil, nil, errf(ErrInvalidArgs, "date must be YYYY-MM-DD")
	}
	cfg := ctx.daily()
	p, err := cleanPath(DailyPath(a.Date, cfg), "")
	if err != nil {
		return nil, nil, err
	}
	if in.exists(p) {
		return nil, map[string]any{"path": p, "date": a.Date, "created": false}, nil
	}
	tpl := cfg.Template
	if a.Template != "" {
		tpl = a.Template
	}
	vars := ctx.templateVars(strings.TrimSuffix(path.Base(p), ".md"), dirOfPath(p))
	vars.Date, vars.DateFormat = a.Date, cfg.Format
	c := tplCreate{path: p, kind: "markdown", vars: vars}
	if tpl != "" {
		tp, tn, err := resolveTemplate(in, tpl, ctx)
		if err != nil {
			return nil, nil, err
		}
		if _, _, k := templateParts(tp, tn, ctx); k == "canvas" {
			return nil, nil, errf(ErrInvalidArgs, "a daily note cannot use the canvas template %s", tp)
		}
		c.tplPath, c.tpl = tp, &tn
	}
	st, cur, oerr := c.build(ctx)
	if oerr != nil {
		return nil, nil, oerr
	}
	res := map[string]any{"path": p, "date": a.Date, "created": true}
	if cur >= 0 {
		res["cursor"] = cur
	}
	return []rawStep{st}, res, nil
}

// ---- canvas timeline layout ---------------------------------------------------

// layoutTimeline places targets in columns by date (distinct dates
// ascending; undated targets in one last column) and rows by lane (the
// node colour: uncoloured first, then colours in file order). Inside a
// (column, lane) cell nodes stack by time, then file order.
func layoutTimeline(gap float64, ts []*cnode, pos map[string][2]float64) {
	minX, minY, maxW, maxH := math.Inf(1), math.Inf(1), 0.0, 0.0
	for _, t := range ts {
		minX, minY = math.Min(minX, t.x), math.Min(minY, t.y)
		maxW, maxH = math.Max(maxW, t.w), math.Max(maxH, t.h)
	}
	type tn struct {
		n          *cnode
		date, time string
		lane       int
		ord        int
	}
	laneIdx := map[string]int{"": 0}
	lanes := 1
	var items []tn
	dates := map[string]bool{}
	for i, t := range ts {
		var d Dates
		if tv := t.raw.get("text"); t.typ == "text" && tv.isStr() {
			d = nodeDates(tv.s)
		}
		c := t.raw.get("color").strOr("")
		if _, ok := laneIdx[c]; !ok {
			laneIdx[c] = lanes
			lanes++
		}
		it := tn{n: t, date: d.Primary(), time: d.Time, lane: laneIdx[c], ord: i}
		if it.date != "" {
			dates[it.date] = true
		}
		items = append(items, it)
	}
	var cols []string
	for d := range dates {
		cols = append(cols, d)
	}
	sort.Strings(cols)
	colOf := map[string]int{}
	for i, d := range cols {
		colOf[d] = i
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.lane != b.lane {
			return a.lane < b.lane
		}
		if a.time != b.time {
			return a.time < b.time
		}
		return a.ord < b.ord
	})
	col := func(it tn) int {
		if it.date == "" {
			return len(cols)
		}
		return colOf[it.date]
	}
	count := map[[2]int]int{}
	rank := make([]int, len(items))
	bandRows := make([]int, lanes)
	for i, it := range items {
		k := [2]int{col(it), it.lane}
		rank[i] = count[k]
		count[k]++
		if count[k] > bandRows[it.lane] {
			bandRows[it.lane] = count[k]
		}
	}
	bandTop := make([]float64, lanes)
	y := minY
	for l := 0; l < lanes; l++ {
		bandTop[l] = y
		y += float64(bandRows[l]) * (maxH + gap)
	}
	for i, it := range items {
		pos[it.n.id] = [2]float64{minX + float64(col(it))*(maxW+gap), bandTop[it.lane] + float64(rank[i])*(maxH+gap)}
	}
}
