package ops

// Date tokens (docs/SPEC-DATES.md §1): the one shared reader of every
// common date syntax, the recurrence rules and the next-occurrence
// computation. Writers emit one canonical form per context (§2); an
// existing token keeps its form when edited.
//
//	syntax                         field(s)
//	📅 / 📆 / 🗓 YYYY-MM-DD          due          (Obsidian Tasks)
//	⏳ / ⌛ YYYY-MM-DD               scheduled
//	🛫 YYYY-MM-DD                   start
//	➕ YYYY-MM-DD                   created
//	✅ YYYY-MM-DD                   done
//	❌ YYYY-MM-DD                   cancelled
//	🔁 every …                      recurrence
//	🔺 ⏫ 🔼 🔽 ⏬                    priority p1 p1 p2 p3 p3
//	[due:: …] (due:: …)            due|scheduled|start|remind|created|done|completion|cancelled (Dataview)
//	due:: … at the end of a line   due|scheduled|start|remind (Dataview)
//	@{YYYY-MM-DD}                  due          (Obsidian Kanban)
//	@@{HH:MM}                      time         (Obsidian Kanban)
//	(@YYYY-MM-DD[ HH:MM])          remind       (obsidian-reminder)
//
// Tokens start at the line start or after a space or tab and are ignored
// inside `code` spans. A date that is not a real calendar day (2026-02-30,
// 2026-2-3) or a time outside 00:00–23:59 is not a token.

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DateToken is one recognised date token on a line (byte offsets).
type DateToken struct {
	Field string // due|scheduled|start|created|done|cancelled|recurrence|priority|remind|time
	Form  string // emoji|dataview|dataview-eol|kanban|reminder
	// Value is normalised: dates YYYY-MM-DD, times HH:MM, remind
	// "YYYY-MM-DD" or "YYYY-MM-DD HH:MM", priority p1..p3, recurrence the
	// rule text as written (trimmed).
	Value        string
	Start, End   int // the whole token
	VStart, VEnd int // the value span (for a Dataview datetime, the date part only)
	// TStart/TEnd: the time part of a reminder or Dataview datetime
	// (-1 when absent).
	TStart, TEnd int
}

// Dates is the typed view of a line's (or a note's) date tokens. The
// first token of a field wins.
type Dates struct {
	Due        string `json:"due,omitempty"`
	Scheduled  string `json:"scheduled,omitempty"`
	Start      string `json:"start,omitempty"`
	End        string `json:"end,omitempty"`  // frontmatter only
	Date       string `json:"date,omitempty"` // frontmatter only
	Time       string `json:"time,omitempty"`
	Remind     string `json:"remind,omitempty"`
	Recurrence string `json:"recurrence,omitempty"`
	Created    string `json:"created,omitempty"`
	Done       string `json:"done,omitempty"`
	Cancelled  string `json:"cancelled,omitempty"`
	Priority   string `json:"priority,omitempty"`
}

const reDate = `(\d{4}-\d{2}-\d{2})`

var (
	reDEmoji = regexp.MustCompile(`(📅|📆|🗓|⏳|⌛|🛫|➕|✅|❌)\x{FE0F}?[ \t]*` + reDate)
	reDRecur = regexp.MustCompile(`🔁\x{FE0F}?[ \t]*([^📅📆🗓⏳⌛🛫➕✅❌🔁🔺⏫🔼🔽⏬^(\[]+)`)
	reDPrio  = regexp.MustCompile(`(🔺|⏫|🔼|🔽|⏬)\x{FE0F}?`)
	// Dataview inline fields in brackets or parentheses.
	reDDV = regexp.MustCompile(`[\[(](due|scheduled|start|remind|created|done|completion|cancelled)::[ \t]*` + reDate + `(?:[ T](\d{1,2}:\d{2}))?[ \t]*[\])]`)
	// Dataview field at the end of a line.
	reDDVEol  = regexp.MustCompile(`(due|scheduled|start|remind)::[ \t]*` + reDate + `(?:[ T](\d{1,2}:\d{2}))?[ \t]*$`)
	reDKDue   = regexp.MustCompile(`@\{` + reDate + `\}`)
	reDKTime  = regexp.MustCompile(`@@\{(\d{1,2}:\d{2})\}`)
	reDRemind = regexp.MustCompile(`\(@` + reDate + `(?:[ \t]+(\d{1,2}:\d{2}))?\)`)
)

var emojiField = map[string]string{
	"📅": "due", "📆": "due", "🗓": "due", "⏳": "scheduled", "⌛": "scheduled", "🛫": "start",
	"➕": "created", "✅": "done", "❌": "cancelled",
}

var prioOf = map[string]string{"🔺": "p1", "⏫": "p1", "🔼": "p2", "🔽": "p3", "⏬": "p3"}

// ValidDate reports whether s is a real YYYY-MM-DD calendar day.
func ValidDate(s string) bool {
	if len(s) != 10 {
		return false
	}
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

// NormTime returns HH:MM for a valid H:MM / HH:MM time.
func NormTime(s string) (string, bool) {
	i := strings.IndexByte(s, ':')
	if i < 1 || i > 2 || len(s)-i != 3 {
		return "", false
	}
	h, err1 := strconv.Atoi(s[:i])
	m, err2 := strconv.Atoi(s[i+1:])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return "", false
	}
	return pad2(h) + ":" + pad2(m), true
}

// ParseDateTokens scans one line. Fenced code and frontmatter are the
// caller's concern (line scanners skip them).
func ParseDateTokens(line string) []DateToken {
	masked := maskCode(line)
	taken := make([]bool, len(line)+1)
	var out []DateToken
	free := func(s, e int) bool {
		for k := s; k < e; k++ {
			if taken[k] {
				return false
			}
		}
		return true
	}
	claim := func(t DateToken) {
		for k := t.Start; k < t.End; k++ {
			taken[k] = true
		}
		out = append(out, t)
	}
	sub := func(m []int, g int) (int, int) { return m[2*g], m[2*g+1] }

	// obsidian-reminder (@date[ time])
	for _, m := range reDRemind.FindAllStringSubmatchIndex(masked, -1) {
		if !tokBoundary(line, m[0]) || !free(m[0], m[1]) {
			continue
		}
		ds, de := sub(m, 1)
		if !ValidDate(line[ds:de]) {
			continue
		}
		t := DateToken{Field: "remind", Form: "reminder", Start: m[0], End: m[1], VStart: ds, VEnd: de, TStart: -1, TEnd: -1, Value: line[ds:de]}
		if ts, te := sub(m, 2); ts >= 0 {
			hm, ok := NormTime(line[ts:te])
			if !ok {
				continue
			}
			t.TStart, t.TEnd, t.Value = ts, te, t.Value+" "+hm
		}
		claim(t)
	}
	// Kanban @@{time} before @{date}
	for _, m := range reDKTime.FindAllStringSubmatchIndex(masked, -1) {
		if !tokBoundary(line, m[0]) || !free(m[0], m[1]) {
			continue
		}
		vs, ve := sub(m, 1)
		hm, ok := NormTime(line[vs:ve])
		if !ok {
			continue
		}
		claim(DateToken{Field: "time", Form: "kanban", Value: hm, Start: m[0], End: m[1], VStart: vs, VEnd: ve, TStart: -1, TEnd: -1})
	}
	for _, m := range reDKDue.FindAllStringSubmatchIndex(masked, -1) {
		if !tokBoundary(line, m[0]) || !free(m[0], m[1]) {
			continue
		}
		vs, ve := sub(m, 1)
		if !ValidDate(line[vs:ve]) {
			continue
		}
		claim(DateToken{Field: "due", Form: "kanban", Value: line[vs:ve], Start: m[0], End: m[1], VStart: vs, VEnd: ve, TStart: -1, TEnd: -1})
	}
	// Dataview [field:: value] / (field:: value)
	for _, m := range reDDV.FindAllStringSubmatchIndex(masked, -1) {
		if !tokBoundary(line, m[0]) || !free(m[0], m[1]) {
			continue
		}
		if (line[m[0]] == '[') != (line[m[1]-1] == ']') {
			continue // mismatched brackets
		}
		fs, fe := sub(m, 1)
		vs, ve := sub(m, 2)
		if !ValidDate(line[vs:ve]) {
			continue
		}
		f := line[fs:fe]
		if f == "completion" {
			f = "done"
		}
		t := DateToken{Field: f, Form: "dataview", Value: line[vs:ve], Start: m[0], End: m[1], VStart: vs, VEnd: ve, TStart: -1, TEnd: -1}
		if ts, te := sub(m, 3); ts >= 0 {
			hm, ok := NormTime(line[ts:te])
			if !ok {
				continue
			}
			t.TStart, t.TEnd = ts, te
			if f == "remind" {
				t.Value += " " + hm
			}
		}
		claim(t)
	}
	// Tasks emoji dates
	for _, m := range reDEmoji.FindAllStringSubmatchIndex(masked, -1) {
		if !tokBoundary(line, m[0]) || !free(m[0], m[1]) {
			continue
		}
		es, ee := sub(m, 1)
		vs, ve := sub(m, 2)
		if !ValidDate(line[vs:ve]) {
			continue
		}
		// a date followed by more digits (2026-12-101) is not a date
		if ve < len(line) && line[ve] >= '0' && line[ve] <= '9' {
			continue
		}
		claim(DateToken{Field: emojiField[line[es:ee]], Form: "emoji", Value: line[vs:ve], Start: m[0], End: m[1], VStart: vs, VEnd: ve, TStart: -1, TEnd: -1})
	}
	// 🔁 recurrence: the rule runs to the next token or the end of the line
	for _, m := range reDRecur.FindAllStringSubmatchIndex(masked, -1) {
		if !tokBoundary(line, m[0]) {
			continue
		}
		vs, ve := sub(m, 1)
		raw := line[vs:ve]
		// stop before a trailing ` ^id`, a tag or another token
		if k := strings.Index(raw, " #"); k >= 0 {
			raw = raw[:k]
		}
		if k := strings.Index(raw, " @"); k >= 0 {
			raw = raw[:k]
		}
		trimmed := strings.TrimRight(raw, " \t")
		if _, ok := ParseRecurrence(trimmed); !ok {
			continue
		}
		ve = vs + len(trimmed)
		if !free(m[0], ve) {
			continue
		}
		claim(DateToken{Field: "recurrence", Form: "emoji", Value: trimmed, Start: m[0], End: ve, VStart: vs, VEnd: ve, TStart: -1, TEnd: -1})
	}
	// priority emoji
	for _, m := range reDPrio.FindAllStringSubmatchIndex(masked, -1) {
		if !tokBoundary(line, m[0]) || !free(m[0], m[1]) {
			continue
		}
		if m[1] < len(line) && line[m[1]] != ' ' && line[m[1]] != '\t' {
			continue
		}
		claim(DateToken{Field: "priority", Form: "emoji", Value: prioOf[line[m[2]:m[3]]], Start: m[0], End: m[1], VStart: m[0], VEnd: m[1], TStart: -1, TEnd: -1})
	}
	// Dataview field at the end of the line (Tasks' dataview format)
	if m := reDDVEol.FindStringSubmatchIndex(masked); m != nil && tokBoundary(line, m[0]) && free(m[0], m[1]) {
		fs, fe := sub(m, 1)
		vs, ve := sub(m, 2)
		if ValidDate(line[vs:ve]) {
			t := DateToken{Field: line[fs:fe], Form: "dataview-eol", Value: line[vs:ve], Start: m[0], End: len(strings.TrimRight(line, " \t")), VStart: vs, VEnd: ve, TStart: -1, TEnd: -1}
			ok := true
			if ts, te := sub(m, 3); ts >= 0 {
				hm, okT := NormTime(line[ts:te])
				ok = okT
				t.TStart, t.TEnd = ts, te
				if t.Field == "remind" {
					t.Value += " " + hm
				}
			}
			if ok {
				claim(t)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out
}

// DatesOf reads a line's date tokens plus `#p1..#p3` priorities. A
// Dataview due with a time (`[due:: 2026-12-10 14:00]`) also sets Time.
func DatesOf(line string) Dates {
	var d Dates
	set := func(p *string, v string) {
		if *p == "" {
			*p = v
		}
	}
	for _, t := range ParseDateTokens(line) {
		switch t.Field {
		case "due":
			set(&d.Due, t.Value)
			if t.TStart >= 0 {
				hm, _ := NormTime(line[t.TStart:t.TEnd])
				set(&d.Time, hm)
			}
		case "scheduled":
			set(&d.Scheduled, t.Value)
		case "start":
			set(&d.Start, t.Value)
		case "created":
			set(&d.Created, t.Value)
		case "done":
			set(&d.Done, t.Value)
		case "cancelled":
			set(&d.Cancelled, t.Value)
		case "recurrence":
			set(&d.Recurrence, t.Value)
		case "priority":
			set(&d.Priority, t.Value)
		case "remind":
			set(&d.Remind, t.Value)
		case "time":
			set(&d.Time, t.Value)
		}
	}
	if d.Priority == "" {
		for _, t := range ParseTokens(line) {
			if t.Field == "priority" {
				d.Priority = t.Value
				break
			}
		}
	}
	return d
}

// merge fills d's empty fields from o (multi-line cards and nodes).
func (d *Dates) merge(o Dates) {
	f := func(a *string, b string) {
		if *a == "" {
			*a = b
		}
	}
	f(&d.Due, o.Due)
	f(&d.Scheduled, o.Scheduled)
	f(&d.Start, o.Start)
	f(&d.Time, o.Time)
	f(&d.Remind, o.Remind)
	f(&d.Recurrence, o.Recurrence)
	f(&d.Created, o.Created)
	f(&d.Done, o.Done)
	f(&d.Cancelled, o.Cancelled)
	f(&d.Priority, o.Priority)
}

// IsZero reports whether no date field is set (priority and created do
// not make an item dated).
func (d Dates) IsZero() bool {
	return d.Due == "" && d.Scheduled == "" && d.Start == "" && d.End == "" && d.Date == "" && d.Remind == ""
}

// Primary is the date an item sorts and files under: due, then
// scheduled, start, date, remind (its date part).
func (d Dates) Primary() string {
	for _, v := range []string{d.Due, d.Scheduled, d.Start, d.Date, d.Remind} {
		if v != "" {
			return v[:10]
		}
	}
	return ""
}

// FrontmatterDates reads a note's date keys: due, scheduled, start, end,
// date, remind (ISO date or datetime; a zone suffix is ignored, times are
// floating) and recurrence.
func FrontmatterDates(meta map[string]any) Dates {
	var d Dates
	get := func(k string) (string, string) {
		v, ok := meta[k]
		if !ok {
			return "", ""
		}
		s, ok := v.(string)
		if !ok {
			return "", ""
		}
		return parseISODateTime(strings.TrimSpace(s))
	}
	var t string
	d.Due, t = get("due")
	d.Time = t
	d.Scheduled, _ = get("scheduled")
	d.Start, t = get("start")
	if d.Time == "" {
		d.Time = t
	}
	d.End, _ = get("end")
	d.Date, t = get("date")
	if d.Time == "" {
		d.Time = t
	}
	if r, rt := get("remind"); r != "" {
		d.Remind = r
		if rt != "" {
			d.Remind += " " + rt
		}
	}
	if v, ok := meta["recurrence"].(string); ok {
		if _, ok := ParseRecurrence(strings.TrimSpace(v)); ok {
			d.Recurrence = strings.TrimSpace(v)
		}
	}
	return d
}

var reISODT = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})(?:[T ](\d{1,2}:\d{2})(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$`)

// parseISODateTime splits an ISO date or datetime into date and HH:MM.
func parseISODateTime(s string) (string, string) {
	m := reISODT.FindStringSubmatch(s)
	if m == nil || !ValidDate(m[1]) {
		return "", ""
	}
	if m[2] == "" {
		return m[1], ""
	}
	hm, ok := NormTime(m[2])
	if !ok {
		return "", ""
	}
	return m[1], hm
}

// ---- recurrence -------------------------------------------------------------

// Rule is a parsed recurrence (Obsidian Tasks subset).
type Rule struct {
	Every    int            // interval (≥ 1)
	Unit     string         // day|week|month|year ("" for weekday sets)
	Weekdays []time.Weekday // `every weekday` / `every monday, friday` (sorted)
	WhenDone bool
}

var weekdayNames = map[string]time.Weekday{
	"sunday": time.Sunday, "monday": time.Monday, "tuesday": time.Tuesday, "wednesday": time.Wednesday,
	"thursday": time.Thursday, "friday": time.Friday, "saturday": time.Saturday,
}

// ParseRecurrence parses `every day|week|month|year`, `every N
// days|weeks|months|years`, `every weekday`, `every monday[, friday]`
// (also `and`), each optionally followed by `when done`. Case-insensitive.
func ParseRecurrence(s string) (Rule, bool) {
	f := strings.Fields(strings.ToLower(strings.ReplaceAll(s, ",", " , ")))
	var r Rule
	if len(f) >= 2 && f[len(f)-2] == "when" && f[len(f)-1] == "done" {
		r.WhenDone = true
		f = f[:len(f)-2]
	}
	if len(f) < 2 || f[0] != "every" {
		return Rule{}, false
	}
	f = f[1:]
	r.Every = 1
	if n, err := strconv.Atoi(f[0]); err == nil {
		if n < 1 || n > 999 || len(f) != 2 {
			return Rule{}, false
		}
		r.Every = n
		f = f[1:]
		u := strings.TrimSuffix(f[0], "s")
		if u != "day" && u != "week" && u != "month" && u != "year" {
			return Rule{}, false
		}
		r.Unit = u
		return r, true
	}
	if len(f) == 1 {
		switch f[0] {
		case "day", "week", "month", "year":
			r.Unit = f[0]
			return r, true
		case "weekday":
			r.Weekdays = []time.Weekday{time.Monday, time.Tuesday, time.Wednesday, time.Thursday, time.Friday}
			return r, true
		}
	}
	seen := map[time.Weekday]bool{}
	for i, w := range f {
		if w == "," || w == "and" {
			if i == 0 || i == len(f)-1 {
				return Rule{}, false
			}
			continue
		}
		d, ok := weekdayNames[w]
		if !ok {
			return Rule{}, false
		}
		if !seen[d] {
			seen[d] = true
			r.Weekdays = append(r.Weekdays, d)
		}
	}
	if len(r.Weekdays) == 0 {
		return Rule{}, false
	}
	sort.Slice(r.Weekdays, func(i, j int) bool { return r.Weekdays[i] < r.Weekdays[j] })
	return r, true
}

// addMonthsClamped adds n months, clamping to the end of the month
// (Jan 31 + 1 month = Feb 28/29), like Tasks (moment).
func addMonthsClamped(d time.Time, n int) time.Time {
	y, m, day := d.Date()
	first := time.Date(y, m, 1, 0, 0, 0, 0, time.UTC).AddDate(0, n, 0)
	last := first.AddDate(0, 1, -1).Day()
	if day > last {
		day = last
	}
	return time.Date(first.Year(), first.Month(), day, 0, 0, 0, 0, time.UTC)
}

// Next is the occurrence after ref.
func (r Rule) Next(ref time.Time) time.Time {
	if len(r.Weekdays) > 0 {
		for i := 1; i <= 7; i++ {
			d := ref.AddDate(0, 0, i)
			for _, w := range r.Weekdays {
				if d.Weekday() == w {
					return d
				}
			}
		}
	}
	switch r.Unit {
	case "day":
		return ref.AddDate(0, 0, r.Every)
	case "week":
		return ref.AddDate(0, 0, 7*r.Every)
	case "month":
		return addMonthsClamped(ref, r.Every)
	case "year":
		return addMonthsClamped(ref, 12*r.Every)
	}
	return ref
}

var rruleDay = map[time.Weekday]string{time.Sunday: "SU", time.Monday: "MO", time.Tuesday: "TU", time.Wednesday: "WE", time.Thursday: "TH", time.Friday: "FR", time.Saturday: "SA"}

// RRule is the RFC 5545 RRULE value of a rule, or "" for `when done`
// rules (they recur from completion, which a calendar cannot know).
func (r Rule) RRule() string {
	if r.WhenDone {
		return ""
	}
	if len(r.Weekdays) > 0 {
		var ds []string
		for _, w := range r.Weekdays {
			ds = append(ds, rruleDay[w])
		}
		return "FREQ=WEEKLY;BYDAY=" + strings.Join(ds, ",")
	}
	freq := map[string]string{"day": "DAILY", "week": "WEEKLY", "month": "MONTHLY", "year": "YEARLY"}[r.Unit]
	if r.Every > 1 {
		return "FREQ=" + freq + ";INTERVAL=" + strconv.Itoa(r.Every)
	}
	return "FREQ=" + freq
}

func parseDay(s string) (time.Time, bool) {
	t, err := time.Parse("2006-01-02", s)
	return t, err == nil
}

// nextOccurrenceLine is the next occurrence of a recurring line (task or
// card line content), or ok=false when the line has no valid rule or no
// reference date. The copy: every date shifted by the same number of
// days (reference = due, else scheduled, else start; the new reference is
// the rule applied to it, or to today with `when done`), done and
// cancelled tokens removed, a created token set to today, the `^id`
// dropped. Checkbox handling is the caller's.
func nextOccurrenceLines(lines []string, today string) ([]string, bool) {
	var d Dates
	for _, l := range lines {
		d.merge(DatesOf(l))
	}
	rule, ok := ParseRecurrence(d.Recurrence)
	if !ok {
		return nil, false
	}
	refS := d.Due
	if refS == "" {
		refS = d.Scheduled
	}
	if refS == "" {
		refS = d.Start
	}
	ref, ok := parseDay(refS)
	if !ok {
		return nil, false
	}
	base := ref
	if rule.WhenDone {
		if base, ok = parseDay(today); !ok {
			return nil, false
		}
	}
	delta := int(rule.Next(base).Sub(ref).Hours() / 24)
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = shiftLineDates(l, delta, today)
	}
	return out, true
}

func shiftLineDates(line string, delta int, today string) string {
	var es []Edit
	for _, t := range ParseDateTokens(line) {
		switch t.Field {
		case "due", "scheduled", "start", "remind":
			if d, ok := parseDay(line[t.VStart:t.VEnd]); ok {
				es = append(es, Edit{t.VStart, t.VEnd, d.AddDate(0, 0, delta).Format("2006-01-02")})
			}
		case "done", "cancelled":
			s, e := tokenRemoval(line, Token{Start: t.Start, End: t.End})
			es = append(es, Edit{s, e, ""})
		case "created":
			es = append(es, Edit{t.VStart, t.VEnd, today})
		}
	}
	if m := reTokID.FindStringSubmatchIndex(maskCode(line)); m != nil {
		es = append(es, Edit{m[0], m[1], ""})
	}
	return Apply(line, mergeTouching(line, es))
}
