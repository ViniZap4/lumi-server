package ops

// Cycle points (registry 1.13.0, SPEC-NAVEGACAO-PROJETOS §6.1,
// SPEC-PROJECTS-V2 §3.3): cycle.summary (every cycle in ruler order with
// its planned and done points, one pass) and cycle.report (one cycle in
// detail: points, counts, load, burndown, by assignee), plus the shared
// ruler order and the `carried` list cycle.close writes on the issues it
// moves out.
//
// Restricted folders: the planner reads only the notes handed over. The
// executor hands over the caller's visible notes (issueView), so hidden
// issues never count and a reference to a hidden cycle is broken. Every
// total, max_points, more and the cursor are computed after that filter.

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"path"
	"sort"
	"strings"
	"unicode/utf16"
)

const (
	// CarriedMax bounds the `carried` list on an issue (the oldest drop).
	CarriedMax = 8
	// CycleGoalMax is the goal cut in a cycle.summary row, in UTF-16 units.
	CycleGoalMax = 200
	// CycleSummaryLimit is the page size cap (and default) of cycle.summary.
	CycleSummaryLimit = 1000
	// BurndownDailyMax: longer cycles are sampled weekly.
	BurndownDailyMax = 92
)

// ReasonCycleClosed is invalid_args details.reason of cycle.plan
// {mode: add} into a closed cycle.
const ReasonCycleClosed = "cycle_closed"

// ReasonBadCursor is invalid_args details.reason of a cycle.summary
// cursor that no longer decodes.
const ReasonBadCursor = "bad_cursor"

// NaturalLess compares names with digit runs as numbers ("S9" < "S10"),
// then byte order as the tie-break (SPEC-NAVEGACAO-PROJETOS §6.1).
func NaturalLess(a, b string) bool {
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		if isDigitByte(a[i]) && isDigitByte(b[j]) {
			si, sj := i, j
			for i < len(a) && isDigitByte(a[i]) {
				i++
			}
			for j < len(b) && isDigitByte(b[j]) {
				j++
			}
			x := strings.TrimLeft(a[si:i], "0")
			y := strings.TrimLeft(b[sj:j], "0")
			if len(x) != len(y) {
				return len(x) < len(y)
			}
			if x != y {
				return x < y
			}
			continue
		}
		if a[i] != b[j] {
			return a[i] < b[j]
		}
		i++
		j++
	}
	if len(a)-i != len(b)-j {
		return len(a)-i < len(b)-j
	}
	return a < b
}

func isDigitByte(c byte) bool { return c >= '0' && c <= '9' }

// CycleKey is a cycle's place in the ruler order.
type CycleKey struct {
	Start string `json:"s"` // YYYY-MM-DD or empty (undated: last)
	Name  string `json:"n"` // display name: title, else the file stem
	Path  string `json:"p"` // tie-break
}

// CycleLess is the ruler order: start ascending, undated last, then the
// display name in natural order, then the path.
func CycleLess(a, b CycleKey) bool {
	if (a.Start == "") != (b.Start == "") {
		return b.Start == ""
	}
	if a.Start != b.Start {
		return a.Start < b.Start
	}
	if a.Name != b.Name {
		return NaturalLess(a.Name, b.Name)
	}
	return a.Path < b.Path
}

func cycleDisplayName(n *lumiNote) string {
	if t := strings.TrimSpace(metaString(n.meta, "title")); t != "" {
		return t
	}
	b := path.Base(n.path)
	return strings.TrimSuffix(b, path.Ext(b))
}

func cycleState(n *lumiNote) string {
	switch s := foldName(metaString(n.meta, "status")); s {
	case "active", "closed":
		return s
	}
	return "planned"
}

// cutUTF16 cuts s to at most n UTF-16 units without splitting a pair.
func cutUTF16(s string, n int) string {
	if len(utf16.Encode([]rune(s))) <= n {
		return s
	}
	units := 0
	for i, r := range s {
		w := 1
		if r >= 0x10000 {
			w = 2
		}
		if units+w > n {
			return s[:i]
		}
		units += w
	}
	return s
}

// carriedOf resolves an issue's `carried` entries to cycle paths
// (broken and ambiguous entries drop), deduplicated, in written order.
func (b *book) carriedOf(r *issueRow) []string {
	var out []string
	seen := map[string]bool{}
	for _, raw := range stringList(r.meta["carried"]) {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		res := b.resolve("cycle", r.path, raw)
		if (res.State != RefOK && res.State != RefStale) || res.Path == "" || seen[res.Path] {
			continue
		}
		seen[res.Path] = true
		out = append(out, res.Path)
	}
	return out
}

// cycleAcc accumulates one cycle's numbers over the row set.
type cycleAcc struct {
	planned, done                  float64
	issues, doneIssues, carriedOut int
	open                           float64
	openIssues                     int
	byCategory                     map[string]int
}

// cyclePoints is one pass over rows: every cycle's accumulator. A row
// counts in planned(C) when its `cycle` is C or C is in its `carried`
// (once); done(C) counts rows linking C in category done, bounded by
// closed_at ≤ end for a closed cycle with an end (the velocity rule).
func (b *book) cyclePoints(rows []*issueRow) map[string]*cycleAcc {
	accs := map[string]*cycleAcc{}
	ends := map[string]string{}
	closed := map[string]bool{}
	for _, n := range b.kinds["cycle"].notes {
		accs[n.path] = &cycleAcc{byCategory: map[string]int{}}
		ends[n.path] = metaString(n.meta, "end")
		closed[n.path] = cycleState(n) == "closed"
	}
	for _, r := range rows {
		est := r.leafEst()
		cur := ""
		if r.cycle != nil && (r.cycle.State == RefOK || r.cycle.State == RefStale) {
			cur = r.cycle.Path
		}
		if a := accs[cur]; a != nil {
			a.planned += est
			a.issues++
			a.byCategory[r.category]++
			if r.category == CatDone {
				a.doneIssues++
				if !closed[cur] || ends[cur] == "" || (r.closedAt != "" && r.closedAt <= ends[cur]) {
					a.done += est
				}
			}
			if CategoryOpen(r.category) {
				a.open += est
				a.openIssues++
			}
		}
		for _, cp := range b.carriedOf(r) {
			if cp == cur {
				continue
			}
			if a := accs[cp]; a != nil {
				a.planned += est
				a.carriedOut++
			}
		}
	}
	return accs
}

type summaryRow struct {
	key CycleKey
	row map[string]any
	pts float64
}

// EncodeCycleCursor is the opaque cycle.summary cursor of a row (base64url
// JSON of its sort key). Clients treat it as opaque.
func EncodeCycleCursor(k CycleKey) string {
	j, _ := json.Marshal(k)
	return base64.RawURLEncoding.EncodeToString(j)
}

func decodeCycleCursor(s string) (CycleKey, bool) {
	var k CycleKey
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || json.Unmarshal(raw, &k) != nil || k.Path == "" {
		return k, false
	}
	return k, true
}

func planCycleSummary(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Project string `json:"project"`
		After   string `json:"after"`
		Limit   *int   `json:"limit"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(a.Project) == "" {
		return nil, nil, errf(ErrInvalidArgs, "project is required (a project note or \"all\")")
	}
	limit := CycleSummaryLimit
	if a.Limit != nil {
		if *a.Limit < 1 || *a.Limit > CycleSummaryLimit {
			return nil, nil, errf(ErrInvalidArgs, "limit is 1 to %d", CycleSummaryLimit)
		}
		limit = *a.Limit
	}
	var after *CycleKey
	if a.After != "" {
		k, ok := decodeCycleCursor(a.After)
		if !ok {
			return nil, nil, &OpError{Code: ErrInvalidArgs, Message: "the cursor no longer decodes; restart without after",
				Details: map[string]any{"reason": ReasonBadCursor}}
		}
		after = &k
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	rows, pn, err := b.projectRows(a.Project)
	if err != nil {
		return nil, nil, err
	}
	accs := b.cyclePoints(rows)
	all := make([]summaryRow, 0, len(b.kinds["cycle"].notes))
	maxPts := 0.0
	for _, n := range b.kinds["cycle"].notes {
		ac := accs[n.path]
		st := cycleState(n)
		row := map[string]any{"path": n.path, "status": st,
			"planned": round2(ac.planned), "done": round2(ac.done), "issues": ac.issues,
			"done_issues": ac.doneIssues, "carried_out": ac.carriedOut}
		if t := strings.TrimSpace(metaString(n.meta, "title")); t != "" {
			row["title"] = t
		}
		if len(n.aliases) > 0 {
			row["aliases"] = anyList(n.aliases)
		}
		for _, k := range []string{"start", "end"} {
			if v := metaString(n.meta, k); isoDate(v) {
				row[k] = v
			}
		}
		if g := oneLine(metaString(n.meta, "goal")); g != "" {
			row["goal"] = cutUTF16(g, CycleGoalMax)
		}
		if c, ok := metaNumber(n.meta, "capacity"); ok {
			row["capacity"] = c
		}
		start, _ := row["start"].(string)
		all = append(all, summaryRow{key: CycleKey{Start: start, Name: cycleDisplayName(n), Path: n.path}, row: row})
		maxPts = math.Max(maxPts, math.Max(round2(ac.planned), round2(ac.done)))
	}
	sort.SliceStable(all, func(i, j int) bool { return CycleLess(all[i].key, all[j].key) })
	page := []map[string]any{}
	more := false
	var last *CycleKey
	for i := range all {
		if after != nil && !CycleLess(*after, all[i].key) {
			continue
		}
		if len(page) == limit {
			more = true
			break
		}
		page = append(page, all[i].row)
		last = &all[i].key
	}
	project := "all"
	if pn != nil {
		project = pn.path
	}
	res := map[string]any{"project": project, "cycles": page, "total": len(all), "max_points": round2(maxPts), "more": more}
	if more && last != nil {
		res["next"] = EncodeCycleCursor(*last)
	}
	return nil, res, nil
}

func planCycleReport(in *MultiIn, raw json.RawMessage, ctx *Ctx) ([]rawStep, any, *OpError) {
	var a struct {
		Cycle   string `json:"cycle"`
		Project string `json:"project"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(a.Project) == "" {
		return nil, nil, errf(ErrInvalidArgs, "project is required (a project note or \"all\")")
	}
	b, err := loadBook(in, ctx)
	if err != nil {
		return nil, nil, err
	}
	cn, err := b.findNote("cycle", a.Cycle)
	if err != nil {
		return nil, nil, err
	}
	rows, _, err := b.projectRows(a.Project)
	if err != nil {
		return nil, nil, err
	}
	ac := b.cyclePoints(rows)[cn.path]
	st := cycleState(cn)
	start, end := metaString(cn.meta, "start"), metaString(cn.meta, "end")
	closedBound := st == "closed" && end != ""

	cv := map[string]any{"path": cn.path, "status": st}
	if t := strings.TrimSpace(metaString(cn.meta, "title")); t != "" {
		cv["title"] = t
	}
	if isoDate(start) {
		cv["start"] = start
	}
	if isoDate(end) {
		cv["end"] = end
	}
	if g := oneLine(metaString(cn.meta, "goal")); g != "" {
		cv["goal"] = g
	}
	capacity, hasCap := metaNumber(cn.meta, "capacity")
	if hasCap {
		cv["capacity"] = capacity
	}

	// the cycle's rows: linking it, or carried out of it
	type member struct {
		r       *issueRow
		linking bool
	}
	var members []member
	for _, r := range rows {
		linking := r.cycle != nil && (r.cycle.State == RefOK || r.cycle.State == RefStale) && r.cycle.Path == cn.path
		carried := false
		if !linking {
			for _, cp := range b.carriedOf(r) {
				if cp == cn.path {
					carried = true
					break
				}
			}
		}
		if linking || carried {
			members = append(members, member{r, linking})
		}
	}
	countsDone := func(m member) bool {
		return m.linking && m.r.category == CatDone &&
			(!closedBound || (m.r.closedAt != "" && m.r.closedAt <= end))
	}

	byCat := map[string]any{}
	for k, v := range ac.byCategory {
		byCat[k] = v
	}
	res := map[string]any{
		"cycle":  cv,
		"points": map[string]any{"planned": round2(ac.planned), "done": round2(ac.done), "open": round2(ac.open), "carried_out": ac.carriedOut},
		"issues": map[string]any{"total": ac.issues, "done": ac.doneIssues, "open": ac.openIssues, "by_category": byCat},
	}
	if hasCap && capacity > 0 {
		res["load"] = round2(ac.planned / capacity)
	}

	// burndown: one point per day (weekly past 92 days, the end always
	// included); remaining(d) = planned − Σ est of member rows done by d
	burn := []map[string]any{}
	if ts, ok1 := parseDay(start); ok1 {
		if te, ok2 := parseDay(end); ok2 && !te.Before(ts) {
			span := int(te.Sub(ts).Hours()/24 + 0.5)
			step := 1
			if span+1 > BurndownDailyMax {
				step = 7
			}
			planned := round2(ac.planned)
			var days []int
			for d := 0; d <= span; d += step {
				days = append(days, d)
			}
			if days[len(days)-1] != span {
				days = append(days, span)
			}
			for _, d := range days {
				date := addDays(start, d)
				ideal := 0.0
				if span > 0 {
					ideal = round2(planned * float64(span-d) / float64(span))
				}
				pt := map[string]any{"date": date, "ideal": ideal}
				if date > b.today {
					pt["remaining"] = nil
				} else {
					burned := 0.0
					for _, m := range members {
						if countsDone(m) && m.r.closedAt != "" && m.r.closedAt <= date {
							burned += m.r.leafEst()
						}
					}
					pt["remaining"] = round2(planned - burned)
				}
				burn = append(burn, pt)
			}
			if step != 1 {
				res["step"] = step
			}
		}
	}
	res["burndown"] = burn

	// by assignee: planned and done per person, unassigned last
	type pa struct {
		who           string
		planned, done float64
	}
	per := map[string]*pa{}
	var order []string
	for _, m := range members {
		w := m.r.assignee
		x := per[w]
		if x == nil {
			x = &pa{who: w}
			per[w] = x
			order = append(order, w)
		}
		x.planned += m.r.leafEst()
		if countsDone(m) {
			x.done += m.r.leafEst()
		}
	}
	sort.SliceStable(order, func(i, j int) bool {
		x, y := per[order[i]], per[order[j]]
		if (x.who == "") != (y.who == "") {
			return y.who == ""
		}
		if x.planned != y.planned {
			return x.planned > y.planned
		}
		return x.who < y.who
	})
	byA := []map[string]any{}
	for _, w := range order {
		x := per[w]
		var who any = x.who
		if x.who == "" {
			who = nil
		}
		byA = append(byA, map[string]any{"assignee": who, "planned": round2(x.planned), "done": round2(x.done)})
	}
	res["by_assignee"] = byA
	return nil, res, nil
}

// appendCarried adds the closed cycle to an issue's `carried` (canonical
// path, no duplicate, at most CarriedMax entries, the oldest dropped).
func (b *book) appendCarried(pt *patch, r *issueRow, cyclePath string) {
	cur := stringList(r.meta["carried"])
	for _, raw := range cur {
		if res := b.resolve("cycle", r.path, raw); res.Path == cyclePath && (res.State == RefOK || res.State == RefStale) {
			return
		}
	}
	next := append(append([]string{}, cur...), refPath(cyclePath))
	if len(next) > CarriedMax {
		next = next[len(next)-CarriedMax:]
	}
	pt.put("carried", anyList(next))
}
