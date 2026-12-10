package ops

// Board ops: card.*, lane.*, board.read (SPEC-OPS §7.2, §7.3).

import (
	"encoding/json"
	"sort"
	"strings"
)

// CardAddr addresses a card by content (SPEC-OPS §5.1).
type CardAddr struct {
	ID   string `json:"id,omitempty"`   // persistent `^id`, when the card has one
	Lane string `json:"lane,omitempty"` // lane title
	H    string `json:"h,omitempty"`    // FNV-1a 32 hex of the card lines without the final EOL
	I    int    `json:"i"`              // index hint inside the lane
}

// LaneRef addresses a lane by title, with an index hint for duplicates.
type LaneRef struct {
	Title string
	I     *int
}

func (l *LaneRef) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		l.Title = s
		return nil
	}
	var o struct {
		Title string `json:"title"`
		I     *int   `json:"i"`
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&o); err != nil {
		return err
	}
	l.Title, l.I = o.Title, o.I
	return nil
}

// CardHash is the address hash of a card: its lines without the final EOL.
func CardHash(b *Board, c *Card) string { return Hash(b.Text[c.Start:c.TextEnd]) }

func cardID(b *Board, c *Card) string {
	first := firstLine(b, c)
	if m := reTokID.FindStringSubmatch(maskCode(first)); m != nil {
		return m[1]
	}
	return ""
}

func firstLine(b *Board, c *Card) string {
	_, ce, _ := lineAt(b.Text, c.Start)
	return b.Text[c.Start:ce]
}

func addrOf(b *Board, c *Card) CardAddr {
	return CardAddr{ID: cardID(b, c), Lane: b.Lanes[c.Lane].Title, H: CardHash(b, c), I: c.Index}
}

func staleBoard(b *Board, ctx *Ctx, format string, a ...any) *OpError {
	e := errf(ErrStaleAddress, format, a...)
	e.Details = map[string]any{"fresh": readBoard(b, ctx)}
	return e
}

func resolveLane(b *Board, ctx *Ctx, r LaneRef) (*Lane, *OpError) {
	var hits []*Lane
	for _, l := range b.Lanes {
		if l.Title == r.Title {
			hits = append(hits, l)
		}
	}
	switch {
	case len(hits) == 1:
		return hits[0], nil
	case len(hits) == 0:
		return nil, staleBoard(b, ctx, "lane %q not found", r.Title)
	}
	if r.I != nil {
		for _, l := range hits {
			if l.Index == *r.I {
				return l, nil
			}
		}
	}
	e := errf(ErrAmbiguous, "%d lanes are titled %q; pass {title, i}", len(hits), r.Title)
	e.Details = map[string]any{"fresh": readBoard(b, ctx)}
	return nil, e
}

func resolveCard(b *Board, ctx *Ctx, a CardAddr) (*Card, *OpError) {
	if a.ID != "" {
		var hit *Card
		for _, l := range b.Lanes {
			for _, c := range l.Cards {
				if cardID(b, c) == a.ID {
					if hit != nil {
						return nil, &OpError{Code: ErrAmbiguous, Message: "two cards carry ^" + a.ID, Details: map[string]any{"fresh": readBoard(b, ctx)}}
					}
					hit = c
				}
			}
		}
		if hit == nil {
			return nil, staleBoard(b, ctx, "no card carries ^%s", a.ID)
		}
		return hit, nil
	}
	if a.H == "" {
		return nil, errf(ErrInvalidArgs, "card address needs id or h")
	}
	// 1. the hinted slot
	for _, l := range b.Lanes {
		if l.Title == a.Lane && a.I >= 0 && a.I < len(l.Cards) && CardHash(b, l.Cards[a.I]) == a.H {
			return l.Cards[a.I], nil
		}
	}
	// 2. any card with the hash: prefer the named lane, nearest to the hint
	var inLane, all []*Card
	for _, l := range b.Lanes {
		for _, c := range l.Cards {
			if CardHash(b, c) == a.H {
				all = append(all, c)
				if l.Title == a.Lane {
					inLane = append(inLane, c)
				}
			}
		}
	}
	pick := func(cs []*Card) (*Card, bool) {
		best, bd, tie := (*Card)(nil), 1<<30, false
		for _, c := range cs {
			d := absInt(c.Index - a.I)
			if d < bd {
				best, bd, tie = c, d, false
			} else if d == bd {
				tie = true
			}
		}
		return best, !tie
	}
	amb := func() *OpError {
		e := errf(ErrAmbiguous, "card address matches %d cards", len(all))
		e.Details = map[string]any{"fresh": readBoard(b, ctx)}
		return e
	}
	switch {
	case len(all) == 0:
		return nil, staleBoard(b, ctx, "no card matches the address")
	case len(all) == 1:
		return all[0], nil
	case len(inLane) > 0:
		if c, ok := pick(inLane); ok {
			return c, nil
		}
		return nil, amb()
	}
	return nil, amb()
}

// ---- read ---------------------------------------------------------------

type boardCardView struct {
	Addr    CardAddr    `json:"addr"`
	Text    string      `json:"text"`
	Checked bool        `json:"checked"`
	Status  *StatusView `json:"status,omitempty"`
	Meta    *CardMeta   `json:"meta,omitempty"`
}

type boardLaneView struct {
	Title    string          `json:"title"`
	Complete bool            `json:"complete,omitempty"`
	WIP      int             `json:"wip,omitempty"`
	Cards    []boardCardView `json:"cards"`
}

type boardView struct {
	Format string          `json:"format,omitempty"`
	Lanes  []boardLaneView `json:"lanes"`
}

func readBoard(b *Board, ctx *Ctx) boardView {
	wip := wipMap(currentMeta(b.Text, ctx))
	v := boardView{Format: b.Format, Lanes: []boardLaneView{}}
	for _, l := range b.Lanes {
		lv := boardLaneView{Title: l.Title, Complete: l.Complete, Cards: []boardCardView{}}
		if n, ok := wip[l.Title]; ok {
			lv.WIP = n
		}
		for _, c := range l.Cards {
			cv := boardCardView{Addr: addrOf(b, c), Text: c.Text, Checked: ctx.cardDone(c)}
			if c.HasCheckbox {
				cv.Status = statusView(ctx.statuses(), c.Status, c.Modifier)
			}
			if m := metaOf(firstLine(b, c)); !m.isZero() {
				cv.Meta = &m
			}
			lv.Cards = append(lv.Cards, cv)
		}
		v.Lanes = append(v.Lanes, lv)
	}
	return v
}

func wipMap(meta map[string]any) map[string]int {
	out := map[string]int{}
	m, _ := meta["lumi-wip"].(map[string]any)
	for k, v := range m {
		if f, ok := v.(float64); ok {
			out[k] = int(f)
		}
	}
	return out
}

func needBoard(text string, ctx *Ctx) (*Board, *OpError) {
	if ctx.Kind != "" && ctx.Kind != "board" {
		return nil, errf(ErrWrongKind, "op applies to boards, note is %s", ctx.Kind)
	}
	return ParseKanban(text), nil
}

func planBoardRead(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct{}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	b, err := needBoard(text, ctx)
	if err != nil {
		return nil, err
	}
	return &Plan{Result: readBoard(b, ctx)}, nil
}

// ---- card ops ------------------------------------------------------------

func newCardAddr(lane string, body string, index int) CardAddr {
	a := CardAddr{Lane: lane, H: Hash(body), I: index}
	if m := reTokID.FindStringSubmatch(maskCode(strings.SplitN(body, "\n", 2)[0])); m != nil {
		a.ID = m[1]
	}
	return a
}

func laneIndexAfter(b *Board, lane *Lane, index int, skip *Card) int {
	n := 0
	for _, c := range lane.Cards {
		if c != skip {
			n++
		}
	}
	return max(0, min(index, n))
}

func planCardAdd(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Lane    LaneRef `json:"lane"`
		Text    string  `json:"text"`
		Index   *int    `json:"index"`
		Checked bool    `json:"checked"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if strings.TrimSpace(a.Text) == "" {
		return nil, errf(ErrInvalidArgs, "text is empty")
	}
	b, err := needBoard(text, ctx)
	if err != nil {
		return nil, err
	}
	lane, err := resolveLane(b, ctx, a.Lane)
	if err != nil {
		return nil, err
	}
	idx := len(lane.Cards)
	if a.Index != nil {
		idx = *a.Index
	}
	idx = laneIndexAfter(b, lane, idx, nil)
	body := strings.TrimRight(a.Text, " \t\r\n")
	if ctx.stamp() {
		body = appendTokenFirstLine(body, tokenText("created", ctx.today()))
	}
	lines := cardLines(body, a.Checked, b.Marker, b.Indent, b.EOL)
	ins := cardInsertion(b, lane, idx, nil)
	return &Plan{
		Edits:  []Edit{{ins.at, ins.at, ins.before + lines + ins.after}},
		Result: map[string]any{"card": newCardAddr(lane.Title, lines, idx)},
	}, nil
}

// appendTokenFirstLine adds a token at the append point of a body's first line.
func appendTokenFirstLine(body, tok string) string {
	first, rest, has := strings.Cut(body, "\n")
	p := appendPoint(first)
	sep := " "
	if p == 0 {
		sep = ""
	}
	first = first[:p] + sep + tok + first[p:]
	if has {
		return first + "\n" + rest
	}
	return first
}

func planCardEdit(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Card CardAddr `json:"card"`
		Text string   `json:"text"`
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
	norm := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(a.Text)
	norm = strings.TrimRight(norm, " \t\n\r\f\v")
	if norm == "" {
		return nil, errf(ErrInvalidArgs, "text is empty; use card.delete")
	}
	parts := strings.Split(norm, "\n")
	// The persistent ^id stays on the first line unless the new text has one.
	if id := cardID(b, c); id != "" && lineID(" "+parts[0]) == "" {
		parts[0] = strings.TrimRight(parts[0], " \t") + " ^" + id
	}
	ind := c.Indent
	if ind == "" {
		ind = b.Indent
	}
	for i := 1; i < len(parts); i++ {
		if parts[i] == "" {
			parts[i] = ind
		} else {
			parts[i] = ind + parts[i]
		}
	}
	next := strings.Join(parts, b.EOL)
	plan := &Plan{}
	if e, ok := DiffRange(b.Text[c.TextStart:c.TextEnd], next, c.TextStart); ok {
		plan.Edits = []Edit{e}
	}
	body := b.Text[c.Start:c.TextStart] + next
	plan.Result = map[string]any{"card": newCardAddr(b.Lanes[c.Lane].Title, body, c.Index)}
	return plan, nil
}

// planCardCheck sets a card's checkbox (used by toggle and moves).
func checkEdits(b *Board, c *Card, checked bool, ctx *Ctx) []Edit {
	var out []Edit
	set := ctx.statuses()
	if c.HasCheckbox {
		if st := set.Of(c.Status); st.IsTask() && st.Done() != checked {
			mark := set.TodoSymbol()
			if checked {
				mark = set.DoneSymbol()
			}
			out = append(out, Edit{c.CheckOffset, c.CheckOffset + c.CheckLen, mark})
		}
	} else if checked {
		out = append(out, Edit{c.TextStart, c.TextStart, "[x] "})
	}
	if ctx.stamp() {
		ls, _, _ := lineAt(b.Text, c.Start)
		first := firstLine(b, c)
		var ch MetaChange
		if checked {
			if metaOf(first).Done == "" {
				ch.Set.Done = nullable{Set: true, S: ctx.today()}
			}
		} else if metaOf(first).Done != "" {
			ch.Set.Done = nullable{Set: true, Null: true}
		}
		if es, _ := planLineMeta(first, ch); len(es) > 0 {
			out = append(out, shift(es, ls)...)
		}
	}
	return out
}

func planCardToggle(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Card    CardAddr `json:"card"`
		Checked *bool    `json:"checked"`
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
	cur := set.Of(" ")
	if c.HasCheckbox {
		cur = set.Of(c.Status)
	}
	if !cur.IsTask() {
		return nil, errf(ErrInvalidArgs, "[%s] is not a task status; use card.setStatus", cur.Symbol)
	}
	want := !cur.Done()
	if a.Checked != nil {
		want = *a.Checked
	}
	sym := cur.Symbol
	if want != cur.Done() {
		sym = set.TodoSymbol()
		if want {
			sym = set.DoneSymbol()
		}
	}
	if (c.HasCheckbox && sym == cur.Symbol) || (!c.HasCheckbox && !want) {
		// no status change: the toggle still (re)stamps
		es := checkEdits(b, c, want, ctx)
		after := Apply(b.Text, mustNorm(b.Text, es))
		res := map[string]any{"checked": want, "card": cardAddrIn(after, b.Lanes[c.Lane].Title, c.Lane, c.Index)}
		if v := statusView(set, c.Status, c.Modifier); v != nil {
			res["status"] = v
		}
		return &Plan{Edits: es, Result: res}, nil
	}
	return withCardFollow(text, b, c, ctx, a.followArg, planCardStatusChange(b, c, sym, nil, ctx)), nil
}

func mustNorm(t string, es []Edit) []Edit {
	n, err := Normalize(t, es)
	if err != nil {
		panic(err)
	}
	return n
}

// cardAddrIn re-parses text and returns the address of (lane, index).
func cardAddrIn(text, laneTitle string, laneIdx, index int) CardAddr {
	b := ParseKanban(text)
	if laneIdx < len(b.Lanes) && index < len(b.Lanes[laneIdx].Cards) {
		return addrOf(b, b.Lanes[laneIdx].Cards[index])
	}
	return CardAddr{Lane: laneTitle, I: index}
}

func planCardDelete(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Card CardAddr `json:"card"`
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
	f, t := cardDeleteRange(b, c)
	return &Plan{Edits: []Edit{{f, t, ""}}, Result: map[string]any{"deleted": addrOf(b, c)}}, nil
}

// movedBody is the card's lines adjusted for a lane change (Complete
// lanes check the box; leaving one unchecks it; stamps follow).
func movedBody(b *Board, c *Card, from, to *Lane, ctx *Ctx) string {
	body := cardBody(b, c)
	if from == to || from.Complete == to.Complete {
		return body
	}
	es := checkEdits(b, c, to.Complete, ctx)
	if len(es) == 0 {
		return body
	}
	n := mustNorm(b.Text, es)
	return Apply(b.Text, n)[c.Start : c.TextEnd+deltaOf(n)]
}

func deltaOf(es []Edit) int {
	d := 0
	for _, e := range es {
		d += len(e.Insert) - (e.To - e.From)
	}
	return d
}

func planCardMove(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Card    CardAddr `json:"card"`
		ToLane  *LaneRef `json:"to_lane"`
		ToIndex *int     `json:"to_index"`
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
	from := b.Lanes[c.Lane]
	to := from
	if a.ToLane != nil {
		if to, err = resolveLane(b, ctx, *a.ToLane); err != nil {
			return nil, err
		}
	}
	idx := 1 << 30
	if a.ToIndex != nil {
		idx = *a.ToIndex
	}
	if idx < 0 {
		return nil, errf(ErrInvalidArgs, "to_index must be ≥ 0")
	}
	idx = laneIndexAfter(b, to, idx, c)
	plan := &Plan{}
	if !(to == from && idx == c.Index) {
		ins := cardInsertion(b, to, idx, c)
		df, dt := cardDeleteRange(b, c)
		if !(to == from && ins.at >= df && ins.at <= dt) {
			body := movedBody(b, c, from, to, ctx)
			plan.Edits = []Edit{{df, dt, ""}, {ins.at, ins.at, ins.before + body + ins.after}}
		}
	}
	after := Apply(b.Text, mustNorm(b.Text, plan.Edits))
	plan.Result = map[string]any{"card": cardAddrIn(after, to.Title, to.Index, idx)}
	return plan, nil
}

func planCardSetMeta(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Card CardAddr `json:"card"`
		MetaChange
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
	first := firstLine(b, c)
	// Tokens live after the marker/checkbox: plan on the content part.
	off := c.TextStart - c.Start
	es, err := planLineMeta(first[off:], a.MetaChange)
	if err != nil {
		return nil, err
	}
	plan := &Plan{Edits: shift(es, c.TextStart)}
	after := Apply(b.Text, mustNorm(b.Text, plan.Edits))
	ab := ParseKanban(after)
	nc := ab.Lanes[c.Lane].Cards[c.Index]
	plan.Result = map[string]any{"card": addrOf(ab, nc), "meta": metaOf(firstLine(ab, nc))}
	return plan, nil
}

// ---- archive ----------------------------------------------------------------

func planCardArchive(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Card CardAddr `json:"card"`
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
	df, dt := cardDeleteRange(b, c)
	eol := b.EOL
	body := cardBody(b, c)
	t := b.Text
	var ins Edit
	// Find `## Archive` after the `***` divider in the footer.
	archEnd, hasArchive := -1, false
	end := len(t)
	if b.Settings[0] >= 0 {
		end = b.Settings[0]
	}
	for _, l := range splitLinesK(t[:end]) {
		if l.start < b.FooterStart {
			continue
		}
		if !hasArchive && reLane.MatchString(l.s) && strings.TrimSpace(strings.TrimPrefix(l.s, "##")) == "Archive" {
			hasArchive, archEnd = true, l.end
			continue
		}
		if hasArchive && strings.TrimSpace(l.s) != "" {
			archEnd = l.end
		}
	}
	if hasArchive {
		pre := ""
		if archEnd > 0 && t[archEnd-1] != '\n' {
			pre = eol
		}
		ins = Edit{archEnd, archEnd, pre + body + eol}
	} else {
		at := end
		pre := ""
		before := t[:at]
		switch {
		case before == "" || strings.HasSuffix(before, eol+eol):
		case strings.HasSuffix(before, "\n"):
			pre = eol
		default:
			pre = eol + eol
		}
		tail := eol
		if at < len(t) {
			tail = eol + eol
		}
		ins = Edit{at, at, pre + "***" + eol + eol + "## Archive" + eol + eol + body + eol + tail}
	}
	return &Plan{Edits: []Edit{{df, dt, ""}, ins}, Result: map[string]any{"archived": addrOf(b, c)}}, nil
}

// ---- lane ops -------------------------------------------------------------

func planLaneAdd(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Title string `json:"title"`
		Index *int   `json:"index"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	title := oneLine(a.Title)
	if title == "" {
		return nil, errf(ErrInvalidArgs, "title is empty")
	}
	b, err := needBoard(text, ctx)
	if err != nil {
		return nil, err
	}
	idx := len(b.Lanes)
	if a.Index != nil {
		idx = *a.Index
	}
	at, prefix := laneInsertion(b, idx, nil)
	eol := b.EOL
	tail := eol + eol
	if at < len(b.Text) {
		tail = eol + eol + eol
	}
	return &Plan{Edits: []Edit{{at, at, prefix + "## " + title + tail}},
		Result: map[string]any{"lane": title, "index": max(0, min(idx, len(b.Lanes)))}}, nil
}

func planLaneRename(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Lane  LaneRef `json:"lane"`
		Title string  `json:"title"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	b, err := needBoard(text, ctx)
	if err != nil {
		return nil, err
	}
	l, err := resolveLane(b, ctx, a.Lane)
	if err != nil {
		return nil, err
	}
	title := oneLine(a.Title)
	if title == "" {
		return nil, errf(ErrInvalidArgs, "title is empty")
	}
	plan := &Plan{Result: map[string]any{"lane": title}}
	if l.Title == "" && l.TitleStart == l.TitleEnd {
		plan.Edits = []Edit{{l.TitleStart, l.TitleEnd, " " + title}}
	} else if e, ok := DiffRange(l.Title, title, l.TitleStart); ok {
		plan.Edits = []Edit{e}
	}
	// WIP limits follow the rename.
	if w := wipMap(currentMeta(text, ctx)); len(w) > 0 {
		if n, ok := w[l.Title]; ok && l.Title != title {
			m := map[string]any{}
			for k, v := range w {
				m[k] = float64(v)
			}
			delete(m, l.Title)
			m[title] = float64(n)
			withMeta(text, ctx, plan, MetaPatch{Set: map[string]any{"lumi-wip": m}})
		}
	}
	// lumi-flow follows the rename (SPEC-QUADRO-VIVO §2.2)
	if n := boardFlowOf(text, b, ctx).renamed(l.Title, title); n != nil {
		planBoardFlowMeta(text, ctx, plan, n)
	}
	return plan, nil
}

func planLaneDelete(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Lane LaneRef `json:"lane"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	b, err := needBoard(text, ctx)
	if err != nil {
		return nil, err
	}
	l, err := resolveLane(b, ctx, a.Lane)
	if err != nil {
		return nil, err
	}
	plan := &Plan{Edits: []Edit{{l.Start, l.End, ""}}, Result: map[string]any{"lane": l.Title, "cards": len(l.Cards)}}
	// lumi-flow drops the lane (SPEC-QUADRO-VIVO §2.2); a flow left with no step goes
	if n, gone := boardFlowOf(text, b, ctx).without(l.Title); gone {
		planBoardFlowMeta(text, ctx, plan, nil)
	} else if n != nil {
		planBoardFlowMeta(text, ctx, plan, n)
	}
	return plan, nil
}

func planLaneMove(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Lane    LaneRef `json:"lane"`
		ToIndex int     `json:"to_index"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	b, err := needBoard(text, ctx)
	if err != nil {
		return nil, err
	}
	l, err := resolveLane(b, ctx, a.Lane)
	if err != nil {
		return nil, err
	}
	to := max(0, min(a.ToIndex, len(b.Lanes)-1))
	plan := &Plan{Result: map[string]any{"lane": l.Title, "index": to}}
	if to == l.Index {
		return plan, nil
	}
	at, prefix := laneInsertion(b, to, l)
	if at == l.Start {
		return plan, nil
	}
	plan.Edits = []Edit{{l.Start, l.End, ""}, {at, at, prefix + laneBlock(b, l)}}
	return plan, nil
}

func planLaneSetWip(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Lane  LaneRef `json:"lane"`
		Limit *int    `json:"limit"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Limit != nil && *a.Limit < 1 {
		return nil, errf(ErrInvalidArgs, "limit must be ≥ 1, or null to clear")
	}
	b, err := needBoard(text, ctx)
	if err != nil {
		return nil, err
	}
	l, err := resolveLane(b, ctx, a.Lane)
	if err != nil {
		return nil, err
	}
	cur := currentMeta(text, ctx)
	w := wipMap(cur)
	m := map[string]any{}
	keys := make([]string, 0, len(w))
	for k := range w {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		m[k] = float64(w[k])
	}
	plan := &Plan{Result: map[string]any{"lane": l.Title, "limit": a.Limit}}
	if a.Limit == nil {
		if _, ok := m[l.Title]; !ok {
			return plan, nil
		}
		delete(m, l.Title)
	} else {
		if old, ok := w[l.Title]; ok && old == *a.Limit {
			return plan, nil
		}
		m[l.Title] = float64(*a.Limit)
	}
	p := MetaPatch{Set: map[string]any{"lumi-wip": m}}
	if len(m) == 0 {
		p = MetaPatch{Unset: []string{"lumi-wip"}}
	}
	withMeta(text, ctx, plan, p)
	return plan, nil
}

// nextCardOccurrence is the text of a recurring card's next occurrence
// (unchecked, dates shifted, no ^id), or ok=false.
func nextCardOccurrence(b *Board, c *Card, today string) (string, bool) {
	body := cardBody(b, c)
	lines := strings.Split(body, "\n")
	crs := make([]bool, len(lines))
	for i, l := range lines {
		if strings.HasSuffix(l, "\r") {
			lines[i], crs[i] = l[:len(l)-1], true
		}
	}
	nx, ok := nextOccurrenceLines(lines, today)
	if !ok {
		return "", false
	}
	if c.HasCheckbox {
		rel := c.CheckOffset - c.Start
		nx[0] = nx[0][:rel] + " " + nx[0][rel+c.CheckLen:]
	}
	for i := range nx {
		if crs[i] {
			nx[i] += "\r"
		}
	}
	return strings.Join(nx, "\n"), true
}
