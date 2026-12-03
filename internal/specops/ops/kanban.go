package ops

// Obsidian Kanban parser: the byte-offset port of web-client
// src/lib/kanban/kanban.ts (lossless segments; SPEC-PARTE2 §5). The TUI's
// tui-client/kanban is a simpler subset of the same format and migrates
// to this package (WP 2.2).

import (
	"encoding/json"
	"regexp"
	"strings"
)

// Card is one board card. Offsets are bytes into Board.Text.
type Card struct {
	Index, Lane int
	Start, End  int // card lines, trailing line break included
	Raw         string
	Marker      string
	HasCheckbox bool
	CheckOffset int    // byte offset of the checkbox character, or -1
	CheckLen    int    // byte length of the checkbox character
	Checked     bool   // done under the default registry (DONE / CANCELLED)
	Status      string // the status character ("" without a checkbox)
	Modifier    string // "" or ! ? * (compound marker)
	TextStart   int    // after marker + checkbox
	TextEnd     int    // end of the last line's content (no EOL)
	Text        string
	Indent      string
}

// Lane is one `## ` section.
type Lane struct {
	Index                int
	Title                string
	Start, End           int
	HeadingEnd           int
	TitleStart, TitleEnd int
	Complete             bool
	Cards                []*Card
}

// Board is a parsed board.
type Board struct {
	Text        string
	Format      string // board | basic | ""
	EOL         string
	FrontEnd    int // end of the frontmatter block (0 when none)
	PreambleEnd int
	Lanes       []*Lane
	FooterStart int
	Settings    [2]int // [start,end) of the settings block, or {-1,-1}
	Marker      string
	Indent      string
}

type kline struct {
	start, cEnd, end int
	s                string
}

func splitLinesK(text string) []kline {
	var out []kline
	i := 0
	for i < len(text) {
		nl := strings.IndexByte(text[i:], '\n')
		end, cEnd := len(text), len(text)
		if nl >= 0 {
			end = i + nl + 1
			cEnd = i + nl
		}
		if cEnd > i && text[cEnd-1] == '\r' {
			cEnd--
		}
		out = append(out, kline{i, cEnd, end, text[i:cEnd]})
		i = end
	}
	return out
}

var (
	reFMOpen   = regexp.MustCompile(`^---[ \t]*$`)
	reFMClose  = regexp.MustCompile(`^(?:---|\.\.\.)[ \t]*$`)
	reLane     = regexp.MustCompile(`^##(?:[ \t]+(.*?))?[ \t]*$`)
	reSettings = regexp.MustCompile(`^%%[ \t]*kanban:settings`)
	// reIndentedText: an indented non-blank line (an orphan continuation).
	reIndentedText = regexp.MustCompile(`^[ \t]+\S`)
	reArchive      = regexp.MustCompile(`^\*\*\*[ \t]*$`)
	reComplete     = regexp.MustCompile(`^\*\*Complete\*\*[ \t]*$`)
	reBlank        = regexp.MustCompile(`^[ \t]*$`)
	reIndented     = regexp.MustCompile(`^[ \t]+\S`)
	reFormat       = regexp.MustCompile(`(?m)^kanban-plugin:[ \t]*['"]?(board|basic)['"]?[ \t]*\r?$`)
	reSettingsE    = regexp.MustCompile(`%%[ \t]*$`)
)

// itemMatch is ITEM = /^([-*+])[ \t]+(?:\[(.)\](?=[ \t]|$)[ \t]?)?/.
// It returns the match length, marker, checkbox char offset (-1) and len.
func itemMatch(s string) (n int, marker string, box, boxLen int, ok bool) {
	if s == "" || (s[0] != '-' && s[0] != '*' && s[0] != '+') {
		return 0, "", -1, 0, false
	}
	i := 1
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	if i == 1 {
		return 0, "", -1, 0, false
	}
	n, marker, box = i, s[:1], -1
	if cb, ok := ParseCheckbox(s, i); ok {
		box, boxLen = cb.Box, cb.BoxLen
		n = cb.End
		if n < len(s) && (s[n] == ' ' || s[n] == '\t') {
			n++
		}
	}
	return n, marker, box, boxLen, true
}

func kanbanFormatOf(fm string) string {
	if m := reFormat.FindStringSubmatch(fm); m != nil {
		return m[1]
	}
	return ""
}

// IsKanbanText reports whether a whole file is a kanban board.
func IsKanbanText(text string) bool {
	ls := splitLinesK(text)
	if len(ls) == 0 || !reFMOpen.MatchString(ls[0].s) {
		return false
	}
	for i := 1; i < len(ls); i++ {
		if reFMClose.MatchString(ls[i].s) {
			return kanbanFormatOf(text[ls[0].end:ls[i].start]) != ""
		}
	}
	return false
}

func commonIndent(lines []string) string {
	var ind *string
	for _, l := range lines {
		if reBlank.MatchString(l) {
			continue
		}
		k := 0
		for k < len(l) && (l[k] == ' ' || l[k] == '\t') {
			k++
		}
		m := l[:k]
		if ind == nil {
			ind = &m
			continue
		}
		j := 0
		for j < len(*ind) && j < len(m) && (*ind)[j] == m[j] {
			j++
		}
		s := (*ind)[:j]
		ind = &s
	}
	if ind == nil {
		return ""
	}
	return *ind
}

// ParseKanban parses a board (whole file or frontmatter-less body).
func ParseKanban(text string) *Board {
	lines := splitLinesK(text)
	b := &Board{Text: text, EOL: eolOf(text), Settings: [2]int{-1, -1}}
	li := 0
	if len(lines) > 0 && reFMOpen.MatchString(lines[0].s) {
		for j := 1; j < len(lines); j++ {
			if reFMClose.MatchString(lines[j].s) {
				b.FrontEnd = lines[j].end
				b.Format = kanbanFormatOf(text[lines[0].end:lines[j].start])
				li = j + 1
				break
			}
		}
	}
	footerLine := len(lines)
	for j := li; j < len(lines); j++ {
		if reSettings.MatchString(lines[j].s) || reArchive.MatchString(lines[j].s) {
			footerLine = j
			break
		}
	}
	b.FooterStart = len(text)
	if footerLine < len(lines) {
		b.FooterStart = lines[footerLine].start
	}
	for j := footerLine; j < len(lines); j++ {
		if !reSettings.MatchString(lines[j].s) {
			continue
		}
		k := j
		for m := j + 1; m < len(lines); m++ {
			k = m
			if reSettingsE.MatchString(lines[m].s) {
				break
			}
		}
		b.Settings = [2]int{lines[j].start, lines[k].end}
		// A settings opener on the last line has no inner lines (k == j).
		if b.Format == "" && k > j {
			inner := text[lines[j].end:lines[k].start]
			if o, c := strings.IndexByte(inner, '{'), strings.LastIndexByte(inner, '}'); o >= 0 && c > o {
				var v map[string]any
				if json.Unmarshal([]byte(inner[o:c+1]), &v) == nil {
					if f, _ := v["kanban-plugin"].(string); f == "board" || f == "basic" {
						b.Format = f
					}
				}
			}
		}
		break
	}

	markers := map[string]int{}
	var markerOrder []string
	firstLane := li
	for firstLane < footerLine && !reLane.MatchString(lines[firstLane].s) {
		firstLane++
	}
	b.PreambleEnd = b.FooterStart
	if firstLane < footerLine {
		b.PreambleEnd = lines[firstLane].start
	}
	j := firstLane
	for j < footerLine {
		h := lines[j]
		m := reLane.FindStringSubmatch(h.s)
		title := m[1]
		ts := h.cEnd
		if title != "" {
			ts = h.start + 2 + strings.Index(h.s[2:], title)
		}
		lane := &Lane{Index: len(b.Lanes), Title: title, Start: h.start, End: h.end, HeadingEnd: h.end,
			TitleStart: ts, TitleEnd: ts + len(title)}
		j++
		for j < footerLine && !reLane.MatchString(lines[j].s) {
			l := lines[j]
			n, marker, box, boxLen, ok := itemMatch(l.s)
			if !ok {
				if reComplete.MatchString(l.s) {
					lane.Complete = true
				}
				j++
				continue
			}
			last, k := j, j+1
			for k < footerLine {
				if reIndented.MatchString(lines[k].s) {
					last = k
					k++
					continue
				}
				if reBlank.MatchString(lines[k].s) {
					nn := k
					for nn < footerLine && reBlank.MatchString(lines[nn].s) {
						nn++
					}
					if nn < footerLine && reIndented.MatchString(lines[nn].s) && !reLane.MatchString(lines[nn].s) {
						k = nn
						continue
					}
				}
				break
			}
			var cont []string
			for x := j + 1; x <= last; x++ {
				cont = append(cont, lines[x].s)
			}
			ind := commonIndent(cont)
			if ind != "" && b.Indent == "" {
				b.Indent = ind
			}
			tl := []string{l.s[n:]}
			for _, c := range cont {
				if strings.HasPrefix(c, ind) {
					tl = append(tl, c[len(ind):])
				} else {
					tl = append(tl, strings.TrimLeft(c, " \t"))
				}
			}
			cd := &Card{Index: len(lane.Cards), Lane: lane.Index, Start: l.start, End: lines[last].end,
				Raw: text[l.start:lines[last].end], Marker: marker, HasCheckbox: box >= 0, CheckOffset: -1,
				TextStart: l.start + n, TextEnd: lines[last].cEnd, Text: strings.Join(tl, "\n"), Indent: ind}
			if box >= 0 {
				cd.CheckOffset = l.start + box
				cd.CheckLen = boxLen
				cd.Status = l.s[box : box+boxLen]
				if cb, ok := ParseCheckbox(l.s, box-1); ok {
					cd.Modifier = cb.Modifier
				}
				cd.Checked = defaultStatusSet.Of(cd.Status).Done()
			}
			if _, seen := markers[marker]; !seen {
				markerOrder = append(markerOrder, marker)
			}
			markers[marker]++
			lane.Cards = append(lane.Cards, cd)
			j = last + 1
		}
		lane.End = len(text)
		if j < len(lines) {
			lane.End = lines[j].start
		}
		b.Lanes = append(b.Lanes, lane)
	}
	b.Marker = "-"
	best := 0
	for _, mk := range markerOrder {
		if markers[mk] > best {
			b.Marker, best = mk, markers[mk]
		}
	}
	if b.Indent == "" {
		b.Indent = "\t"
	}
	return b
}

// cardLines renders a card in plugin style (kanban.ts cardLines).
func cardLines(text string, checked bool, marker, indent, eol string) string {
	text = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(text)
	parts := strings.Split(text, "\n")
	box := " "
	if checked {
		box = "x"
	}
	out := []string{marker + " [" + box + "] " + parts[0]}
	for _, r := range parts[1:] {
		out = append(out, indent+r)
	}
	return strings.Join(out, eol)
}

// BuildKanban renders a fresh board file (kanban.ts buildKanban). complete
// names the lanes carrying the `**Complete**` flag.
func BuildKanban(lanes []string, complete map[string]bool) string {
	var sb strings.Builder
	sb.WriteString("---\n\nkanban-plugin: board\n\n---\n\n")
	for _, l := range lanes {
		sb.WriteString("## " + l + "\n\n")
		if complete[l] {
			sb.WriteString("**Complete**\n")
		}
		sb.WriteString("\n\n")
	}
	sb.WriteString("\n\n%% kanban:settings\n```\n{\"kanban-plugin\":\"board\"}\n```\n%%")
	return sb.String()
}

// ---- the low-level planner (kanban-edits.ts) -----------------------------------

func cardBody(b *Board, c *Card) string { return b.Text[c.Start:c.TextEnd] }

func cardDeleteRange(b *Board, c *Card) (int, int) {
	if c.End > c.TextEnd {
		return c.Start, c.End
	}
	from := c.Start
	t := b.Text
	if from > 0 && t[from-1] == '\n' {
		if from > 1 && t[from-2] == '\r' {
			from -= 2
		} else {
			from--
		}
	}
	return from, c.End
}

type insertion struct {
	at            int
	before, after string
}

func cardInsertion(b *Board, lane *Lane, index int, skip *Card) insertion {
	eol, t := b.EOL, b.Text
	var list []*Card
	for _, c := range lane.Cards {
		if c != skip {
			list = append(list, c)
		}
	}
	i := max(0, min(index, len(list)))
	if i < len(list) {
		return insertion{list[i].Start, "", eol}
	}
	if len(list) > 0 {
		last := list[len(list)-1]
		if last.End > last.TextEnd {
			return insertion{last.End, "", eol}
		}
		return insertion{last.End, eol, ""}
	}
	at := lane.HeadingEnd
	if at == lane.Start || (at == len(t) && !strings.HasSuffix(t, "\n")) {
		return insertion{len(t), eol + eol, ""}
	}
	blank := false
	if at < lane.End {
		s, ce, nx := lineAt(t, at)
		if reBlank.MatchString(t[s:ce]) {
			blank = true
			at = nx
		}
	}
	if at < lane.End {
		s, ce, nx := lineAt(t, at)
		if reComplete.MatchString(t[s:ce]) {
			at = nx
		}
	}
	// Indented lines with no card above them (and blank lines before
	// more of them) would become the new card's continuation lines,
	// changing its text. Land after them (web kanban-edits.ts, found by
	// its fast-check property tests).
	for p := at; p < lane.End; {
		s, ce, nx := lineAt(t, p)
		l := t[s:ce]
		if reIndentedText.MatchString(l) {
			at = nx
			blank = true
		} else if !reBlank.MatchString(l) {
			break
		}
		p = nx
	}
	eofNoBreak := at == len(t) && len(t) > 0 && !strings.HasSuffix(t, "\n")
	before := ""
	if eofNoBreak {
		before = eol
	}
	if !blank {
		before += eol
	}
	after := eol
	if eofNoBreak {
		after = ""
	}
	return insertion{at, before, after}
}

func laneInsertion(b *Board, index int, skip *Lane) (int, string) {
	var list []*Lane
	for _, l := range b.Lanes {
		if l != skip {
			list = append(list, l)
		}
	}
	i := max(0, min(index, len(list)))
	if i < len(list) {
		return list[i].Start, ""
	}
	at := b.PreambleEnd
	if len(list) > 0 {
		at = list[len(list)-1].End
	}
	before := b.Text[:at]
	eol := b.EOL
	switch {
	case before == "" || strings.HasSuffix(before, eol+eol):
		return at, ""
	case strings.HasSuffix(before, "\n"):
		return at, eol
	default:
		return at, eol + eol
	}
}

func laneBlock(b *Board, l *Lane) string {
	eol := b.EOL
	raw := b.Text[l.Start:l.End]
	if !strings.HasSuffix(raw, "\n") {
		raw += eol
	}
	if !strings.HasSuffix(raw, eol+eol) {
		raw += eol
	}
	return raw
}
