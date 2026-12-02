// Package ops is the Go reference implementation of the lumi-ops/1
// planners (docs/SPEC-OPS.md). It is pure, deterministic and cgo-free:
// a planner reads a note's text plus typed arguments and returns the
// minimal ranged edits that perform the operation, the inverse edits
// that undo it, and a typed result. The server executor and the TUI
// import this package; the web (TS) and Apple (Swift) planners are held
// to the same behaviour by the shared vectors in ../../ops/vectors.
//
// Offsets. Internally every planner works on Go strings and byte
// offsets. The wire format (vectors, the /ops endpoint, Yjs) counts
// UTF-16 code units; ToWire converts once, at the boundary.
package ops

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Edit replaces Text[From:To] (byte offsets) with Insert.
type Edit struct {
	From, To int
	Insert   string
}

// WireEdit is an Edit in UTF-16 code units, as vectors and Yjs use.
type WireEdit struct {
	From   int    `json:"from"`
	To     int    `json:"to"`
	Insert string `json:"insert"`
}

// Utf16Len is the length of s in UTF-16 code units.
func Utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}

// ByteOffset maps a UTF-16 offset in text to a byte offset. It returns
// false when u splits a surrogate pair or is out of range.
func ByteOffset(text string, u int) (int, bool) {
	if u < 0 {
		return 0, false
	}
	n := 0
	for i, r := range text {
		if n == u {
			return i, true
		}
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
		if n > u {
			return 0, false
		}
	}
	if n == u {
		return len(text), true
	}
	return 0, false
}

// ToWire converts byte-offset edits on text into UTF-16 edits.
func ToWire(text string, edits []Edit) []WireEdit {
	out := make([]WireEdit, 0, len(edits))
	// edits are ascending; walk once.
	pos, unit := 0, 0
	adv := func(b int) int {
		if b < pos {
			pos, unit = 0, 0
		}
		unit += Utf16Len(text[pos:b])
		pos = b
		return unit
	}
	for _, e := range edits {
		f := adv(e.From)
		t := adv(e.To)
		out = append(out, WireEdit{From: f, To: t, Insert: e.Insert})
	}
	return out
}

// FromWire converts UTF-16 edits on text into byte-offset edits.
func FromWire(text string, edits []WireEdit) ([]Edit, error) {
	out := make([]Edit, 0, len(edits))
	for _, e := range edits {
		f, ok1 := ByteOffset(text, e.From)
		t, ok2 := ByteOffset(text, e.To)
		if !ok1 || !ok2 || f > t {
			return nil, fmt.Errorf("edit [%d,%d) is out of range or splits a surrogate pair", e.From, e.To)
		}
		out = append(out, Edit{f, t, e.Insert})
	}
	return out, nil
}

// Normalize sorts edits ascending, drops no-ops, fuses touching edits and
// checks that they are disjoint and on rune boundaries.
func Normalize(text string, edits []Edit) ([]Edit, error) {
	es := make([]Edit, 0, len(edits))
	for _, e := range edits {
		if e.From == e.To && e.Insert == "" {
			continue
		}
		if e.From < 0 || e.To > len(text) || e.From > e.To {
			return nil, fmt.Errorf("edit [%d,%d) out of range", e.From, e.To)
		}
		if !boundary(text, e.From) || !boundary(text, e.To) {
			return nil, fmt.Errorf("edit [%d,%d) splits a character", e.From, e.To)
		}
		es = append(es, e)
	}
	sort.SliceStable(es, func(i, j int) bool {
		if es[i].From != es[j].From {
			return es[i].From < es[j].From
		}
		return es[i].To < es[j].To
	})
	// Edits that touch (one ends where the next starts) are fused into one:
	// after applying, their ranges would collapse onto one offset and the
	// inverse would be ambiguous. Two inserts at one offset fuse in order.
	out := es[:0:0]
	for _, e := range es {
		if n := len(out); n > 0 {
			if e.From < out[n-1].To {
				return nil, fmt.Errorf("overlapping edits")
			}
			if e.From == out[n-1].To {
				out[n-1].To = e.To
				out[n-1].Insert += e.Insert
				continue
			}
		}
		out = append(out, e)
	}
	return out, nil
}

func boundary(s string, i int) bool {
	return i == 0 || i == len(s) || utf8.RuneStart(s[i])
}

// Apply applies disjoint edits (original coordinates) to text.
func Apply(text string, edits []Edit) string {
	es := append([]Edit(nil), edits...)
	sort.SliceStable(es, func(i, j int) bool { return es[i].From > es[j].From })
	for _, e := range es {
		text = text[:e.From] + e.Insert + text[e.To:]
	}
	return text
}

// ApplyWire applies UTF-16 edits to text.
func ApplyWire(text string, edits []WireEdit) (string, error) {
	es, err := FromWire(text, edits)
	if err != nil {
		return "", err
	}
	if _, err := Normalize(text, es); err != nil {
		return "", err
	}
	return Apply(text, es), nil
}

// Inverse returns the edits that turn Apply(text, edits) back into
// text, in the coordinates of the new text, ascending and disjoint.
// edits must be normalized (ascending, disjoint).
func Inverse(text string, edits []Edit) []Edit {
	out := make([]Edit, 0, len(edits))
	delta := 0
	for _, e := range edits {
		from := e.From + delta
		out = append(out, Edit{From: from, To: from + len(e.Insert), Insert: text[e.From:e.To]})
		delta += len(e.Insert) - (e.To - e.From)
	}
	return out
}

// EditCost is the number of UTF-16 units deleted plus inserted.
func EditCost(text string, edits []Edit) int {
	n := 0
	for _, e := range edits {
		n += Utf16Len(text[e.From:e.To]) + Utf16Len(e.Insert)
	}
	return n
}

// ---- minimal diffs ------------------------------------------------------

func isHigh(c uint16) bool { return c >= 0xd800 && c <= 0xdbff }
func isLow(c uint16) bool  { return c >= 0xdc00 && c <= 0xdfff }

// DiffRange is the single smallest edit turning a into b (common prefix
// and suffix in UTF-16 units, never splitting a surrogate pair), shifted
// by offset (bytes). ok is false when a == b. It is the exact port of
// web-client text-diff.ts diffRange, so all clients trim identically.
func DiffRange(a, b string, offset int) (Edit, bool) {
	if a == b {
		return Edit{}, false
	}
	// Fast path: strip a common byte prefix/suffix of whole runes (keeping
	// one rune of margin on each side, and never letting the stripped parts
	// overlap), then run the exact UTF-16 algorithm on the middle. Fuzzed
	// against diffRangeExact.
	n := min(len(a), len(b))
	pb := 0
	for pb < n && a[pb] == b[pb] {
		pb++
	}
	k := pb
	for k > 0 && !boundary(a, k) {
		k--
	}
	if k > 0 {
		k--
		for k > 0 && !boundary(a, k) {
			k--
		}
	}
	sb := 0
	for sb < n-pb && a[len(a)-1-sb] == b[len(b)-1-sb] {
		sb++
	}
	m := sb
	for m > 0 && !utf8.RuneStart(a[len(a)-m]) {
		m--
	}
	if m > 0 {
		m--
		for m > 0 && !utf8.RuneStart(a[len(a)-m]) {
			m--
		}
	}
	if k == 0 && m == 0 {
		return diffRangeExact(a, b, offset)
	}
	e, ok := diffRangeExact(a[k:len(a)-m], b[k:len(b)-m], offset+k)
	return e, ok
}

func diffRangeExact(a, b string, offset int) (Edit, bool) {
	if a == b {
		return Edit{}, false
	}
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	max := len(ua)
	if len(ub) < max {
		max = len(ub)
	}
	p := 0
	for p < max && ua[p] == ub[p] {
		p++
	}
	s := 0
	maxS := max - p
	for s < maxS && ua[len(ua)-1-s] == ub[len(ub)-1-s] {
		s++
	}
	if p > 0 && isHigh(ua[p-1]) {
		p--
	}
	if s > 0 && isLow(ua[len(ua)-s]) {
		s--
	}
	pb := len(string(utf16.Decode(ua[:p])))
	sa := len(string(utf16.Decode(ua[len(ua)-s:])))
	sb := len(string(utf16.Decode(ub[len(ub)-s:])))
	return Edit{From: offset + pb, To: offset + len(a) - sa, Insert: b[pb : len(b)-sb]}, true
}

func splitKeep(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i+1])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

type hunk struct{ a0, a1, b0, b1 int }

// lineHunks is Myers' O(ND) line diff, the exact port of text-diff.ts
// lineHunks (same tie-breaks), or nil when the distance exceeds maxD.
func lineHunks(a, b []string, maxD int) []hunk {
	n, m := len(a), len(b)
	max := n + m
	if maxD < max {
		max = maxD
	}
	off := max + 1
	v := make([]int, 2*max+3)
	var trace [][]int
	found := -1
outer:
	for d := 0; d <= max; d++ {
		trace = append(trace, append([]int(nil), v...))
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
				x = v[off+k+1]
			} else {
				x = v[off+k-1] + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			v[off+k] = x
			if x >= n && y >= m {
				found = d
				break outer
			}
		}
	}
	if found < 0 {
		return nil
	}
	var keep [][2]int
	x, y := n, m
	for d := found; d >= 0; d-- {
		vd := trace[d]
		k := x - y
		var prevK int
		if k == -d || (k != d && vd[off+k-1] < vd[off+k+1]) {
			prevK = k + 1
		} else {
			prevK = k - 1
		}
		px := vd[off+prevK]
		py := px - prevK
		for x > px && y > py && x > 0 && y > 0 {
			x--
			y--
			keep = append(keep, [2]int{x, y})
		}
		x, y = px, py
	}
	for i, j := 0, len(keep)-1; i < j; i, j = i+1, j-1 {
		keep[i], keep[j] = keep[j], keep[i]
	}
	keep = append(keep, [2]int{n, m})
	var hunks []hunk
	ax, by := 0, 0
	for _, kp := range keep {
		if kp[0] > ax || kp[1] > by {
			hunks = append(hunks, hunk{ax, kp[0], by, kp[1]})
		}
		ax, by = kp[0]+1, kp[1]+1
	}
	return hunks
}

// DiffEdits is the multi-hunk minimal diff of CRDT protocol §13.1, the
// exact port of text-diff.ts diffEdits: one edit per changed run of lines,
// each trimmed to its own common prefix/suffix.
func DiffEdits(a, b string) []Edit {
	const maxD = 400
	whole, ok := DiffRange(a, b, 0)
	if !ok {
		return nil
	}
	lineStart := 0
	if whole.From > 0 {
		lineStart = strings.LastIndexByte(a[:whole.From], '\n') + 1
	}
	tailA := len(a) - whole.To
	lineEndA := len(a)
	if nl := strings.IndexByte(a[whole.To:], '\n'); nl >= 0 {
		lineEndA = whole.To + nl + 1
	}
	suffix := len(a) - lineEndA
	if suffix > tailA {
		return []Edit{whole}
	}
	midA := a[lineStart:lineEndA]
	midB := b[lineStart : len(b)-suffix]
	la, lb := splitKeep(midA), splitKeep(midB)
	if len(la) < 3 && len(lb) < 3 {
		return []Edit{whole}
	}
	hs := lineHunks(la, lb, maxD)
	if len(hs) <= 1 {
		return []Edit{whole}
	}
	offA := []int{0}
	for _, l := range la {
		offA = append(offA, offA[len(offA)-1]+len(l))
	}
	offB := []int{0}
	for _, l := range lb {
		offB = append(offB, offB[len(offB)-1]+len(l))
	}
	var out []Edit
	for _, h := range hs {
		if e, ok := DiffRange(midA[offA[h.a0]:offA[h.a1]], midB[offB[h.b0]:offB[h.b1]], lineStart+offA[h.a0]); ok {
			out = append(out, e)
		}
	}
	return out
}
