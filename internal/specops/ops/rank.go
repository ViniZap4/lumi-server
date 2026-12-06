package ops

// Issue order (SPEC-PROJECTS-V2 §5): one fractional-index `rank` string
// per issue for the whole book. Ranks are strings over the base-62
// digits 0-9 A-Z a-z in ASCII order, compared bytewise, never ending in
// `0` (so there is always room before any rank). Everything here is pure
// and byte-exact: the vectors in vectors/projects2/rank.json pin it.

import (
	"errors"
	"math/big"
	"regexp"
	"sort"
	"strings"
)

const (
	rankDigits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	rankBase   = 62
	// RankMaxLen is the longest valid rank.
	RankMaxLen = 64
	// RankSuggestLen: a rank longer than this flags the book `rerank_suggested`.
	RankSuggestLen = 24
	// RankWindowLen: a rank longer than this makes issue.rerank respace its run.
	RankWindowLen = 12
)

var reRank = regexp.MustCompile(`^[0-9A-Za-z]{1,64}$`)

// ValidRank reports whether s is a valid rank (anything else reads as missing).
func ValidRank(s string) bool {
	return reRank.MatchString(s) && s[len(s)-1] != '0'
}

func rankIdx(c byte) int { return strings.IndexByte(rankDigits, c) }

// ErrRankFull is returned by RankBetween when no rank fits (a ≥ b, or the
// result would be longer than RankMaxLen): run issue.rerank.
var ErrRankFull = errors.New("rank: no room between the ranks")

// RankBetween is the rank for an issue placed strictly between a and b
// (a empty = before everything, b empty = after everything). key is the
// issue's key (path when it has none): its FNV-1a-32 jitters the pick
// inside the middle half of the free digits, so two peers placing
// different issues in one gap land on different ranks while the same
// issue placed twice lands on the same one. Both ends must be valid
// ranks (or empty) with a < b.
func RankBetween(a, b, key string) (string, error) {
	if (a != "" && !ValidRank(a)) || (b != "" && !ValidRank(b)) {
		return "", ErrRankFull
	}
	if a != "" && b != "" && a >= b {
		return "", ErrRankFull
	}
	jit := int(FNV1a32(key) & 0x7fffffff)
	out := make([]byte, 0, 8)
	bound := b != "" // b still constrains the next digit
	for i := 0; i <= RankMaxLen; i++ {
		da, db := -1, rankBase
		if i < len(a) {
			da = rankIdx(a[i])
		}
		if bound {
			if i < len(b) {
				db = rankIdx(b[i])
			} else {
				return "", ErrRankFull // out would reach b (cannot happen when a < b)
			}
		}
		lo := da + 1
		if lo < 1 {
			lo = 1 // a rank never ends in 0
		}
		hi := db - 1
		if lo <= hi {
			w := hi - lo + 1
			q := w / 4
			width := w - 2*q
			out = append(out, rankDigits[lo+q+jit%width])
			return string(out), nil
		}
		// no free digit: copy a's digit (0 when a is exhausted) and go deeper
		x := da
		if x < 0 {
			x = 0
		}
		out = append(out, rankDigits[x])
		if x < db {
			bound = false
		}
	}
	return "", ErrRankFull
}

// ---- keys and order --------------------------------------------------------

var reKeyTail = regexp.MustCompile(`^(.*)-([0-9]+)$`)

// SplitKey splits `PREFIX-n` into the prefix and the digits of n (no
// leading zeros); ok is false when the key has no numeric tail.
func SplitKey(key string) (prefix, n string, ok bool) {
	m := reKeyTail.FindStringSubmatch(key)
	if m == nil {
		return key, "0", false
	}
	n = strings.TrimLeft(m[2], "0")
	if n == "" {
		n = "0"
	}
	return m[1], n, true
}

// CompareKeys orders issue keys: the prefix bytewise, then n numerically
// (LUMI-41 < LUMI-100), then the whole key bytewise.
func CompareKeys(a, b string) int {
	pa, na, _ := SplitKey(a)
	pb, nb, _ := SplitKey(b)
	if c := strings.Compare(pa, pb); c != 0 {
		return c
	}
	if len(na) != len(nb) {
		if len(na) < len(nb) {
			return -1
		}
		return 1
	}
	if c := strings.Compare(na, nb); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

// RankRow is what the order needs of an issue.
type RankRow struct {
	Path string `json:"path"`
	Key  string `json:"key,omitempty"`
	Rank string `json:"rank,omitempty"`
}

// RankLess is the global order: ranked issues by rank (bytewise), then key
// (prefix, numeric n), then path; an issue with no valid rank sorts after
// every ranked one, by key then path.
func RankLess(a, b RankRow) bool {
	ra, rb := "", ""
	if ValidRank(a.Rank) {
		ra = a.Rank
	}
	if ValidRank(b.Rank) {
		rb = b.Rank
	}
	if (ra == "") != (rb == "") {
		return ra != ""
	}
	if ra != rb {
		return ra < rb
	}
	if c := CompareKeys(a.Key, b.Key); c != 0 {
		return c < 0
	}
	return a.Path < b.Path
}

// SortRankRows sorts rows in the global order.
func SortRankRows(rows []RankRow) {
	sort.SliceStable(rows, func(i, j int) bool { return RankLess(rows[i], rows[j]) })
}

// ---- respacing -----------------------------------------------------------------

func rankNum(s string, length int) *big.Int {
	n := new(big.Int)
	b62 := big.NewInt(rankBase)
	for i := 0; i < length; i++ {
		d := 0
		if i < len(s) {
			d = rankIdx(s[i])
		}
		n.Mul(n, b62)
		n.Add(n, big.NewInt(int64(d)))
	}
	return n
}

func numRank(n *big.Int, length int) string {
	b := make([]byte, length)
	x := new(big.Int).Set(n)
	m := new(big.Int)
	b62 := big.NewInt(rankBase)
	for i := length - 1; i >= 0; i-- {
		x.DivMod(x, b62, m)
		b[i] = rankDigits[m.Int64()]
	}
	return string(b)
}

// validBelow is how many valid numbers (not ≡ 0 mod 62) lie in [0, x].
func validBelow(x *big.Int) *big.Int {
	if x.Sign() < 0 {
		return new(big.Int)
	}
	q := new(big.Int).Div(x, big.NewInt(rankBase))
	return new(big.Int).Sub(x, q) // (x+1) - (x/62+1)
}

// RankRespace returns count ranks, increasing and evenly spread, of the
// shortest length that fits strictly between lo and hi (empty = open
// end). ok is false when count ranks do not fit within RankMaxLen.
func RankRespace(count int, lo, hi string) (out []string, ok bool) {
	if count <= 0 {
		return nil, true
	}
	if (lo != "" && !ValidRank(lo)) || (hi != "" && !ValidRank(hi)) || (lo != "" && hi != "" && lo >= hi) {
		return nil, false
	}
	for L := 1; L <= RankMaxLen; L++ {
		var a, bnd *big.Int // valid numbers with ordinal in [a, bnd)
		if lo == "" {
			a = new(big.Int)
		} else {
			nlo := lo
			if len(nlo) > L {
				nlo = nlo[:L]
			}
			a = validBelow(rankNum(nlo, L))
		}
		var u *big.Int // exclusive upper number
		switch {
		case hi == "":
			u = new(big.Int).Exp(big.NewInt(rankBase), big.NewInt(int64(L)), nil)
		case len(hi) <= L:
			u = rankNum(hi, L)
		default:
			u = new(big.Int).Add(rankNum(hi[:L], L), big.NewInt(1))
		}
		bnd = validBelow(new(big.Int).Sub(u, big.NewInt(1)))
		m := new(big.Int).Sub(bnd, a)
		if m.Cmp(big.NewInt(int64(count))) < 0 {
			continue
		}
		out = make([]string, count)
		for k := 1; k <= count; k++ {
			// ordinal = a + floor((2k-1)*m / (2*count))
			t := new(big.Int).Mul(big.NewInt(int64(2*k-1)), m)
			t.Div(t, big.NewInt(int64(2*count)))
			t.Add(t, a)
			// ordinal → number: o + o/61 + 1
			q := new(big.Int).Div(t, big.NewInt(rankBase-1))
			t.Add(t, q).Add(t, big.NewInt(1))
			out[k-1] = numRank(t, L)
		}
		return out, true
	}
	return nil, false
}

// RerankWindow is one respaced run of the global order.
type RerankWindow struct {
	Paths []string `json:"paths"`
	Ranks []string `json:"ranks"`
}

// RerankPlan finds the windows of rows (already in the global order,
// starting at index start; rows[start-1] is the lower neighbour of a run
// that begins there) that contain a rank longer than RankWindowLen:
// maximal runs of consecutive such rows, cut into chunks that keep the
// total at most limit rows, each respaced between the ranks just outside
// the chunk. Only ranked rows take part; the order of all rows is the
// same after every window.
func RerankPlan(rows []RankRow, start, limit int) []RerankWindow {
	var out []RerankWindow
	used := 0
	i := start
	for i < len(rows) && used < limit {
		if !ValidRank(rows[i].Rank) || len(rows[i].Rank) <= RankWindowLen {
			i++
			continue
		}
		j := i
		for j < len(rows) && ValidRank(rows[j].Rank) && len(rows[j].Rank) > RankWindowLen && used+(j-i) < limit {
			j++
		}
		lo, hi := "", ""
		if i > 0 && ValidRank(rows[i-1].Rank) {
			lo = rows[i-1].Rank
		}
		if j < len(rows) && ValidRank(rows[j].Rank) {
			hi = rows[j].Rank
		}
		ranks, ok := RankRespace(j-i, lo, hi)
		if ok {
			w := RerankWindow{Ranks: ranks}
			for k := i; k < j; k++ {
				w.Paths = append(w.Paths, rows[k].Path)
			}
			out = append(out, w)
		}
		used += j - i
		i = j
	}
	return out
}
