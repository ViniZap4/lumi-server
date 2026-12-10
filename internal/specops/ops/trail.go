package ops

// Stage history `trail` (docs/SPEC-QUADRO-VIVO.md §5): a bounded,
// op-owned frontmatter map written with every status change lumi makes.
//
//	trail:
//	  at: "2026-12-08T14:03:12-03:00"   # last recorded move; absent after a correction
//	  path: todo doing review           # last ≤ 16 stops
//	  returns: 1                        # recorded hops into an earlier step
//	  visits: doing:2 review:1 todo:1   # every stop ever, by id, sorted
//
// TrailRecord appends a move (or erases a correction within 30 s),
// TrailDisplay is the panel's "caminho". Vectors: vectors/quadro/trail.json.

import (
	"encoding/json"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// TrailCap is the number of stops a trail keeps.
	TrailCap = 16
	// TrailShow is the number of stops the display shows.
	TrailShow = 6
	// TrailCorrection is the correction window (strict: now − at < 30 s).
	TrailCorrection = 30 * time.Second
)

type trailData struct {
	at      string
	path    []string
	returns int
	visits  map[string]int
}

var reTrailID = regexp.MustCompile(`^[^\s:]+$`)

// parseTrail reads a stored trail; ok is false when it is absent or
// unparsable (a fresh one replaces it).
func parseTrail(v any) (trailData, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return trailData{}, false
	}
	var t trailData
	p, _ := m["path"].(string)
	t.path = strings.Fields(p)
	if len(t.path) == 0 {
		return trailData{}, false
	}
	for _, id := range t.path {
		if !reTrailID.MatchString(id) {
			return trailData{}, false
		}
	}
	n, ok := trailInt(m["returns"])
	if !ok {
		return trailData{}, false
	}
	t.returns = n
	vs, _ := m["visits"].(string)
	t.visits = map[string]int{}
	for _, f := range strings.Fields(vs) {
		id, c, found := strings.Cut(f, ":")
		k, err := strconv.Atoi(c)
		if !found || id == "" || !reTrailID.MatchString(id) || err != nil || k < 1 {
			return trailData{}, false
		}
		t.visits[id] += k
	}
	if len(t.visits) == 0 {
		return trailData{}, false
	}
	if at, _ := m["at"].(string); at != "" {
		if _, err := time.Parse(time.RFC3339, at); err == nil {
			t.at = at
		}
	}
	return t, true
}

func trailInt(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, x >= 0
	case int64:
		return int(x), x >= 0
	case float64:
		return int(x), x >= 0 && x == math.Trunc(x)
	case json.Number:
		n, err := strconv.Atoi(x.String())
		return n, err == nil && n >= 0
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		return n, err == nil && n >= 0
	}
	return 0, false
}

func (t trailData) value() map[string]any {
	ids := make([]string, 0, len(t.visits))
	for id := range t.visits {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	vs := make([]string, len(ids))
	for i, id := range ids {
		vs[i] = id + ":" + strconv.Itoa(t.visits[id])
	}
	out := map[string]any{"path": strings.Join(t.path, " "), "returns": t.returns, "visits": strings.Join(vs, " ")}
	if t.at != "" {
		out["at"] = t.at
	}
	return out
}

func (t *trailData) hop(g *flowGraph, to string) {
	if g.isReturn(t.path[len(t.path)-1], to) {
		t.returns++
	}
	t.path = append(t.path, to)
	t.visits[to]++
	if len(t.path) > TrailCap {
		t.path = append([]string(nil), t.path[len(t.path)-TrailCap:]...)
	}
}

// TrailRecord is the trail after a move of an issue from status to `to`
// at now (rendered in now's zone, RFC 3339 with seconds). trail is the
// stored value (nil when absent). It returns nil when nothing is written
// (same status).
func TrailRecord(list []IssueStatus, trail any, status, to string, now time.Time) map[string]any {
	if status == to || to == "" {
		return nil
	}
	g := newFlowGraph(list)
	t, ok := parseTrail(trail)
	switch {
	case !ok || status == "":
		first := status
		if first == "" {
			first = to // no status at all: the trail starts at the target
		}
		t = trailData{path: []string{first}, visits: map[string]int{first: 1}}
		if first == to {
			t.at = now.Format(time.RFC3339)
			return t.value()
		}
	case t.path[len(t.path)-1] != status:
		// stale (a hand edit): the current status is an unrecorded hop
		t.hop(g, status)
	default:
		if n := len(t.path); n >= 2 && t.path[n-2] == to && t.at != "" {
			if at, err := time.Parse(time.RFC3339, t.at); err == nil && now.Sub(at) < TrailCorrection {
				// a correction: erase the hop to → status
				t.path = t.path[:n-1]
				if t.visits[status]--; t.visits[status] <= 0 {
					delete(t.visits, status)
				}
				if g.isReturn(to, status) && t.returns > 0 {
					t.returns--
				}
				t.at = ""
				return t.value()
			}
		}
	}
	t.hop(g, to)
	t.at = now.Format(time.RFC3339)
	return t.value()
}

// TrailVisit is one stage's visit count in the display.
type TrailVisit struct {
	ID string `json:"id"`
	N  int    `json:"n"`
}

// TrailView is the panel's "caminho" (§5.2).
type TrailView struct {
	Shown      []string     `json:"shown"`
	Before     int          `json:"before"`
	ReturnHops []bool       `json:"return_hops"`
	Visits     []TrailVisit `json:"visits"`
	Returns    int          `json:"returns"`
}

// TrailDisplay renders a trail: the last 6 stops, the hops between them
// that were returns, "… N antes" and, only then, the visits in registry
// order (ids no longer in the registry last, by id). ok is false for an
// absent or unparsable trail.
func TrailDisplay(list []IssueStatus, trail any) (TrailView, bool) {
	t, ok := parseTrail(trail)
	if !ok {
		return TrailView{}, false
	}
	g := newFlowGraph(list)
	shown := t.path
	if len(shown) > TrailShow {
		shown = shown[len(shown)-TrailShow:]
	}
	total := 0
	for _, n := range t.visits {
		total += n
	}
	v := TrailView{Shown: append([]string(nil), shown...), Returns: t.returns, ReturnHops: []bool{}}
	if total > len(shown) {
		v.Before = total - len(shown)
	}
	for i := 1; i < len(shown); i++ {
		v.ReturnHops = append(v.ReturnHops, g.isReturn(shown[i-1], shown[i]))
	}
	if v.Before > 0 {
		done := map[string]bool{}
		for _, s := range list {
			if n, ok := t.visits[s.ID]; ok && !done[s.ID] {
				v.Visits = append(v.Visits, TrailVisit{s.ID, n})
				done[s.ID] = true
			}
		}
		var rest []string
		for id := range t.visits {
			if !done[id] {
				rest = append(rest, id)
			}
		}
		sort.Strings(rest)
		for _, id := range rest {
			v.Visits = append(v.Visits, TrailVisit{id, t.visits[id]})
		}
	}
	return v, true
}
