package notes

// `search` through the executor (SPEC-OPS §3: scope vault, executor
// server). It has no text planner: the server scans the book's notes on
// disk (the filesystem is the source of truth and every op write mirrors
// synchronously; live WS edits land after the debounced mirror). Until the
// server grows a real index (WP 2.8) this is a bounded linear scan with
// the same matching rules as the CLI's local search (tui-client
// cmd_op_local.go localSearch), so a bound and a local book answer alike:
//
//	text  lines containing the query (case-insensitive)
//	title the note's title or file name contains the query
//	tag   a frontmatter tag equal to the query, or a `#query` in the body
//	link  a `[[query` wikilink in the body
//
// The result is {"hits": [{note, path, title, line?, text?}], "truncated"}:
// one hit per matching line (title mode, and a frontmatter tag: per note),
// in path order, at most `limit` (default 20, max 50 by the registry
// schema); truncated says more matched.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

const (
	searchDefaultLimit = 20
	// searchMaxNotes bounds the scan; a larger book reports truncated.
	searchMaxNotes = 5000
	// searchMaxSnippet bounds a hit's line text (runes).
	searchMaxSnippet = 240
)

// SearchHit is one `search` match.
type SearchHit struct {
	Note  string `json:"note"`
	Path  string `json:"path"`
	Title string `json:"title,omitempty"`
	Line  int    `json:"line,omitempty"`
	Text  string `json:"text,omitempty"`
}

type searchArgs struct {
	Query string `json:"query"`
	Book  string `json:"book"`
	Mode  string `json:"mode"`
	Limit int    `json:"limit"`
}

// execSearch runs one `search` op over the request's vault. `book` is the
// caller's book selector (the CLI resolves it to the vault in the URL), so
// the executor ignores it.
func (rs *runState) execSearch(ctx context.Context, c checkedOp) {
	var a searchArgs
	if err := json.Unmarshal(c.call.Args, &a); err != nil {
		rs.fail(c.idx, c.call, newOpError(ops.ErrInvalidArgs, map[string]any{"reason": err.Error()}))
		return
	}
	hits, truncated, err := rs.s.searchVault(ctx, rs.vaultID, a)
	if err != nil {
		rs.fail(c.idx, c.call, newOpError(codeInternal, nil))
		return
	}
	rs.results[c.idx] = OpResult{OK: true, Op: c.call.Op, Result: map[string]any{
		"hits": hits, "truncated": truncated,
	}}
}

func snippet(s string) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= searchMaxSnippet {
		return s
	}
	r := []rune(s)
	return string(r[:searchMaxSnippet]) + "…"
}

// frontTags reads the frontmatter tags (a list or one string), lowercased.
func frontTags(front map[string]any) []string {
	var out []string
	switch v := front["tags"].(type) {
	case []any:
		for _, x := range v {
			out = append(out, strings.ToLower(strings.TrimPrefix(strings.TrimSpace(fmt.Sprint(x)), "#")))
		}
	case string:
		for _, x := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' }) {
			out = append(out, strings.ToLower(strings.TrimPrefix(x, "#")))
		}
	}
	return out
}

// searchVault scans the vault's notes (sorted by path).
func (s *Service) searchVault(ctx context.Context, vaultID uuid.UUID, a searchArgs) ([]SearchHit, bool, error) {
	mode := a.Mode
	if mode == "" {
		mode = "text"
	}
	limit := a.Limit
	if limit <= 0 {
		limit = searchDefaultLimit
	}
	q := strings.ToLower(strings.TrimSpace(a.Query))
	if mode == "tag" {
		q = strings.TrimPrefix(q, "#")
	}
	hits := []SearchHit{}
	if q == "" {
		return hits, false, nil
	}
	all, err := s.listAllNotes(ctx, vaultID)
	if err != nil {
		return nil, false, err
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Path < all[j].Path })
	truncated := false
	if len(all) > searchMaxNotes {
		all, truncated = all[:searchMaxNotes], true
	}
	v, err := s.vaults.GetByID(ctx, vaultID)
	if err != nil {
		return nil, false, err
	}
	for _, n := range all {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		hit := SearchHit{Note: n.ID, Path: n.Path, Title: n.Title}
		if mode == "title" {
			stem := strings.ToLower(domain.NoteStem(n.Path))
			if strings.Contains(strings.ToLower(n.Title), q) || strings.Contains(stem, q) {
				if len(hits) >= limit {
					return hits, true, nil
				}
				hits = append(hits, hit)
			}
			continue
		}
		front, body, err := s.fs.ReadNote(v.Slug, n.Path)
		if err != nil {
			continue // not mirrored yet, or unreadable: skip, never fail the search
		}
		if mode == "tag" {
			tagged := false
			for _, t := range frontTags(front) {
				if t == q {
					tagged = true
					break
				}
			}
			if tagged {
				if len(hits) >= limit {
					return hits, true, nil
				}
				hits = append(hits, hit)
				continue
			}
		}
		sc := bufio.NewScanner(strings.NewReader(string(body)))
		sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
		line := 0
		for sc.Scan() {
			line++
			low := strings.ToLower(sc.Text())
			var ok bool
			switch mode {
			case "tag":
				ok = strings.Contains(low, "#"+q)
			case "link":
				ok = strings.Contains(low, "[["+q)
			default:
				ok = strings.Contains(low, q)
			}
			if !ok {
				continue
			}
			if len(hits) >= limit {
				return hits, true, nil
			}
			h := hit
			h.Line, h.Text = line, snippet(sc.Text())
			hits = append(hits, h)
		}
	}
	return hits, truncated, nil
}
