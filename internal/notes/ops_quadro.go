package notes

// "Quadro vivo" in the executor (docs/SPEC-QUADRO-VIVO.md §4.1, §5, §8):
// the planning context carries the book's flow policy, trail switch,
// follow rule and comments heading, plus the session's author; the
// planners (internal/specops/ops: flow.go, trail.go, quadro_ops.go) do
// the rest: every issue status write records the trail, `block` refuses
// an out-of-flow move (invalid_args, details.reason out_of_flow), and a
// task gesture on a `lumi: issue` note carries its follow step in the same
// plan, so the task edit and the status patch are one changeset (one undo).

import (
	"context"
	"strings"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// quadroCtx fills the Quadro vivo part of a planning context from the
// book settings and the caller. Author comes from the session, never
// from args or note text (§10.2).
func quadroCtx(c *ops.Ctx, bs domain.BookSettings, caller OpsCaller) {
	c.FlowPolicy = bs.FlowPolicy()
	c.Follow = followRule(bs.EffectiveFollow())
	if !bs.TrailOn() {
		off := false
		c.Trail = &off
	}
	c.CommentsHeading = bs.CommentsHeading()
	c.Author = caller.Username
	c.Agent = strings.HasPrefix(caller.Origin, "ai:")
}

// followRule converts the stored setting.
func followRule(f *domain.FollowSetting) *ops.FollowRule {
	if f == nil {
		return ops.DefaultFollowRule()
	}
	if f.Off {
		return &ops.FollowRule{Off: true}
	}
	return &ops.FollowRule{Started: f.Rule["started"], AllDone: f.Rule["all_done"], Reopened: f.Rule["reopened"]}
}

// followOps are the task gestures that carry a follow step (§8.3).
var followOps = map[string]bool{"task.toggle": true, "task.setStatus": true}

// issueFollowRule resolves an issue's follow rule (§8.1): the first entry
// of its `projects` that resolves and declares `rules.follow`, merged key
// by key over the book default (`follow: false` turns it off); else the
// book default. Projects are read from the issue index; nothing is read
// when no project declares a rule.
func (rs *runState) issueFollowRule(ctx context.Context, notePath string, meta map[string]any) *ops.FollowRule {
	book := followRule(rs.bs.EffectiveFollow())
	if rs.bs.ProjectsModel() != 2 || metaStr(meta, "lumi") != "issue" {
		return book
	}
	refs := metaList(meta["projects"])
	if len(refs) == 0 {
		return book
	}
	v, err := rs.s.issueView(ctx, rs.vaultID)
	if err != nil {
		return book
	}
	defer v.Release()
	declares := false
	for _, n := range v.Notes {
		if metaStr(n.Meta, "lumi") != "project" {
			continue
		}
		if r, ok := n.Meta["rules"].(map[string]any); ok {
			if _, ok := r["follow"]; ok {
				declares = true
				break
			}
		}
	}
	if !declares {
		return book
	}
	pctx := rs.planCtx()
	statuses := pctx.IssueStatuses
	if len(statuses) == 0 {
		statuses = ops.DefaultIssueStatuses()
	}
	for _, raw := range refs {
		ref, oe := ops.ResolveRefInBook("project", notePath, raw, v.Notes, pctx)
		if oe != nil || ref.Path == "" || ref.State != ops.RefOK {
			continue
		}
		raw, ok := v.Notes[ref.Path].Meta["rules"]
		if !ok || raw == nil {
			continue
		}
		// the project's rules as the planners read them: an invalid
		// object is ignored whole (SPEC-PROJECTS-V2 §3.6)
		r, msg := ops.NormalizeProjectRules(raw)
		if msg != "" {
			continue
		}
		fv, ok := r["follow"]
		if !ok {
			continue
		}
		return mergeProjectFollow(book, fv, statuses)
	}
	return book
}

// mergeProjectFollow merges a project's rules.follow over the book rule:
// false = off; an object replaces the keys it names (a null value
// disables the trigger). Keys naming an unknown status, or a `started`
// in a done/canceled category, are ignored (§8.1 validation).
func mergeProjectFollow(book *ops.FollowRule, v any, statuses []ops.IssueStatus) *ops.FollowRule {
	if b, ok := v.(bool); ok {
		if !b {
			return &ops.FollowRule{Off: true}
		}
		return book
	}
	m, ok := v.(map[string]any)
	if !ok {
		return book
	}
	cat := map[string]string{}
	for _, s := range statuses {
		cat[s.ID] = s.Category
	}
	out := ops.FollowRule{}
	if !book.Off {
		out = *book
	}
	set := func(key string, dst **string) {
		x, ok := m[key]
		if !ok {
			return
		}
		if x == nil {
			*dst = nil
			return
		}
		s, ok := x.(string)
		c, known := cat[s]
		if !ok || !known || (key == "started" && (c == ops.CatDone || c == ops.CatCanceled)) {
			return
		}
		*dst = &s
	}
	set("started", &out.Started)
	set("all_done", &out.AllDone)
	set("reopened", &out.Reopened)
	return &out
}

func metaStr(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

// metaList reads a frontmatter list of strings (a single string is one).
func metaList(v any) []string {
	switch t := v.(type) {
	case string:
		if strings.TrimSpace(t) != "" {
			return []string{t}
		}
	case []any:
		var out []string
		for _, x := range t {
			if s, ok := x.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
