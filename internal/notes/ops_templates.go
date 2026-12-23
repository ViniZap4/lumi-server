package notes

// Templates and folder rules in the executor (docs/SPEC-TEMPLATES.md):
// the planning context carries the book's clock, name, templates folder
// and rules; multi-note ops get the template notes they may read;
// template.insert gets its template in ctx.template.

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// templatesConfig converts the book settings for the planners.
func templatesConfig(b domain.BookSettings) (*ops.TemplatesConfig, []ops.FolderRule) {
	tc := &ops.TemplatesConfig{Folder: b.TemplatesFolder()}
	var rules []ops.FolderRule
	for _, r := range b.Rules {
		rules = append(rules, ops.FolderRule(r))
	}
	return tc, rules
}

// planCtx is the context every planner of this request shares.
func (rs *runState) planCtx() ops.Ctx {
	c := ops.Ctx{
		Frontmatter: ops.FrontmatterExternal, Today: rs.today, Now: rs.now, TZ: rs.tz, Book: rs.book,
		LinkStyle: rs.req.LinkStyle, Daily: rs.daily, Templates: rs.templates, Rules: rs.rules,
		TaskStatuses: rs.statuses, Me: rs.caller.Username,
		Projects: projectsConfig(rs.bs), IssueStatuses: issueStatuses(rs.bs), IssueTypes: issueTypes(rs.bs),
	}
	quadroCtx(&c, rs.bs, rs.caller)
	return c
}

// templateOps are the multi-note ops that may read template notes.
var templateOps = map[string]bool{
	"note.create": true, "task.promote": true, "card.promote": true, "daily.open": true, "template.list": true,
	"issue.create": true, // SPEC-PROJECTS: the template arg or the issues folder's rule
}

// templatePaths lists the template notes a multi-note op may read: the
// candidates of its `template` argument and, with configured, of the daily
// template and of every rule's template (the planner picks the rule), or,
// for template.list, the notes under the templates folder. Without
// configured the templateGuard chooses the settings' template.
func (rs *runState) templatePaths(op string, raw json.RawMessage, byPath map[string]domain.Note, all []string, configured bool) []string {
	if !templateOps[op] {
		return nil
	}
	var a struct {
		Template string `json:"template"`
		Folder   string `json:"folder"`
	}
	_ = json.Unmarshal(raw, &a)
	pctx := rs.planCtx()
	if op == "template.list" {
		folder := strings.Trim(strings.TrimSpace(a.Folder), "/")
		if folder == "" {
			folder = rs.templates.Folder
		}
		var out []string
		for _, p := range all {
			if strings.HasPrefix(p, folder+"/") {
				out = append(out, p)
			}
		}
		sort.Strings(out)
		if len(out) > 201 { // the planner lists 200 and reports truncated
			out = out[:201]
		}
		return out
	}
	args := []string{a.Template}
	if !configured {
		// nothing from the settings
	} else if op == "daily.open" && rs.daily != nil {
		args = append(args, rs.daily.Template)
	} else {
		for _, r := range rs.rules {
			args = append(args, r.Template)
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, arg := range args {
		if strings.TrimSpace(arg) == "" {
			continue
		}
		cands, err := ops.TemplateCandidates(arg, pctx)
		if err != nil {
			continue
		}
		for _, p := range cands {
			if _, ok := byPath[p]; ok && !seen[p] {
				seen[p] = true
				out = append(out, p)
				break // the first existing candidate is the one the planner takes
			}
		}
	}
	return out
}

// loadInsertTemplates reads the template of every template.insert of a
// group (before planning: planning runs under the room lock). A missing
// template stays nil and the planner answers not_found. The caller names
// the template here, so the templateGuard has no say: it is read, or not,
// under the caller's own rights.
func (rs *runState) loadInsertTemplates(ctx context.Context, group []checkedOp, base ops.Ctx) {
	for _, c := range group {
		if c.call.Op != "template.insert" {
			continue
		}
		var a struct {
			Template string `json:"template"`
		}
		_ = json.Unmarshal(c.call.Args, &a)
		cands, err := ops.TemplateCandidates(a.Template, base)
		if err != nil {
			continue
		}
		for _, p := range cands {
			n, err := rs.s.notes.GetByPath(ctx, rs.vaultID, p)
			if err != nil {
				continue
			}
			front, err := rs.s.noteFront(ctx, rs.vaultID, n)
			if err != nil {
				break
			}
			text, _, _, err := rs.s.readText(ctx, rs.vaultID, n.ID)
			if err != nil {
				break
			}
			if rs.tplNotes == nil {
				rs.tplNotes = map[int]*ops.TemplateNote{}
			}
			rs.tplNotes[c.idx] = &ops.TemplateNote{Path: n.Path, Text: text, Kind: opKind(n.Path, front), Meta: jsonMeta(front)}
			break
		}
	}
}
