package notes

// Templates that come from configuration under restricted folders
// (docs/SPEC-ENTERPRISE.md §8.5). A caller who sees a restricted folder
// may name a template in it: that is their own act. A template the book
// chose for them (the daily setting, a folder rule, a project's rules) is
// not: its text would land in a note other people read. So a configured
// template under a restriction that does not also cover the new note
// counts as not found, for every caller alike, and the note is created
// without it.

import (
	"context"
	"encoding/json"
	"path"
	"strings"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// skippedTemplate replaces a project rule's refused template: the planner
// reports it as `template_missing:template-skipped`, never the path.
const skippedTemplate = "template-skipped"

// templateGuard decides the configured template of one creating op.
type templateGuard struct {
	op    string
	rules []*folders.Rule
	args  struct {
		Path     string `json:"path"`
		Template string `json:"template"`
		Kind     string `json:"kind"`
		Rules    *bool  `json:"rules"`
	}
}

// newTemplateGuard returns nil when nothing configured can be refused: the
// op makes no note, the caller named the template, or the book has no
// restricted folder.
func (rs *runState) newTemplateGuard(ctx context.Context, op string, raw json.RawMessage) (*templateGuard, error) {
	if !templateOps[op] || op == "template.list" {
		return nil, nil
	}
	g := &templateGuard{op: op}
	_ = json.Unmarshal(raw, &g.args)
	if g.args.Template != "" {
		return nil, nil
	}
	if v := folders.ForVault(ctx, rs.vaultID); v != nil {
		g.rules = v.Rules()
	} else if rs.s.folders.Rules != nil {
		var err error
		if g.rules, err = rs.s.folders.Rules(ctx, rs.vaultID); err != nil {
			return nil, err
		}
	}
	if len(g.rules) == 0 {
		return nil, nil
	}
	return g, nil
}

// refused reports that the template at p is restricted and the note at
// dest is not restricted in the same way.
func (g *templateGuard) refused(p, dest string) bool {
	return len(folders.Left(g.rules, p, dest)) > 0
}

// withoutTemplates is pctx with no configured template: planning it says
// where the note goes, whatever the templates are.
func withoutTemplates(pctx ops.Ctx) ops.Ctx {
	if pctx.Daily != nil {
		d := *pctx.Daily
		d.Template = ""
		pctx.Daily = &d
	}
	for i := range pctx.Rules {
		pctx = withoutRuleTemplate(pctx, i)
	}
	return pctx
}

// withoutRuleTemplate drops the template of rule i; a canvas template also
// said the kind.
func withoutRuleTemplate(pctx ops.Ctx, i int) ops.Ctx {
	rules := append([]ops.FolderRule(nil), pctx.Rules...)
	if rules[i].Kind == "" && isCanvasTemplate(rules[i].Template) {
		rules[i].Kind = "canvas"
	}
	rules[i].Template = ""
	pctx.Rules = rules
	return pctx
}

func isCanvasTemplate(p string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(p)), domain.NoteExtCanvas)
}

// configured is the template the settings have for the note at dest ("" =
// none), the pctx without it, and whether the planner uses it.
func (g *templateGuard) configured(pctx ops.Ctx, dest string) (arg string, without ops.Ctx, used bool) {
	if g.op == "daily.open" {
		if pctx.Daily == nil {
			return "", pctx, false
		}
		return pctx.Daily.Template, withoutTemplates(pctx), true
	}
	tf := ""
	if pctx.Templates != nil {
		tf = strings.Trim(strings.TrimSpace(pctx.Templates.Folder), "/")
	}
	if tf == "" {
		tf = domain.DefaultTemplatesFolder
	}
	dir := path.Dir(dest)
	if dir == "." {
		dir = ""
	}
	i := ops.MatchRule(pctx.Rules, dir, tf)
	if i < 0 {
		return "", pctx, false
	}
	r := pctx.Rules[i]
	canvas := r.Kind == "canvas" || r.Kind == "" && isCanvasTemplate(r.Template)
	switch {
	case g.op == "note.create":
		p := strings.TrimSpace(g.args.Path)
		used = g.args.Kind == "" && (g.args.Rules == nil || *g.args.Rules) &&
			!(canvas && strings.HasSuffix(p, domain.NoteExtMarkdown)) && (canvas || !isCanvasTemplate(p))
	case g.op == "issue.create" || pctx.Projects != nil && pctx.Projects.Model == 2:
		// An issue asks for the template of every rule of kind note, a
		// canvas too, and then refuses it by name.
		used = r.Kind == "" || r.Kind == "note"
	default: // a promoted item is a markdown note
		used = !canvas && r.Kind != "board"
	}
	return r.Template, withoutRuleTemplate(pctx, i), used
}

// decide picks the template of the note at dest: the context to plan with,
// the template note to read ("" = none) and whether a configured template
// was left out. taken are the notes the planner already holds.
func (g *templateGuard) decide(pctx ops.Ctx, dest string, byPath map[string]domain.Note, taken map[string]ops.NoteIn) (ops.Ctx, string, bool) {
	arg, without, used := g.configured(pctx, dest)
	if strings.TrimSpace(arg) == "" {
		return pctx, "", false
	}
	cands, err := ops.TemplateCandidates(arg, pctx)
	if err != nil {
		return pctx, "", false // the planner refuses the setting itself
	}
	refused := false
	for _, p := range cands {
		if g.refused(p, dest) {
			refused = true
			if _, ok := taken[p]; ok {
				return without, "", used // the planner would find it there
			}
			continue
		}
		if _, ok := byPath[p]; ok && used {
			return pctx, p, false
		}
	}
	if refused {
		// Not used, it is dropped all the same: were that ever wrong, the
		// planner would still not see it.
		return without, "", used
	}
	return pctx, "", false
}

// projectRules returns notes with every project rule template that is
// refused for dest replaced (a copy; notes itself when there is none). The
// index holds only notes of the project kinds, so nothing else is reachable.
func (g *templateGuard) projectRules(pctx ops.Ctx, dest string, notes map[string]ops.NoteIn) map[string]ops.NoteIn {
	out, copied := notes, false
	for p, n := range notes {
		if k, _ := n.Meta["lumi"].(string); k != "project" {
			continue
		}
		rules, _ := n.Meta["rules"].(map[string]any)
		arg, _ := rules["template"].(string)
		if strings.TrimSpace(arg) == "" {
			continue
		}
		cands, err := ops.TemplateCandidates(arg, pctx)
		if err != nil {
			continue
		}
		hit := false
		for _, c := range cands {
			hit = hit || g.refused(c, dest)
		}
		if !hit {
			continue
		}
		if !copied {
			out, copied = make(map[string]ops.NoteIn, len(notes)), true
			for k, v := range notes {
				out[k] = v
			}
		}
		n.Meta = withKey(n.Meta, "rules", withKey(rules, "template", skippedTemplate))
		out[p] = n
	}
	return out
}

func withKey(m map[string]any, key string, v any) map[string]any {
	out := make(map[string]any, len(m)+1)
	for k, x := range m {
		out[k] = x
	}
	out[key] = v
	return out
}

// createdPath is the path of the note a plan creates ("" = none).
func createdPath(out *ops.MultiOutput) string {
	for _, st := range out.Steps {
		if st.Create {
			return st.Note
		}
	}
	return ""
}
