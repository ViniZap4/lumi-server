package notes

// issue.relocate and issue.adopt {relocate} through the executor
// (docs/SPEC-PROJECTS-V2.md §7, §7.1). The planners are pure over rows, so
// the executor does what they cannot: it resolves the adopted note, and
// for a move it finds the notes whose links `note.move` must rewrite
// (planned in the same changeset, inside the planner's 500-note bound).
//
// A pre-pass plans the request over the index rows alone (no note text) to
// learn which notes would move; their file names never change, so a note
// links to a moved one only if some link names its stem. One scan of the
// book's files for those stems picks the candidates, whose text the real
// plan is then handed.

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"sync"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// resolveAdoptPath maps issue.adopt's `note` argument (a path with or
// without .md, or a wikilink target) to a note path of the book ("" when
// it names none).
func resolveAdoptPath(v *issueView, arg string) string {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return ""
	}
	name := strings.TrimSuffix(strings.TrimPrefix(arg, "[["), "]]")
	if i := strings.IndexAny(name, "|#"); i >= 0 {
		name = name[:i]
	}
	name = strings.TrimSpace(name)
	for _, c := range []string{name, name + domain.NoteExtMarkdown} {
		if _, ok := v.ByPath[c]; ok && strings.HasSuffix(c, domain.NoteExtMarkdown) {
			return c
		}
	}
	if !strings.Contains(name, "/") || strings.Contains(arg, "[[") {
		if p, _, ok := ops.NewLinkIndex(v.Paths).Resolve("", name, nil); ok {
			if _, in := v.ByPath[p]; in && strings.HasSuffix(p, domain.NoteExtMarkdown) {
				return p
			}
		}
	}
	return ""
}

// movesLinks reports the calls whose plan moves notes.
func movesLinks(c checkedOp) bool {
	return c.call.Op == "issue.relocate" || (c.call.Op == "issue.adopt" && adoptRelocates(c.call.Args))
}

// relocateNeeds is the pre-pass: the notes whose text the real plan needs
// (the notes that move and those linking to them).
func (rs *runState) relocateNeeds(ctx context.Context, c checkedOp) ([]string, *OpError) {
	s := rs.s
	v, err := s.issueView(ctx, rs.vaultID)
	if err != nil {
		return nil, newOpError(codeInternal, nil)
	}
	rows := v.copyNotes()
	if c.call.Op == "issue.adopt" {
		var a struct {
			Note string `json:"note"`
		}
		_ = json.Unmarshal(c.call.Args, &a)
		if p := resolveAdoptPath(v, a.Note); p != "" {
			if _, ok := rows[p]; !ok {
				rows[p] = ops.NoteIn{Kind: "markdown"}
			}
		}
	}
	pctx := rs.planCtx()
	rs.freshProjects(ctx, &pctx)
	args := c.call.Args
	if c.call.Op == "issue.relocate" {
		// the pre-pass needs the moves, which a dry run reports without steps
		var m map[string]any
		_ = json.Unmarshal(args, &m)
		m["dry_run"] = false
		args, _ = json.Marshal(m)
	}
	out, oe := runMultiPlanner(c.call.Op, ops.MultiIn{Notes: rows, Paths: v.Paths}, args, pctx)
	if oe != nil {
		v.Release()
		return nil, fromPlanError(oe)
	}
	stems := map[string]bool{}
	var need []string
	for _, st := range out.Steps {
		if st.MoveTo == "" {
			continue
		}
		need = append(need, st.Note)
		stems[foldLink(stemOf(st.Note))] = true
	}
	if len(stems) == 0 {
		v.Release()
		return need, nil
	}
	files := make([]domain.Note, 0, len(v.ByPath))
	for p, n := range v.ByPath {
		low := strings.ToLower(p)
		if strings.HasSuffix(low, domain.NoteExtMarkdown) || domain.IsCanvasPath(p) {
			files = append(files, n)
		}
	}
	v.Release()

	cands, err := rs.scanLinkers(ctx, files, stems, need)
	if err != nil {
		return nil, newOpError(codeInternal, nil)
	}
	need = append(need, cands...)
	if len(need) > maxProjectsRead {
		return nil, newOpError(ops.ErrInvalidArgs, map[string]any{"reason": fmt.Sprintf("the move would rewrite links in more than %d notes", maxProjectsRead)})
	}
	return need, nil
}

// scanLinkers returns the notes (outside skip) whose file holds a link
// naming one of the stems. Files are read concurrently, bytes only.
func (rs *runState) scanLinkers(ctx context.Context, files []domain.Note, stems map[string]bool, skip []string) ([]string, error) {
	vault, err := rs.s.vaults.GetByID(ctx, rs.vaultID)
	if err != nil {
		return nil, err
	}
	skipSet := map[string]bool{}
	for _, p := range skip {
		skipSet[p] = true
	}
	var mu sync.Mutex
	var out []string
	jobs := make(chan domain.Note)
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range jobs {
				raw, err := rs.s.fs.ReadNoteRaw(vault.Slug, n.Path)
				if err != nil {
					continue
				}
				if mentionsLink(raw, n.Path, stems) {
					mu.Lock()
					out = append(out, n.Path)
					mu.Unlock()
				}
			}
		}()
	}
	for _, n := range files {
		if skipSet[n.Path] {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		jobs <- n
	}
	close(jobs)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// mentionsLink reports whether a file holds a link (markdown, wikilink,
// embed; canvas file node) whose target contains one of the folded stems.
func mentionsLink(raw []byte, p string, stems map[string]bool) bool {
	s := string(raw)
	hit := func(target string) bool {
		f := foldLink(target)
		for st := range stems {
			if st != "" && strings.Contains(f, st) {
				return true
			}
		}
		return false
	}
	if domain.IsCanvasPath(p) {
		return hit(s)
	}
	scan := func(open, closer string) bool {
		for rest := s; ; {
			i := strings.Index(rest, open)
			if i < 0 {
				return false
			}
			rest = rest[i+len(open):]
			j := strings.Index(rest, closer)
			if j < 0 {
				return false
			}
			t := rest[:j]
			if len(t) > 400 {
				t = t[:400]
			}
			if hit(path.Base(strings.ReplaceAll(t, "\\", "/"))) || hit(t) {
				return true
			}
			rest = rest[j:]
		}
	}
	return scan("[[", "]]") || scan("](", ")")
}

// overviewTitle is the title (and file stem) of the overview project note.
const overviewTitle = "Visão geral"

// EnsureOverview creates the overview project (`<projects folder>/Visão
// geral.md`, `scope: all`) when the book has none (docs/SPEC-PROJECTS-V2.md
// §3.2; calendar.OverviewEnsurer, called when the overview is enabled in
// the book settings). An existing overview, or an ordinary note already
// at that path, is left alone. It goes through the executor so the note
// is born like any project (changeset, index, feed).
func (s *Service) EnsureOverview(ctx context.Context, vaultID, userID uuid.UUID) error {
	if s.ops == nil {
		return nil
	}
	v, err := s.issueView(ctx, vaultID)
	if err != nil {
		return err
	}
	for _, n := range v.Notes {
		if k, _ := n.Meta["lumi"].(string); k == "project" && n.Meta["scope"] == "all" {
			v.Release()
			return nil
		}
	}
	folder := projectsFolderOf(s.settingsFor(ctx, vaultID))
	_, taken := v.ByPath[folder+"/"+overviewTitle+domain.NoteExtMarkdown]
	v.Release()
	if taken {
		return nil
	}
	req := OpsRequest{Ops: []OpCall{
		{Op: "project.create", Args: mustJSON(map[string]any{"title": overviewTitle})},
		{Op: "project.set", Args: mustJSON(map[string]any{"project": overviewTitle, "field": "scope", "value": "all"})},
	}}
	st, resp := s.ExecOps(ctx, vaultID, OpsCaller{UserID: userID, Origin: "op:settings"}, req, map[string]string{})
	if st != 200 {
		code := "?"
		if resp.Error != nil {
			code = resp.Error.Code
		}
		return fmt.Errorf("overview note: %d %s", st, code)
	}
	return nil
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}
