package notes

// Book-wide link ops (docs/SPEC-OPS.md §7.8): links.convert and note.move.
// Their planners read the book: every file path (notes and attachments)
// for resolution, note titles for labels, and the texts of the notes they
// may rewrite. Texts come from each note's CRDT (the authority); to keep a
// big book cheap, only candidate notes are loaded: those whose file on
// disk can hold a link the op touches. The others are handed over with an
// empty text (they keep their path and title).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// maxLinkNotes bounds how many note texts one book-wide link op loads.
const maxLinkNotes = 5000

// linkOps are the multi-note ops whose input is the whole book.
var linkOps = map[string]bool{"links.convert": true, "note.move": true}

// AttachmentLister lists a book's attachment paths (files.Service.List).
type AttachmentLister func(ctx context.Context, vaultID uuid.UUID) ([]string, error)

// SetAttachmentLister wires the attachment listing link ops resolve
// against (`![[foto.png]]`, `[pdf](docs/a.pdf)`). nil: notes only.
func (s *Service) SetAttachmentLister(fn AttachmentLister) { s.attachments = fn }

// noteRefPath maps an args path to a note path of the book: as written,
// else with ".md" appended.
func noteRefPath(p string, byPath map[string]domain.Note) string {
	p = strings.TrimSpace(p)
	if _, ok := byPath[p]; ok || p == "" {
		return p
	}
	if path.Ext(p) == "" {
		if _, ok := byPath[p+domain.NoteExtMarkdown]; ok {
			return p + domain.NoteExtMarkdown
		}
	}
	return p
}

// foldLink is the comparison form for candidate filtering: NFD,
// lowercase, percent-escapes decoded.
func foldLink(s string) string {
	if strings.Contains(s, "%") {
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			if s[i] == '%' && i+2 < len(s) && isHexByte(s[i+1]) && isHexByte(s[i+2]) {
				b.WriteByte(hexVal(s[i+1])<<4 | hexVal(s[i+2]))
				i += 2
				continue
			}
			b.WriteByte(s[i])
		}
		s = s + "\n" + b.String()
	}
	return strings.ToLower(ops.NFDKey(s))
}

func isHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func hexVal(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

func stemOf(p string) string {
	b := path.Base(p)
	return strings.TrimSuffix(strings.TrimSuffix(b, domain.NoteExtMarkdown), domain.NoteExtCanvas)
}

// linkInput builds the planner input of a link op. args may be rewritten
// (a note path given without ".md"). epochs holds the crdt_epoch of every
// note whose text was loaded.
func (rs *runState) linkInput(ctx context.Context, c checkedOp, all []domain.Note, byPath map[string]domain.Note) (ops.MultiIn, json.RawMessage, map[string]string, *OpError) {
	s := rs.s
	var a map[string]any
	_ = json.Unmarshal(c.call.Args, &a)
	str := func(k string) string { v, _ := a[k].(string); return v }
	args := c.call.Args

	in := ops.MultiIn{Notes: map[string]ops.NoteIn{}}
	for _, n := range all {
		in.Paths = append(in.Paths, n.Path)
	}
	if s.attachments != nil {
		files, err := s.attachments(ctx, rs.vaultID)
		if err != nil {
			return in, nil, nil, newOpError(codeInternal, nil)
		}
		in.Paths = append(in.Paths, files...)
	}

	// Which notes need their text.
	want := map[string]bool{}
	var needles []string // folded substrings a candidate's file holds
	scanAll := false
	refPart := c.call.Op == "links.convert" && str("part") == "frontmatter"
	if d, _ := a["dry_run"].(bool); d && !rs.req.DryRun {
		// an op-level dry_run alone would still write: the request's
		// dry_run is the one that writes nothing
		return in, nil, nil, newOpError(ops.ErrInvalidArgs, map[string]any{"reason": "dry_run is set on the request"})
	}
	if c.call.Op == "links.convert" && rs.req.DryRun {
		// the request-level dry_run reaches the planner: a frontmatter
		// conversion then lists every planned rewrite (result.changes)
		a["dry_run"] = true
		args, _ = json.Marshal(a)
	}
	switch c.call.Op {
	case "links.convert":
		if refPart {
			// frontmatter references resolve kind-scoped: every note's
			// `lumi:` kind is read; the notes holding a reference key load
			scanAll = true
			if str("scope") == "note" {
				p := noteRefPath(str("note"), byPath)
				if p != str("note") {
					a["note"] = p
					args, _ = json.Marshal(a)
				}
				want[p] = true
			}
		} else if str("scope") == "note" {
			p := noteRefPath(str("note"), byPath)
			if p != str("note") {
				a["note"] = p
				args, _ = json.Marshal(a)
			}
			want[p] = true
		} else {
			scanAll = true
			if str("to") == ops.LinkStyleWiki {
				needles = []string{"]("}
			} else {
				needles = []string{"[["}
			}
		}
	case "note.move":
		from := noteRefPath(str("path"), byPath)
		if from != str("path") {
			a["path"] = from
			args, _ = json.Marshal(a)
		}
		want[from] = true
		to := strings.TrimSpace(str("to"))
		if strings.HasSuffix(to, "/") {
			to += path.Base(from)
		}
		scanAll = true
		needles = []string{foldLink(stemOf(from)), foldLink(stemOf(to))}
	}

	v, err := s.vaults.GetByID(ctx, rs.vaultID)
	if err != nil {
		return in, nil, nil, newOpError(codeInternal, nil)
	}
	// fronts: the frontmatter of every scanned markdown note, for the
	// kind-scoped reference indexes and the reference keys themselves
	// (SPEC-PROJECTS-V2 §3.4, SPEC-OPS §7.8)
	fronts := map[string]map[string]any{}
	for _, n := range all {
		md := strings.HasSuffix(strings.ToLower(n.Path), domain.NoteExtMarkdown)
		canvas := domain.IsCanvasPath(n.Path)
		if !scanAll || (!md && !(canvas && c.call.Op == "note.move")) {
			continue
		}
		front, body, err := s.fs.ReadNote(v.Slug, n.Path)
		if err != nil {
			continue // no file yet: nothing to rewrite
		}
		if md && len(front) > 0 {
			fronts[n.Path] = jsonMeta(front)
			if hasRefKey(fronts[n.Path], needles, refPart) {
				want[n.Path] = true
			}
		}
		if want[n.Path] || refPart {
			continue
		}
		f := foldLink(string(body))
		for _, nd := range needles {
			if nd != "" && strings.Contains(f, nd) {
				want[n.Path] = true
				break
			}
		}
	}
	if len(want) > maxLinkNotes {
		return in, nil, nil, newOpError(ops.ErrInvalidArgs, map[string]any{"reason": fmt.Sprintf("the op would rewrite more than %d notes", maxLinkNotes)})
	}

	epochs := map[string]string{}
	keys := make([]string, 0, len(want))
	for p := range want {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	for _, p := range keys {
		n, ok := byPath[p]
		if !ok {
			continue // the planner answers not_found
		}
		text, _, cur, err := s.readText(ctx, rs.vaultID, n.ID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				continue
			}
			return in, nil, nil, newOpError(codeInternal, nil)
		}
		meta := withTitle(fronts[p], n)
		if _, ok := fronts[p]; !ok && c.call.Op == "note.move" && p == noteRefPath(str("path"), byPath) {
			// the moved note's own frontmatter: its references, and in a
			// model-2 book its old name recorded in `aliases`
			if front, ferr := s.noteFront(ctx, rs.vaultID, n); ferr == nil && len(front) > 0 {
				meta = withTitle(jsonMeta(front), n)
			}
		}
		in.Notes[p] = ops.NoteIn{Text: text, Meta: meta}
		epochs[p] = cur.CRDTEpoch
	}
	// Every other markdown note: its title, for labels.
	for _, n := range all {
		if _, ok := in.Notes[n.Path]; ok || !strings.HasSuffix(strings.ToLower(n.Path), domain.NoteExtMarkdown) {
			continue
		}
		meta := titleMeta(n)
		if k, ok := fronts[n.Path]["lumi"]; ok {
			// the kind-scoped reference indexes need every note's kind
			if meta == nil {
				meta = map[string]any{}
			}
			meta["lumi"] = k
		}
		in.Notes[n.Path] = ops.NoteIn{Meta: meta}
	}
	return in, args, epochs, nil
}

// frontRefKeys are the frontmatter reference keys (spec refpaths.go).
var frontRefKeys = []string{"projects", "parent", "cycle", "release", "epic", "milestone"}

// hasRefKey: front holds a reference key, and (unless anyRef) one of its
// values folds to a string holding a needle.
func hasRefKey(front map[string]any, needles []string, anyRef bool) bool {
	for _, k := range frontRefKeys {
		v, ok := front[k]
		if !ok {
			continue
		}
		if anyRef {
			return true
		}
		var vals []string
		switch x := v.(type) {
		case string:
			vals = []string{x}
		case []any:
			for _, e := range x {
				if s, ok := e.(string); ok {
					vals = append(vals, s)
				}
			}
		}
		for _, s := range vals {
			f := foldLink(s)
			for _, nd := range needles {
				if nd != "" && strings.Contains(f, nd) {
					return true
				}
			}
		}
	}
	return false
}

// withTitle is front plus the note row's title when front names none.
func withTitle(front map[string]any, n domain.Note) map[string]any {
	if front == nil {
		return titleMeta(n)
	}
	out := make(map[string]any, len(front)+1)
	for k, v := range front {
		out[k] = v
	}
	if _, ok := out["title"]; !ok && strings.TrimSpace(n.Title) != "" {
		out["title"] = n.Title
	}
	return out
}

func titleMeta(n domain.Note) map[string]any {
	if strings.TrimSpace(n.Title) == "" {
		return nil
	}
	return map[string]any{"title": n.Title}
}

// applyMoveStep runs a note.move step: the file moves (the ordinary
// rename path: feed, federation, audit note.move), then the note's own
// link rewrites apply. A failed rewrite moves the file back.
func (rs *runState) applyMoveStep(ctx context.Context, st ops.Step, byPath map[string]domain.Note, running map[string]string) (csEntry, error) {
	s := rs.s
	n, ok := byPath[st.Note]
	if !ok {
		return csEntry{}, newOpError(ops.ErrNotFound, nil)
	}
	base := running[st.Note]
	if cur, _, _, err := s.readText(ctx, rs.vaultID, n.ID); err != nil {
		return csEntry{}, err
	} else if cur != base {
		return csEntry{}, errStepBase
	}
	to := st.MoveTo
	moved, err := s.Update(ctx, rs.vaultID, n.ID, UpdateInput{Path: &to, Actor: rs.caller.UserID, IP: rs.caller.IP, UA: rs.caller.UA})
	if err != nil {
		return csEntry{}, err
	}
	delete(byPath, st.Note)
	byPath[moved.Path] = moved
	if len(st.Edits) > 0 {
		inner := st
		inner.Note, inner.MoveTo = moved.Path, ""
		running[moved.Path] = base
		entry, err := rs.applyStep(ctx, inner, byPath, running)
		if err != nil {
			back := st.Note
			if _, berr := s.Update(ctx, rs.vaultID, n.ID, UpdateInput{Path: &back, Actor: rs.caller.UserID, IP: rs.caller.IP, UA: rs.caller.UA}); berr == nil {
				delete(byPath, moved.Path)
				byPath[st.Note] = n
			}
			return csEntry{}, err
		}
		entry.MovedFrom = st.Note
		return entry, nil
	}
	entry := csEntry{NoteID: n.ID, Path: moved.Path, MovedFrom: st.Note, Epoch: moved.CRDTEpoch, Batches: [][]csEdit{}}
	if st.Meta != nil {
		// a frontmatter-only move (aliases of a moved project, cycle or
		// release): the patch rides with the move, and an empty batch makes
		// the revert take the frontmatter path
		if err := s.applyMetaPatch(ctx, rs.vaultID, n.ID, st.Meta, rs.caller); err != nil {
			back := st.Note
			if _, berr := s.Update(ctx, rs.vaultID, n.ID, UpdateInput{Path: &back, Actor: rs.caller.UserID, IP: rs.caller.IP, UA: rs.caller.UA}); berr == nil {
				delete(byPath, moved.Path)
				byPath[st.Note] = n
			}
			return csEntry{}, err
		}
		entry.MetaInverse = st.MetaInverse
		entry.Batches = [][]csEdit{{}}
	}
	return entry, nil
}
