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
	switch c.call.Op {
	case "links.convert":
		if str("scope") == "note" {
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
	for _, n := range all {
		md := strings.HasSuffix(strings.ToLower(n.Path), domain.NoteExtMarkdown)
		canvas := domain.IsCanvasPath(n.Path)
		if want[n.Path] || !scanAll || (!md && !(canvas && c.call.Op == "note.move")) {
			continue
		}
		_, body, err := s.fs.ReadNote(v.Slug, n.Path)
		if err != nil {
			continue // no file yet: nothing to rewrite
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
		meta := titleMeta(n)
		if c.call.Op == "note.move" && p == noteRefPath(str("path"), byPath) && rs.bs.ProjectsModel() == 2 {
			// a model-2 book: moving a project, cycle or release note records
			// its old name in `aliases`, so the planner reads its frontmatter
			if front, ferr := s.noteFront(ctx, rs.vaultID, n); ferr == nil && len(front) > 0 {
				meta = jsonMeta(front)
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
		in.Notes[n.Path] = ops.NoteIn{Meta: titleMeta(n)}
	}
	return in, args, epochs, nil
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
