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
	"reflect"
	"slices"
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

// textHolder is the hub's lock on a note's text (*wsync.Hub).
type textHolder interface {
	HoldText(ctx context.Context, vaultID uuid.UUID, noteID string, fn func(text string) error) error
}

var errLeftInFolder = errors.New("the note was changed where the op moved it")

// moveBack undoes the move of a step whose other half failed with cause, and
// returns the step's error. It is the server's own move: who may put a note
// into a restricted folder may not always take one out, and the note would
// stay there after a failed op. An id it got on the way in stays (the old one
// is retired).
//
// Only the note as the step knows it goes back. What someone wrote into it
// meanwhile was written in the folder, and would be open outside it: then the
// note stays where it is. front is its frontmatter from before the move.
//
// When it cannot go back, whatever the reason, the answer is stale_address:
// the note is no longer where the op names it.
//
// Two gaps are left. The lock holds the text only: a change of frontmatter, or
// a move by someone else, between the check and the move is not seen. And a
// note that goes back into a restricted folder gets another id, which cannot
// be done under the lock: text written between the check and the move goes
// into that folder with it.
func (rs *runState) moveBack(ctx context.Context, moved domain.Note, st ops.Step, base string, front map[string]any, byPath map[string]domain.Note, cause error) error {
	s, sys := rs.s, systemCtx(ctx)
	mine := func(text string) error {
		if after, err := ops.ApplyWire(base, st.Edits); text != base && (err != nil || text != after) {
			return errLeftInFolder
		}
		n, err := s.notes.Get(sys, rs.vaultID, moved.ID)
		if err != nil {
			return err
		}
		if n.Path != moved.Path || n.CRDTEpoch != moved.CRDTEpoch || !sameFront(front, s.frontOf(sys, rs.vaultID, n), st.Meta) {
			return errLeftInFolder
		}
		return nil
	}
	var back domain.Note
	move := func(keepID bool) (err error) {
		to := st.Note
		back, err = s.Update(sys, rs.vaultID, moved.ID, UpdateInput{Path: &to, Actor: rs.caller.UserID, IP: rs.caller.IP, UA: rs.caller.UA, keepID: keepID})
		return err
	}
	h, ok := s.docs.(textHolder)
	var err error
	if !ok {
		err = errors.New("no lock on the note's text")
	} else if s.movesIntoRule(sys, rs.vaultID, moved.Path, st.Note) {
		// Back into a folder it came from: another id again, which ends the
		// room and so cannot be done under its lock.
		if err = h.HoldText(ctx, rs.vaultID, moved.ID, mine); err == nil {
			err = move(false)
		}
	} else {
		err = h.HoldText(ctx, rs.vaultID, moved.ID, func(text string) error {
			if err := mine(text); err != nil {
				return err
			}
			return move(true)
		})
	}
	if err != nil {
		// Without the errors' own words: they can hold a hidden path.
		s.log.Warn().Str("vault_id", rs.vaultID.String()).Str("note_id", moved.ID).
			Bool("changed_meanwhile", errors.Is(err, errLeftInFolder)).
			AnErr("cause", innermost(cause)).Err(innermost(err)).
			Msg("notes: a failed op could not put the note it moved back")
		return newOpError(ops.ErrStaleAddress, nil)
	}
	delete(byPath, moved.Path)
	byPath[st.Note] = back
	return cause
}

// innermost is the error that err wraps last, without the words around it.
func innermost(err error) error {
	for {
		next := errors.Unwrap(err)
		if next == nil {
			return err
		}
		err = next
	}
}

// frontOf reads a note's frontmatter; nil when it has none or cannot be read.
func (s *Service) frontOf(ctx context.Context, vaultID uuid.UUID, n domain.Note) map[string]any {
	v, err := s.vaults.GetByID(ctx, vaultID)
	if err != nil {
		return nil
	}
	front, _, err := s.fs.ReadNote(v.Slug, n.Path)
	if err != nil {
		return nil
	}
	return front
}

// sameFront reports that now is before, but for what the server itself writes
// and what the step's own patch may have written.
func sameFront(before, now map[string]any, patch *ops.MetaPatch) bool {
	keys := map[string]bool{}
	for k := range before {
		keys[k] = true
	}
	for k := range now {
		keys[k] = true
	}
	delete(keys, "id")
	delete(keys, "updated_at")
	for k := range keys {
		was, had := before[k]
		is, has := now[k]
		if had == has && reflect.DeepEqual(jsonValue(was), jsonValue(is)) {
			continue
		}
		if patch != nil {
			if to, ok := patch.Set[k]; ok && has && reflect.DeepEqual(jsonValue(to), jsonValue(is)) {
				continue
			}
			if !has && slices.Contains(patch.Unset, k) {
				continue
			}
		}
		return false
	}
	return true
}

// jsonValue makes values from YAML and from a plan comparable.
func jsonValue(v any) string {
	b, err := json.Marshal(yamlToJSON(v))
	if err != nil {
		return fmt.Sprintf("%#v", v)
	}
	return string(b)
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
	front := s.frontOf(ctx, rs.vaultID, n)
	to := st.MoveTo
	moved, err := s.Update(ctx, rs.vaultID, n.ID, UpdateInput{Path: &to, Actor: rs.caller.UserID, IP: rs.caller.IP, UA: rs.caller.UA})
	if err != nil {
		return csEntry{}, err
	}
	// From here on moved.ID: a move into a restricted folder gave the note
	// another id (docs/SPEC-ENTERPRISE.md §8.7), and n.ID names nothing.
	delete(byPath, st.Note)
	byPath[moved.Path] = moved
	if len(st.Edits) > 0 {
		inner := st
		inner.Note, inner.MoveTo = moved.Path, ""
		running[moved.Path] = base
		entry, err := rs.applyStep(ctx, inner, byPath, running)
		if err != nil {
			return csEntry{}, rs.moveBack(ctx, moved, st, base, front, byPath, err)
		}
		entry.MovedFrom = st.Note
		return entry, nil
	}
	entry := csEntry{NoteID: moved.ID, Path: moved.Path, MovedFrom: st.Note, Epoch: moved.CRDTEpoch, Batches: [][]csEdit{}}
	if st.Meta != nil {
		// a frontmatter-only move (aliases of a moved project, cycle or
		// release): the patch rides with the move, and an empty batch makes
		// the revert take the frontmatter path
		if err := s.applyMetaPatch(ctx, rs.vaultID, moved.ID, st.Meta, rs.caller); err != nil {
			return csEntry{}, rs.moveBack(ctx, moved, st, base, front, byPath, err)
		}
		entry.MetaInverse = st.MetaInverse
		entry.Batches = [][]csEdit{{}}
	}
	return entry, nil
}
