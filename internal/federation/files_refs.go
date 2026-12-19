package federation

import (
	"regexp"
	"sort"
	"strings"

	"github.com/ViniZap4/lumi-server/internal/files"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// Attachment references and the eligible set E(L) of a link
// (docs/SPEC-ENTERPRISE.md §14.8.1). Home keeps each note's raw link
// targets (note_attachment_refs) and resolves them against the book's
// current paths each time it computes E(L), so a file that appears later
// resolves without a note edit. spec/vectors/fedfiles refs.json and
// eligibility.json pin both halves.

// Reference kinds (note_attachment_refs.kind).
const (
	refWikilink    = "wikilink"
	refMarkdown    = "markdown"
	refFrontmatter = "frontmatter"
)

// maxRefsPerNote bounds what one note contributes to the index.
const maxRefsPerNote = 2000

// maxRefTargetBytes bounds one stored raw target.
const maxRefTargetBytes = 4096

// RawRef is one raw link target of a note.
type RawRef struct {
	Target string
	Kind   string
}

// NoteRef is one row of note_attachment_refs.
type NoteRef struct {
	NoteID     string
	Target     string
	Kind       string
	BaseFolder string
}

var (
	reWikiWhole = regexp.MustCompile(`^!?\[\[(.*)\]\]$`)
	reURLScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
)

// extractRefs lists a note's raw link targets (§14.8.1 rule 4):
//
//   - body: every wikilink and embed, and every markdown link and image
//     (fenced code and code spans hold none: ops.ScanLinks);
//   - frontmatter: each string value and each string item of a list,
//     trimmed: `[[t]]`/`![[t]]` as a wikilink, a whole `[x](d)`/`![x](d)`
//     as a markdown link, any other value without a scheme as a wikilink
//     target. Nested maps, numbers and booleans never count.
//
// Targets are kept raw; resolution happens against the book's paths.
func extractRefs(body string, front map[string]any) []RawRef {
	seen := map[RawRef]bool{}
	var out []RawRef
	add := func(r RawRef) {
		if r.Target == "" || len(r.Target) > maxRefTargetBytes || seen[r] || len(out) >= maxRefsPerNote {
			return
		}
		seen[r] = true
		out = append(out, r)
	}
	for _, l := range ops.ScanLinks(body, 0) {
		if l.Wiki {
			add(RawRef{Target: l.Target, Kind: refWikilink})
		} else {
			add(RawRef{Target: l.Dest, Kind: refMarkdown})
		}
	}
	value := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if m := reWikiWhole.FindStringSubmatch(s); m != nil {
			add(RawRef{Target: m[1], Kind: refWikilink})
			return
		}
		if ls := ops.ScanLinks(s, 0); len(ls) == 1 && !ls[0].Wiki && ls[0].Start == 0 && ls[0].End == len(s) {
			add(RawRef{Target: ls[0].Dest, Kind: refMarkdown})
			return
		}
		if reURLScheme.MatchString(s) {
			return
		}
		add(RawRef{Target: s, Kind: refFrontmatter})
	}
	keys := make([]string, 0, len(front))
	for k := range front {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		switch v := front[k].(type) {
		case string:
			value(v)
		case []any:
			for _, it := range v {
				if s, ok := it.(string); ok {
					value(s)
				}
			}
		case []string:
			for _, s := range v {
				value(s)
			}
		}
	}
	return out
}

// isAttachment is rule 2 of §14.8.1: a valid path with an allow-listed
// extension (notes, SVG, hidden and dot paths never travel).
func isAttachment(p string) bool { return files.ValidatePath(p) == nil && files.Allowed(p) }

// refResolver resolves raw targets against a book's paths: wikilinks by
// the shared shortest-path rule with no extension guessing, markdown
// targets exactly, relative to the note's folder.
type refResolver struct {
	ix   *ops.LinkIndex
	atts map[string]bool
}

func newRefResolver(book []string, atts map[string]bool) *refResolver {
	return &refResolver{ix: ops.NewLinkIndex(book), atts: atts}
}

var noExts = []string{}

func (r *refResolver) resolve(notePath string, ref RawRef) (string, bool) {
	var p string
	var ok bool
	switch ref.Kind {
	case refMarkdown:
		p, ok = r.ix.ResolveMarkdown(notePath, ref.Target)
	default:
		p, _, ok = r.ix.Resolve(notePath, ref.Target, noExts)
	}
	if !ok || !r.atts[p] {
		return "", false
	}
	return p, true
}

// Reasons a file is not in E(L) (§14.8.1 precedence). reasonHiddenRefs
// is the server's split of `unreferenced`: every note that references the
// file is one the link does not carry. It is an access loss (removed at
// once), where a plain `unreferenced` file leaves lazily (§14.8.5).
const (
	reasonSealed     = "sealed"
	reasonPublish    = "publish"
	reasonProto      = "proto"
	reasonDisabled   = "disabled"
	reasonType       = "type"
	reasonNotCarried = "not_carried"
	reasonUnref      = "unreferenced"
	reasonHiddenRefs = "hidden_refs"
	reasonHeld       = "held"
)

// linkReason is rule 1 of §14.8.1, the link-wide reasons in precedence
// order; "" when the link carries files.
func linkReason(proto int, mode string, filesOn, sealed bool) string {
	switch {
	case sealed:
		return reasonSealed
	case mode == "publish":
		return reasonPublish
	case proto < filesMinProto:
		return reasonProto
	case !filesOn:
		return reasonDisabled
	}
	return ""
}

// eligNote is a live note of the book.
type eligNote struct {
	ID, Path string
}

// eligWorld is what the per-path rules of §14.8.1 read for one link.
type eligWorld struct {
	Files []FileMeta
	Notes []eligNote
	// Refs are the raw targets per note id.
	Refs map[string][]RawRef
	// Carries is carries(p) of the link (§14.3, §14.5).
	Carries func(path string) bool
	// NoteCarried says whether the link carries a note (not hidden on
	// it); nil means Carries(note.Path).
	NoteCarried func(n eligNote) bool
	// Extra are book paths that are neither notes nor listed files (the
	// vectors' non-allow-listed files): part of the resolver's universe.
	Extra []string
}

// eligResult is E(L): the eligible entries with the notes that reference
// each one, and one reason per excluded path.
type eligResult struct {
	Eligible map[string]FileMeta
	RefNotes map[string][]string
	Excluded map[string]string
}

// classifyFiles applies rules 2–4 of §14.8.1 (the link-wide rules are the
// caller's).
func classifyFiles(w eligWorld) eligResult {
	res := eligResult{Eligible: map[string]FileMeta{}, RefNotes: map[string][]string{}, Excluded: map[string]string{}}
	book := make([]string, 0, len(w.Notes)+len(w.Files)+len(w.Extra))
	atts := map[string]bool{}
	for _, n := range w.Notes {
		book = append(book, n.Path)
	}
	for _, f := range w.Files {
		book = append(book, f.Path)
		if isAttachment(f.Path) {
			atts[f.Path] = true
		}
	}
	book = append(book, w.Extra...)
	noteCarried := w.NoteCarried
	if noteCarried == nil {
		noteCarried = func(n eligNote) bool { return w.Carries(n.Path) }
	}
	rr := newRefResolver(book, atts)
	carried := map[string][]string{} // path → carried notes referencing it
	anyRef := map[string]bool{}      // path → referenced by some live note
	for _, n := range w.Notes {
		refs := w.Refs[n.ID]
		if len(refs) == 0 {
			continue
		}
		ok := noteCarried(n)
		seen := map[string]bool{}
		for _, ref := range refs {
			p, found := rr.resolve(n.Path, ref)
			if !found || seen[p] {
				continue
			}
			seen[p] = true
			anyRef[p] = true
			if ok {
				carried[p] = append(carried[p], n.ID)
			}
		}
	}
	for _, f := range w.Files {
		switch {
		case !atts[f.Path]:
			res.Excluded[f.Path] = reasonType
		case !w.Carries(f.Path):
			res.Excluded[f.Path] = reasonNotCarried
		case len(carried[f.Path]) == 0 && anyRef[f.Path]:
			res.Excluded[f.Path] = reasonHiddenRefs
		case len(carried[f.Path]) == 0:
			res.Excluded[f.Path] = reasonUnref
		default:
			res.Eligible[f.Path] = f
			res.RefNotes[f.Path] = carried[f.Path]
		}
	}
	return res
}
