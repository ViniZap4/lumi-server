// Package fedfiles is the reference for attachments in federation
// (docs/SPEC-ENTERPRISE.md §14.8, LUMI-348, wave E10): which files a
// link may carry, the references that make a file eligible, the relay
// protocol 4 file frames and the receiver's transfer rules. It is pure
// and stdlib only; spec/vectors/fedfiles holds the data it must agree
// with.
package fedfiles

import (
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// MinProto is the first relay protocol that carries file frames.
const MinProto = 4

// MaxPathBytes bounds a file path, on the wire and on disk.
const MaxPathBytes = 4096

// Allowlist is the attachment allowlist of SPEC.md "Files" (extension,
// lower case). Notes (.md, .canvas) are not on it.
var Allowlist = []string{
	".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif",
	".mp4", ".webm", ".mov", ".mp3", ".m4a", ".ogg", ".wav", ".pdf",
}

// Allowed reports whether p has an allow-listed extension.
func Allowed(p string) bool {
	ext := strings.ToLower(path.Ext(p))
	for _, a := range Allowlist {
		if a == ext {
			return true
		}
	}
	return false
}

// ValidPath is files.ValidatePath of the server: relative, non-empty, at
// most MaxPathBytes, valid UTF-8, no control character or backslash, no
// empty segment, no segment that starts with "." and no segment with
// leading or trailing spaces.
func ValidPath(p string) bool {
	if p == "" || len(p) > MaxPathBytes || !utf8.ValidString(p) || strings.HasPrefix(p, "/") {
		return false
	}
	for _, r := range p {
		if r == '\\' || unicode.IsControl(r) {
			return false
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || strings.HasPrefix(seg, ".") || strings.TrimSpace(seg) != seg {
			return false
		}
	}
	return true
}

// IsAttachment is rule 2 of §14.8.1: a valid path with an allow-listed
// extension.
func IsAttachment(p string) bool { return ValidPath(p) && Allowed(p) }

// ---------------------------------------------------------------------------
// References (§14.8.1 rule 4)

// FrontValue is a frontmatter value: a string, a list of strings, or
// anything else (ignored).
type FrontValue = any

var reWikiWhole = regexp.MustCompile(`^!?\[\[(.*)\]\]$`)
var reScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)

// Refs returns the attachment paths a note references, sorted and
// deduplicated. book lists every path of the book (notes and files), the
// resolver's universe; attachments is the subset that counts as a target.
//
//   - Body: every wikilink and embed resolves by the shortest-path rule
//     with no extension guessing (vectors/links, attachments use []);
//     every markdown link and image resolves exactly (SPEC-LFM §3.7).
//     Fenced code and code spans hold no links.
//   - Frontmatter: each string value, and each string item of a list, is
//     trimmed. `[[t]]` / `![[t]]` resolves as a wikilink, a whole
//     `[x](d)` / `![x](d)` as a markdown link, and any other value
//     without a scheme as a wikilink target. Nested maps are ignored.
//   - A target that resolves to no attachment never counts.
func Refs(note, body string, front map[string]FrontValue, book []string, attachments map[string]bool) []string {
	ix := ops.NewLinkIndex(book)
	found := map[string]bool{}
	add := func(p string, ok bool) {
		if ok && attachments[p] {
			found[p] = true
		}
	}
	none := []string{}
	for _, l := range ops.ScanLinks(body, 0) {
		if l.Wiki {
			p, _, ok := ix.Resolve(note, l.Target, none)
			add(p, ok)
		} else {
			add(ix.ResolveMarkdown(note, l.Dest))
		}
	}
	value := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if m := reWikiWhole.FindStringSubmatch(s); m != nil {
			p, _, ok := ix.Resolve(note, m[1], none)
			add(p, ok)
			return
		}
		if ls := ops.ScanLinks(s, 0); len(ls) == 1 && !ls[0].Wiki && ls[0].Start == 0 && ls[0].End == len(s) {
			add(ix.ResolveMarkdown(note, ls[0].Dest))
			return
		}
		if reScheme.MatchString(s) {
			return
		}
		p, _, ok := ix.Resolve(note, s, none)
		add(p, ok)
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
	out := make([]string, 0, len(found))
	for p := range found {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------------------
// Eligibility (§14.8.1)

// Reasons a file is not in the eligible set, in precedence order: the
// link-level ones first, then the per-path rules of §14.8.1, then the
// follower's held-folder gate.
const (
	ReasonSealed       = "sealed"
	ReasonPublish      = "publish"
	ReasonProto        = "proto"
	ReasonDisabled     = "disabled"
	ReasonType         = "type"
	ReasonNotCarried   = "not_carried"
	ReasonUnreferenced = "unreferenced"
	ReasonHeld         = "held"
)

// Link is the link's state.
type Link struct {
	Proto  int    `json:"proto"`
	Files  bool   `json:"files"`
	Mode   string `json:"mode"` // replica | mirror | publish
	Sealed bool   `json:"sealed"`
}

// ACL is one allow row of a restricted folder.
type ACL struct {
	Subject string `json:"subject"`
	Level   string `json:"level"` // read | write
}

// Rule is one of home's restricted folders (prefix ends with "/").
type Rule struct {
	Prefix string `json:"prefix"`
	Allow  []ACL  `json:"allow"`
}

// Note is a note of the book as home holds it, with its state on the link.
type Note struct {
	Path        string                `json:"path"`
	Body        string                `json:"body"`
	Frontmatter map[string]FrontValue `json:"frontmatter,omitempty"`
	Hidden      bool                  `json:"hidden,omitempty"`  // hidden on this link
	Deleted     bool                  `json:"deleted,omitempty"` // tombstoned at home
}

// File is an attachment candidate: every non-note file of the book.
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// World is everything eligibility reads for one link.
type World struct {
	Link         Link     `json:"link"`
	Rules        []Rule   `json:"rules,omitempty"`
	SentFolders  []string `json:"sent_folders,omitempty"`  // prefixes in the peer's control document
	PeerSubjects []string `json:"peer_subjects,omitempty"` // user:x@peer, group:g@peer
	HeldFolders  []string `json:"held_folders,omitempty"`  // follower's held folders (§14.5)
	Received     []string `json:"received,omitempty"`      // paths the follower already holds from this link
	Notes        []Note   `json:"notes"`
	Files        []File   `json:"files"`
}

// Result is the eligible set and one reason per excluded path.
type Result struct {
	Eligible []string          `json:"eligible"`
	Excluded map[string]string `json:"excluded"`
}

var levelRank = map[string]int{"none": 0, "read": 1, "write": 2}

func fold(p string) string { return strings.ToLower(p) }

func hasPrefix(p, prefix string) bool { return strings.HasPrefix(fold(p), fold(prefix)) }

// Level is the level of path p on the link (§14.3, as the server's
// remoteLevel): with no home rule matching p it is write; otherwise, for
// each subject of the peer, the minimum over every matching rule of that
// subject's best allow row, and the best of those over the subjects. A
// matching rule missing from the sent document gives none, and so does
// any restricted path below relay protocol 3.
func (w *World) Level(p string) string {
	var matching []Rule
	for _, r := range w.Rules {
		if hasPrefix(p, r.Prefix) {
			matching = append(matching, r)
		}
	}
	if len(matching) == 0 {
		return "write"
	}
	if w.Link.Proto < 3 {
		return "none"
	}
	for _, r := range matching {
		sent := false
		for _, s := range w.SentFolders {
			if fold(s) == fold(r.Prefix) {
				sent = true
				break
			}
		}
		if !sent {
			return "none"
		}
	}
	best := "none"
	for _, s := range w.PeerSubjects {
		l := "write"
		for _, r := range matching {
			rl := "none"
			for _, a := range r.Allow {
				if a.Subject == s && levelRank[a.Level] > levelRank[rl] {
					rl = a.Level
				}
			}
			if levelRank[rl] < levelRank[l] {
				l = rl
			}
		}
		if levelRank[l] > levelRank[best] {
			best = l
		}
	}
	return best
}

// Carries is carries(p) of §14.5 applied to any path.
func (w *World) Carries(p string) bool { return w.Level(p) != "none" }

// Eligible computes E(L) (§14.8.1) followed by the follower's held-folder
// gate: a new file under a held folder is not fetched until it settles.
func Eligible(w World) Result {
	res := Result{Eligible: []string{}, Excluded: map[string]string{}}
	linkReason := ""
	switch {
	case w.Link.Sealed:
		linkReason = ReasonSealed
	case w.Link.Mode == "publish":
		linkReason = ReasonPublish
	case w.Link.Proto < MinProto:
		linkReason = ReasonProto
	case !w.Link.Files:
		linkReason = ReasonDisabled
	}

	var book []string
	atts := map[string]bool{}
	for _, n := range w.Notes {
		if !n.Deleted {
			book = append(book, n.Path)
		}
	}
	for _, f := range w.Files {
		book = append(book, f.Path)
		if IsAttachment(f.Path) {
			atts[f.Path] = true
		}
	}
	referenced := map[string]bool{}
	if linkReason == "" {
		for _, n := range w.Notes {
			if n.Deleted || n.Hidden || !w.Carries(n.Path) {
				continue
			}
			for _, p := range Refs(n.Path, n.Body, n.Frontmatter, book, atts) {
				referenced[p] = true
			}
		}
	}
	received := map[string]bool{}
	for _, p := range w.Received {
		received[p] = true
	}
	for _, f := range w.Files {
		p := f.Path
		reason := linkReason
		if reason == "" {
			switch {
			case !atts[p]:
				reason = ReasonType
			case !w.Carries(p):
				reason = ReasonNotCarried
			case !referenced[p]:
				reason = ReasonUnreferenced
			case !received[p] && underAny(p, w.HeldFolders):
				reason = ReasonHeld
			}
		}
		if reason == "" {
			res.Eligible = append(res.Eligible, p)
		} else {
			res.Excluded[p] = reason
		}
	}
	sort.Strings(res.Eligible)
	return res
}

func underAny(p string, prefixes []string) bool {
	for _, h := range prefixes {
		if hasPrefix(p, h) {
			return true
		}
	}
	return false
}
