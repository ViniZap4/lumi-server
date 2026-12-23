// Package folders is the restricted-folder model of docs/SPEC-ENTERPRISE.md
// §8: rules (a folder prefix with an allow-list), the level of a path for a
// user (§8.3), and the one visibility filter every surface calls (§8.4).
//
// The filter travels in the request context as a *View: capguard attaches
// one to every request that passed a vault capability check, and the
// notes, files and ops layers consult it before any disk or CRDT read. A
// context without a View is the server itself (federation apply, the FS
// watcher, background jobs) and sees everything.
//
// A book without rules compiles to an unrestricted View (one nil check on
// the hot path, BenchmarkView_NoRules).
package folders

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/text/unicode/norm"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Level is a path level (§8.3): none < read < write.
type Level int

const (
	None Level = iota
	Read
	Write
)

// String is the wire name.
func (l Level) String() string {
	switch l {
	case Write:
		return "write"
	case Read:
		return "read"
	}
	return "none"
}

// ParseLevel reads a stored ACL level ("read" or "write").
func ParseLevel(s string) (Level, bool) {
	switch s {
	case "read":
		return Read, true
	case "write":
		return Write, true
	}
	return None, false
}

// Subject kinds of an ACL row (§8.2). Remote kinds are reserved for E6.
const (
	SubjectUser        = "user"
	SubjectGroup       = "group"
	SubjectOrg         = "org"
	SubjectRemoteUser  = "remote_user"
	SubjectRemoteGroup = "remote_group"
)

// ACL is one allow-list row.
type ACL struct {
	SubjectKind string
	SubjectID   *uuid.UUID
	SubjectRef  string
	Level       Level
}

// Rule is a restricted folder.
type Rule struct {
	ID         uuid.UUID
	VaultID    uuid.UUID
	Prefix     string
	PrefixFold string
	ACL        []ACL
	CreatedBy  *uuid.UUID
	CreatedAt  time.Time
}

// Matches reports whether the path is under the rule (§8.3).
func (r *Rule) Matches(path string) bool { return strings.HasPrefix(Fold(path), r.PrefixFold) }

// Fold is the comparison form of a path: Unicode NFC, then simple lower
// case (§8.3).
func Fold(p string) string { return strings.ToLower(norm.NFC.String(p)) }

// ErrFolderDenied is a write into a path the caller cannot write
// (403 folder_denied, §8.5).
var ErrFolderDenied = fmt.Errorf("%w: folder_denied", domain.ErrForbidden)

// ErrFolderHasFiles refuses a folder rename that would move a rule away
// from attachments it covers (attachments do not move with notes yet).
var ErrFolderHasFiles = fmt.Errorf("%w: folder_has_files", domain.ErrConflict)

// ErrFolderDeclassify is a move that takes a note out of a rule without
// folder.manage and write level on that rule (403 folder_declassify).
var ErrFolderDeclassify = fmt.Errorf("%w: folder_declassify", domain.ErrForbidden)

// Subject answers who a user is for ACL matching: their direct groups and
// the strict ancestors of those (a group row applies to members of the
// group or of any group below it), and whether org rows apply.
type Subject struct {
	User      uuid.UUID
	Groups    map[uuid.UUID]bool // direct ∪ inherited (ancestors of direct)
	OrgMember bool
	// Owner is set when the user owns a standard or personal book: they
	// are on every allow-list there (§8.3).
	Owner bool
	// Remote are the remote subjects this user is, keyed
	// "<subject kind>|<name>@<this server>" (E6, §14.5): only on a server
	// that follows the book, for the allow-lists home signed.
	Remote map[string]bool
}

// LevelOf is L(rule, u) of §8.3.
func (r *Rule) LevelOf(s Subject) Level {
	if s.Owner {
		return Write
	}
	best := None
	for _, a := range r.ACL {
		if a.Level <= best {
			continue
		}
		switch a.SubjectKind {
		case SubjectUser:
			if a.SubjectID != nil && *a.SubjectID == s.User {
				best = a.Level
			}
		case SubjectGroup:
			if a.SubjectID != nil && s.Groups[*a.SubjectID] {
				best = a.Level
			}
		case SubjectOrg:
			if s.OrgMember {
				best = a.Level
			}
		case SubjectRemoteUser, SubjectRemoteGroup:
			if s.Remote[a.SubjectKind+"|"+a.SubjectRef] {
				best = a.Level
			}
		}
	}
	return best
}

// View is one caller's compiled visibility in one book. A nil *View is
// the server itself: everything visible and writable.
type View struct {
	vault   uuid.UUID
	user    uuid.UUID
	canRead bool
	canEdit bool
	// rules and their levels for this caller, only the rules whose level
	// is below write (a write rule narrows nothing).
	prefixes []string
	levels   []Level
	// hasRules reports that the book has any rule at all (even one that
	// leaves this caller at write): writes still re-key into opaque ids.
	all []*Rule
	// manage is folder.manage in the caller's effective capabilities.
	manage bool
	// deny is a view of another book: nothing visible, nothing writable.
	deny bool
}

// Unrestricted is a View that sees everything the book role allows.
func Unrestricted(vault, user uuid.UUID, canRead, canEdit bool) *View {
	return &View{vault: vault, user: user, canRead: canRead, canEdit: canEdit}
}

// Compile builds a caller's View from the book's rules.
func Compile(vault uuid.UUID, s Subject, canRead, canEdit bool, rules []*Rule) *View {
	v := &View{vault: vault, user: s.User, canRead: canRead, canEdit: canEdit, all: rules}
	for _, r := range rules {
		if l := r.LevelOf(s); l < Write {
			v.prefixes = append(v.prefixes, r.PrefixFold)
			v.levels = append(v.levels, l)
		}
	}
	return v
}

// Vault is the book the view belongs to.
func (v *View) Vault() uuid.UUID { return v.vault }

// User is the caller.
func (v *View) User() uuid.UUID { return v.user }

// Restricted reports that some path is below the book level for this
// caller (false = the fast path: no filtering needed).
func (v *View) Restricted() bool { return v != nil && (v.deny || len(v.prefixes) > 0) }

// HasRules reports that the book has any rule.
func (v *View) HasRules() bool { return v != nil && (v.deny || len(v.all) > 0) }

// Rules returns the book's rules (shared, read-only).
func (v *View) Rules() []*Rule {
	if v == nil {
		return nil
	}
	return v.all
}

// Level is level(u, b, p) of §8.3.
func (v *View) Level(path string) Level {
	if v == nil {
		return Write
	}
	if !v.canRead {
		return None
	}
	f := Write
	if len(v.prefixes) > 0 {
		fp := Fold(path)
		for i, p := range v.prefixes {
			if strings.HasPrefix(fp, p) && v.levels[i] < f {
				f = v.levels[i]
			}
		}
	}
	switch {
	case f == None:
		return None
	case f == Read || !v.canEdit:
		return Read
	}
	return Write
}

// FolderLevel is folder(u, b, p): the rule level alone, ignoring the book
// role (rule routes need write here, not note.edit).
func (v *View) FolderLevel(path string) Level {
	if v == nil {
		return Write
	}
	if v.deny {
		return None
	}
	f := Write
	fp := Fold(path)
	for i, p := range v.prefixes {
		if strings.HasPrefix(fp, p) && v.levels[i] < f {
			f = v.levels[i]
		}
	}
	return f
}

// Visible reports level ≥ read.
func (v *View) Visible(path string) bool { return v.Level(path) >= Read }

// CanWrite reports that the folder rules let the caller write the path
// (folder level = write). The book capability for the write (note.edit,
// note.create, …) is checked by capguard on its own: a folder level never
// adds capabilities, and a book without rules never refuses here.
func (v *View) CanWrite(path string) bool { return v.FolderLevel(path) == Write }

// WithManage records folder.manage in the caller's capabilities.
func (v *View) WithManage(manage bool) *View {
	if v != nil {
		v.manage = manage
	}
	return v
}

// Left returns the rules that match from but not to: a move from → to
// takes the note out of them (declassifies it).
func Left(rules []*Rule, from, to string) []*Rule {
	if len(rules) == 0 {
		return nil
	}
	ff, ft := Fold(from), Fold(to)
	var out []*Rule
	for _, r := range rules {
		if strings.HasPrefix(ff, r.PrefixFold) && !strings.HasPrefix(ft, r.PrefixFold) {
			out = append(out, r)
		}
	}
	return out
}

// MayMove checks a move from → to: leaving a rule needs folder.manage
// and write level on that rule's prefix (ErrFolderDeclassify). Moving
// into a rule, or within one, needs only the usual write checks. A nil
// view is the server.
func (v *View) MayMove(from, to string) error {
	if v == nil {
		return nil
	}
	if v.deny {
		return ErrFolderDenied
	}
	for _, r := range Left(v.all, from, to) {
		if !v.CanManage(r.Prefix) {
			return ErrFolderDeclassify
		}
	}
	return nil
}

// CanManage reports folder.manage with write level on prefix (rule
// writes, moves out of a rule, folder renames). A nil view is the server.
func (v *View) CanManage(prefix string) bool {
	return v == nil || (!v.deny && v.manage && v.CanWrite(prefix))
}

// Rebase moves path from the folder from to the folder to (both ending
// in "/"); path must be under from (folded). Segments keep their case.
func Rebase(path, from, to string) string {
	k := strings.Count(from, "/")
	segs := strings.SplitN(path, "/", k+1)
	if len(segs) <= k {
		return to
	}
	return to + segs[k]
}

// UnderRule reports whether any rule of the book matches the path (opaque
// ids, §8.7).
func (v *View) UnderRule(path string) bool {
	if v == nil {
		return false
	}
	return UnderAny(v.all, path)
}

// UnderAny reports whether any rule matches the path.
func UnderAny(rules []*Rule, path string) bool {
	if len(rules) == 0 {
		return false
	}
	fp := Fold(path)
	for _, r := range rules {
		if strings.HasPrefix(fp, r.PrefixFold) {
			return true
		}
	}
	return false
}

type viewKey struct{}

// WithView attaches a caller's view to the context.
func WithView(ctx context.Context, v *View) context.Context {
	return context.WithValue(ctx, viewKey{}, v)
}

// WithoutView drops any caller's view: the server itself acts (the
// federation relay landing or removing bytes a peer sent, §14.8.4).
func WithoutView(ctx context.Context) context.Context {
	return context.WithValue(ctx, viewKey{}, (*View)(nil))
}

// FromContext returns the caller's view; nil = the server itself.
func FromContext(ctx context.Context) *View {
	v, _ := ctx.Value(viewKey{}).(*View)
	return v
}

// ForVault returns the view if it belongs to vault. A view of another
// book (a copy reads its source with the destination's request) is not
// applicable: it answers a view that sees nothing, fail closed.
func ForVault(ctx context.Context, vault uuid.UUID) *View {
	v := FromContext(ctx)
	if v == nil || v.vault == vault {
		return v
	}
	return &View{vault: vault, user: v.user, deny: true}
}

// crockford is the lower-case Crockford base32 alphabet.
const crockford = "0123456789abcdefghjkmnpqrstvwxyz"

// OpaqueID returns a fresh opaque note id (§8.7): "n" + 26 Crockford
// base32 characters (128 random bits).
func OpaqueID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("folders: crypto/rand: " + err.Error())
	}
	return "n" + opaqueEnc.EncodeToString(b[:])
}

var opaqueEnc = base32.NewEncoding(crockford).WithPadding(base32.NoPadding)

// IsOpaqueID reports an id of OpaqueID's shape, or that of a canvas
// (OpaqueID + ".canvas").
func IsOpaqueID(id string) bool {
	id = strings.TrimSuffix(id, domain.NoteExtCanvas)
	if len(id) != 27 || id[0] != 'n' {
		return false
	}
	for i := 1; i < len(id); i++ {
		if !strings.ContainsRune(crockford, rune(id[i])) {
			return false
		}
	}
	return true
}

// NormalizePrefix validates and normalises a rule prefix: a relative
// folder path ending in "/", no "." or ".." segments, no empty segments.
func NormalizePrefix(raw string) (string, bool) {
	p := strings.TrimSpace(raw)
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return "", false
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	if len(p) > 1024 || strings.ContainsAny(p, "\\\x00") {
		return "", false
	}
	for _, seg := range strings.Split(strings.TrimSuffix(p, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".") {
			return "", false
		}
	}
	return norm.NFC.String(p), true
}
