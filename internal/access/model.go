// Package access is the enterprise access model of docs/SPEC-ENTERPRISE.md
// §4–§6: the effective capabilities of a user in a book from direct
// membership, the owner rule, group grants (inherited down the group tree
// unless no_inherit), the organization grant and the owning group's
// owners, then the archived, read-only and mirror ceilings. It also checks
// group tree edits (depth and cycles) and grant authorisation (no
// escalation). The pure functions here are held to spec/vectors/access;
// Resolver wraps them behind capguard.Resolver with a cache invalidated by
// the database's change notifications.
package access

import (
	"sort"
	"strings"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// MaxDepth is the deepest a group may sit (a root group is depth 1).
const MaxDepth = 5

// Org roles (§3.2) and group roles (§4.1).
const (
	OrgOwner  = "owner"
	OrgAdmin  = "admin"
	OrgMember = "member"
	OrgGuest  = "guest"

	GroupOwner      = "owner"
	GroupMaintainer = "maintainer"
	GroupMember     = "member"
)

// Ceiling names (§6.6).
const (
	CeilingArchived = "archived"
	CeilingReadOnly = "read_only_book"
	CeilingMirror   = "mirror"
	CeilingAgent    = "agent"
)

// Vocabulary is every capability, in the order of SPEC.md "Capability
// vocabulary"; ceilings and the level are computed over it.
var Vocabulary = []domain.Capability{
	domain.CapNoteRead, domain.CapNoteCreate, domain.CapNoteEdit, domain.CapNoteDelete, domain.CapNoteMove, domain.CapNoteComment,
	domain.CapMembersInvite, domain.CapMembersManage, domain.CapRolesManage,
	domain.CapVaultManage, domain.CapVaultExport, domain.CapVaultFederate,
	domain.CapAuditRead, domain.CapFolderManage, domain.CapBookKind,
}

var (
	archiveKeep  = domain.CapabilitySet{domain.CapNoteRead, domain.CapVaultExport, domain.CapAuditRead}
	readOnlyKeep = domain.CapabilitySet{domain.CapNoteRead, domain.CapNoteComment, domain.CapVaultExport}
)

// Group is one node of the tree.
type Group struct {
	ID       uuid.UUID
	Slug     string
	Name     string
	ParentID *uuid.UUID
	Depth    int
}

// Snapshot is the organization-wide state the resolver reads: immutable
// once built (the cache swaps whole snapshots).
type Snapshot struct {
	// Exists reports that an organization exists. Without one, groups and
	// org grants are empty and nothing new applies (§2).
	Exists      bool
	Name, Slug  string
	DefaultRole string
	OrgRoles    map[uuid.UUID]string               // user → owner|admin|member|guest
	Groups      map[uuid.UUID]*Group               // id → group
	Memberships map[uuid.UUID]map[uuid.UUID]string // user → group → owner|maintainer|member
}

// Grant is a book grant (§6.1) resolved to its role.
type Grant struct {
	ID          uuid.UUID
	SubjectKind string // group | org | remote_group
	SubjectID   uuid.UUID
	RoleID      uuid.UUID
	NoInherit   bool
}

// Book is everything about one book the resolver reads.
type Book struct {
	ID         uuid.UUID
	Kind       string
	Owner      uuid.UUID
	OwnerGroup *uuid.UUID
	ReadOnly   bool
	Archived   bool
	Grants     []Grant
	Roles      map[uuid.UUID]domain.Role // the book's roles by id
}

// adminRole is the book's seed Admin role (the owner rule and the owning
// group's owners resolve to it).
func (b *Book) adminRole() domain.Role {
	for _, r := range b.Roles {
		if r.IsSeed && r.Name == "Admin" {
			return r
		}
	}
	return domain.Role{VaultID: b.ID, Name: "Admin", Capabilities: domain.CapabilitySet{domain.CapAll}, IsSeed: true}
}

// OrgRole returns the user's org role ("" without one).
func (s *Snapshot) OrgRole(user uuid.UUID) string {
	if s == nil || !s.Exists {
		return ""
	}
	return s.OrgRoles[user]
}

// ReceivesOrgGrants reports whether org grants apply to the user (owner,
// admin, member; never guest, T26).
func (s *Snapshot) ReceivesOrgGrants(user uuid.UUID) bool {
	switch s.OrgRole(user) {
	case OrgOwner, OrgAdmin, OrgMember:
		return true
	}
	return false
}

// IsOrgAdmin reports an org admin or owner.
func (s *Snapshot) IsOrgAdmin(user uuid.UUID) bool {
	r := s.OrgRole(user)
	return r == OrgOwner || r == OrgAdmin
}

// GroupRole is the user's role in a group ("" when not a member).
func (s *Snapshot) GroupRole(user, group uuid.UUID) string {
	if s == nil {
		return ""
	}
	return s.Memberships[user][group]
}

// Ancestors returns the strict ancestors of a group, nearest first. The
// walk is capped so a corrupt tree cannot loop.
func (s *Snapshot) Ancestors(id uuid.UUID) []uuid.UUID {
	var out []uuid.UUID
	g := s.Groups[id]
	for steps := 0; g != nil && g.ParentID != nil && steps <= MaxDepth; steps++ {
		out = append(out, *g.ParentID)
		g = s.Groups[*g.ParentID]
	}
	return out
}

// Descendants returns every group below id (not id itself).
func (s *Snapshot) Descendants(id uuid.UUID) []uuid.UUID {
	children := map[uuid.UUID][]uuid.UUID{}
	for _, g := range s.Groups {
		if g.ParentID != nil {
			children[*g.ParentID] = append(children[*g.ParentID], g.ID)
		}
	}
	var out []uuid.UUID
	frontier := []uuid.UUID{id}
	for depth := 0; len(frontier) > 0 && depth <= MaxDepth; depth++ {
		var next []uuid.UUID
		for _, p := range frontier {
			for _, c := range children[p] {
				out = append(out, c)
				next = append(next, c)
			}
		}
		frontier = next
	}
	return out
}

// Reach is the group closure of one user: the groups they belong to
// (Direct) and the strict ancestors of those (Inherited, for inheritable
// grants), plus the groups they own.
type Reach struct {
	Direct    map[uuid.UUID]bool
	Inherited map[uuid.UUID]bool
	Owned     map[uuid.UUID]bool
}

// ReachOf computes the user's group closure.
func (s *Snapshot) ReachOf(user uuid.UUID) Reach {
	r := Reach{Direct: map[uuid.UUID]bool{}, Inherited: map[uuid.UUID]bool{}, Owned: map[uuid.UUID]bool{}}
	if s == nil || !s.Exists {
		return r
	}
	for g, role := range s.Memberships[user] {
		if _, ok := s.Groups[g]; !ok {
			continue
		}
		r.Direct[g] = true
		if role == GroupOwner {
			r.Owned[g] = true
		}
		for _, a := range s.Ancestors(g) {
			r.Inherited[a] = true
		}
	}
	return r
}

// IDs lists a set's keys (any order).
func IDs(set map[uuid.UUID]bool) []uuid.UUID {
	out := make([]uuid.UUID, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	return out
}

// Effective is the resolver's answer for one user in one book.
type Effective struct {
	// Found reports any access source (a direct member with an empty
	// role is still found, as before the enterprise model).
	Found bool
	Role  domain.Role
}

// Level of a capability set (§6.6).
func Level(caps domain.CapabilitySet) string {
	switch {
	case caps.Has(domain.CapVaultManage):
		return "admin"
	case caps.Has(domain.CapNoteEdit):
		return "edit"
	case caps.Has(domain.CapNoteComment):
		return "comment"
	case caps.Has(domain.CapNoteRead):
		return "read"
	}
	return "none"
}

// expand returns the vocabulary entries a set grants.
func expand(set domain.CapabilitySet) domain.CapabilitySet {
	out := domain.CapabilitySet{}
	for _, c := range Vocabulary {
		if set.Has(c) {
			out = append(out, c)
		}
	}
	return out
}

// clamp intersects set with keep (exact capabilities kept in keep order)
// and reports whether anything was removed.
func clamp(set, keep domain.CapabilitySet) (domain.CapabilitySet, bool) {
	out := domain.CapabilitySet{}
	for _, k := range keep {
		if set.Has(k) {
			out = append(out, k)
		}
	}
	return out, len(expand(set)) > len(out)
}

// Resolve computes eff(u, b) (§6.2, §6.3) given the user's direct role in
// the book (nil when not a direct member) and whether the book is a
// mirror on this server.
//
// Compatibility (§2): a user whose only sources are a direct membership
// and/or the owner rule, with no ceiling, gets their direct role back
// unchanged (id, name, capabilities), as before the enterprise model.
func Resolve(s *Snapshot, b *Book, user uuid.UUID, direct *domain.Role, mirror bool) Effective {
	type source struct {
		via  string
		role domain.Role
	}
	var sources []source
	add := func(via string, r domain.Role) { sources = append(sources, source{via, r}) }

	kind := b.Kind
	if kind == "" {
		kind = domain.KindStandard
	}
	isOwner := user != uuid.Nil && user == b.Owner
	if isOwner {
		add("owner", b.adminRole())
	}
	if kind == domain.KindPersonal {
		// Owner only: every grant and every other member row is ignored.
		if direct != nil && isOwner {
			add("direct", *direct)
		}
	} else {
		if direct != nil {
			add("direct", *direct)
		}
		if s != nil && s.Exists {
			reach := s.ReachOf(user)
			for _, g := range b.Grants {
				r, ok := b.Roles[g.RoleID]
				if !ok {
					continue
				}
				switch g.SubjectKind {
				case "org":
					if s.ReceivesOrgGrants(user) {
						add("org", r)
					}
				case "group":
					grp := s.Groups[g.SubjectID]
					if grp == nil {
						continue
					}
					if reach.Direct[g.SubjectID] || (!g.NoInherit && reach.Inherited[g.SubjectID]) {
						add("group:"+grp.Slug, r)
					}
				}
			}
			if kind == domain.KindGroup && b.OwnerGroup != nil && reach.Owned[*b.OwnerGroup] {
				if grp := s.Groups[*b.OwnerGroup]; grp != nil {
					add("group-owner:"+grp.Slug, b.adminRole())
				}
			}
		}
	}
	if len(sources) == 0 {
		return Effective{}
	}

	// base = ∪ caps; via lists every source whose role grants something.
	var base domain.CapabilitySet
	viaSet := map[string]bool{}
	for _, src := range sources {
		if len(expand(src.role.Capabilities)) == 0 {
			continue
		}
		base = append(base, src.role.Capabilities...)
		viaSet[src.via] = true
	}
	if base == nil {
		base = domain.CapabilitySet{}
	}
	// A direct member with an empty role is still a member (as before);
	// grants with empty roles alone give nothing.
	if len(viaSet) == 0 && direct == nil {
		return Effective{}
	}

	caps := base
	var ceilings []string
	hadManage := base.Has(domain.CapVaultManage)
	if b.Archived {
		var cut bool
		if caps, cut = clamp(caps, archiveKeep); cut {
			ceilings = append(ceilings, CeilingArchived)
		}
	}
	if b.ReadOnly && !hadManage {
		var cut bool
		if caps, cut = clamp(caps, readOnlyKeep); cut {
			ceilings = append(ceilings, CeilingReadOnly)
		}
	}
	if mirror {
		var cut bool
		if caps, cut = clamp(caps, domain.MirrorCapabilities); cut {
			ceilings = append(ceilings, CeilingMirror)
		}
	}
	sort.Strings(ceilings)
	via := make([]string, 0, len(viaSet))
	for v := range viaSet {
		via = append(via, v)
	}
	sort.Strings(via)

	// The role: the direct role unchanged when nothing else contributed
	// (compatibility), else a synthetic role named after the strongest
	// source, the direct one first.
	var role domain.Role
	var directSrc *domain.Role
	onlyDirect := true
	for i := range sources {
		switch sources[i].via {
		case "direct":
			directSrc = &sources[i].role
		case "owner":
		default:
			onlyDirect = false
		}
	}
	if directSrc != nil && onlyDirect && len(ceilings) == 0 && !mirror {
		role = *directSrc
	} else {
		named := directSrc
		if named == nil {
			best := -1
			for i := range sources {
				if n := len(expand(sources[i].role.Capabilities)); n > best {
					best, named = n, &sources[i].role
				}
			}
		}
		role = domain.Role{ID: named.ID, VaultID: b.ID, Name: named.Name, IsSeed: named.IsSeed,
			Capabilities: caps, MirrorReadOnly: mirror}
	}
	if ceilings == nil {
		ceilings = []string{}
	}
	role.Access = &domain.Access{
		Level:    Level(role.Capabilities),
		ReadOnly: role.Capabilities.Has(domain.CapNoteRead) && !role.Capabilities.Has(domain.CapNoteEdit),
		Via:      via,
		Ceilings: ceilings,
		Org:      s != nil && s.Exists,
	}
	return Effective{Found: true, Role: role}
}

// ApplyAgent clamps an effective role to an agent token's ceiling (token
// scope ∩ book ai_policy ∩ note.*, docs/SPEC-AI.md §3.2, §6.5 here) and
// records the agent ceiling when it removed something.
func ApplyAgent(role domain.Role, ceiling domain.AICeiling) domain.Role {
	keep := domain.CapabilitySet{}
	for _, c := range Vocabulary {
		if ceiling.Has(c) {
			keep = append(keep, c)
		}
	}
	caps, cut := clamp(role.Capabilities, keep)
	role.Capabilities = caps
	if role.Access != nil {
		a := *role.Access
		if cut {
			a.Ceilings = append(append([]string{}, a.Ceilings...), CeilingAgent)
			sort.Strings(a.Ceilings)
		}
		a.Level = Level(caps)
		a.ReadOnly = caps.Has(domain.CapNoteRead) && !caps.Has(domain.CapNoteEdit)
		role.Access = &a
	}
	return role
}

// Expand lists the vocabulary entries a set grants, in vocabulary order.
func Expand(set domain.CapabilitySet) domain.CapabilitySet { return expand(set) }

// HasWildcard reports whether a role has a structural wildcard entry.
func HasWildcard(caps domain.CapabilitySet) bool {
	for _, c := range caps {
		if c == domain.CapAll || strings.HasSuffix(string(c), ".*") {
			return true
		}
	}
	return false
}

// Grant authorisation results (§6.1, vectors access/grants.json).
const (
	GrantOK           = "ok"
	GrantForbidden    = "forbidden"
	GrantBookKind     = "book_kind"
	GrantOrgRequired  = "org_required"
	GrantUnknownGroup = "unknown_group"
	GrantUnknownRole  = "unknown_role"
)

// AuthorizeGrant checks a grant of role to subject (kind "group" with id,
// or "org") by an actor whose effective capabilities are actorEff (§6.1):
// members.manage in the effective set; a role with a wildcard entry only
// by the book owner; every exact entry in the actor's effective set; the
// owner exempt from the last two.
func AuthorizeGrant(s *Snapshot, b *Book, actor uuid.UUID, actorEff domain.CapabilitySet, subjectKind string, subjectID uuid.UUID, role *domain.Role) string {
	if b.Kind == domain.KindPersonal {
		return GrantBookKind
	}
	switch subjectKind {
	case "org":
		if s == nil || !s.Exists {
			return GrantOrgRequired
		}
	case "group":
		if s == nil || s.Groups[subjectID] == nil {
			return GrantUnknownGroup
		}
	case "remote_group":
		// The subject (slug@peer) is vetted against the org trust by the
		// caller (docs/SPEC-ENTERPRISE.md §14.3); the rest is the same.
	default:
		return GrantUnknownGroup
	}
	if role == nil {
		return GrantUnknownRole
	}
	if !actorEff.Has(domain.CapMembersManage) {
		return GrantForbidden
	}
	if actor == b.Owner {
		return GrantOK
	}
	if HasWildcard(role.Capabilities) {
		return GrantForbidden
	}
	if !actorEff.Covers(role.Capabilities) {
		return GrantForbidden
	}
	return GrantOK
}

// Tree edit errors (§4.2, vectors access/tree.json).
const (
	TreeCycle        = "group_cycle"
	TreeDepth        = "group_depth"
	TreeExists       = "group_exists"
	TreeUnknownGroup = "unknown_group"
)

// ApplyTree checks one edit of the group tree: a create (id new) or a
// re-parent (id existing) under parent (nil = root). parents maps every
// existing group to its parent. It returns the depth of every group after
// the edit, or an error code.
func ApplyTree(parents map[uuid.UUID]*uuid.UUID, create bool, id uuid.UUID, parent *uuid.UUID) (map[uuid.UUID]int, string) {
	_, exists := parents[id]
	if create && exists {
		return nil, TreeExists
	}
	if !create && !exists {
		return nil, TreeUnknownGroup
	}
	if parent != nil {
		if _, ok := parents[*parent]; !ok {
			return nil, TreeUnknownGroup
		}
		cur := parent
		for steps := 0; cur != nil && steps <= len(parents)+1; steps++ {
			if *cur == id {
				return nil, TreeCycle
			}
			cur = parents[*cur]
		}
	}
	next := make(map[uuid.UUID]*uuid.UUID, len(parents)+1)
	for k, v := range parents {
		next[k] = v
	}
	next[id] = parent
	depth := make(map[uuid.UUID]int, len(next))
	for g := range next {
		d := 1
		cur := next[g]
		for cur != nil {
			d++
			if d > len(next)+1 {
				return nil, TreeCycle
			}
			cur = next[*cur]
		}
		if d > MaxDepth {
			return nil, TreeDepth
		}
		depth[g] = d
	}
	return depth, ""
}
