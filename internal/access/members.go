package access

import (
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// BookMemberState is what an admin membership change is decided on
// (docs/SPEC-ADMIN.md §2.11), read inside the change's transaction with
// the book's row locked.
type BookMemberState struct {
	Kind     string
	Owner    uuid.UUID
	Archived bool
	// Mirror: a one-way mirror on this server (also a frozen one).
	// Follower: an active two-way or mirror follower.
	Mirror, Follower bool

	UserFound, UserDisabled bool
	Username, DisplayName   string

	// Current is the direct role, nil when not a direct member.
	Current  *domain.Role
	JoinedAt time.Time
	// Target is the role asked for, nil when it is not one of this
	// book's (always nil for a removal).
	Target *domain.Role
	// OtherAdmins counts the other holders of the seed Admin role.
	OtherAdmins int
}

// IsSeedAdmin reports the seed Admin role, the one a book never runs out
// of.
func IsSeedAdmin(r *domain.Role) bool { return r != nil && r.IsSeed && r.Name == "Admin" }

// BookName is one book in a person's book list.
type BookName struct {
	ID               uuid.UUID
	Slug, Name, Kind string
	Mirror, Follower bool
}

// GroupSource is one group grant that reaches a person in a book.
type GroupSource struct {
	Group *Group
	Role  domain.Role
	// Inherited: through an ancestor of a group the person is in.
	Inherited bool
}

// GrantSources lists the group grants (and the owning-group rule, with
// the seed Admin role) and the organization grant that reach a user in a
// book, the same sources Resolve unions.
func GrantSources(s *Snapshot, b *Book, user uuid.UUID) (groups []GroupSource, org *domain.Role) {
	if s == nil || !s.Exists || b.Kind == domain.KindPersonal {
		return nil, nil
	}
	reach := s.ReachOf(user)
	for _, g := range b.Grants {
		r, ok := b.Roles[g.RoleID]
		if !ok {
			continue
		}
		switch g.SubjectKind {
		case "org":
			if s.ReceivesOrgGrants(user) {
				role := r
				org = &role
			}
		case "group":
			grp := s.Groups[g.SubjectID]
			if grp == nil {
				continue
			}
			if reach.Direct[g.SubjectID] {
				groups = append(groups, GroupSource{Group: grp, Role: r})
			} else if !g.NoInherit && reach.Inherited[g.SubjectID] {
				groups = append(groups, GroupSource{Group: grp, Role: r, Inherited: true})
			}
		}
	}
	if b.Kind == domain.KindGroup && b.OwnerGroup != nil && reach.Owned[*b.OwnerGroup] {
		if grp := s.Groups[*b.OwnerGroup]; grp != nil {
			groups = append(groups, GroupSource{Group: grp, Role: b.adminRole()})
		}
	}
	return groups, org
}
