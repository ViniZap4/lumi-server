package orgs

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/access"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/members"
)

// People and roles in a book, changed by a server admin
// (docs/SPEC-ADMIN.md §2.11). It works without an organization.

// Notice reasons of the admin membership changes.
const (
	ReasonAdminMemberAdd    = "admin_member_add"
	ReasonAdminMemberRole   = "admin_member_role"
	ReasonAdminMemberRemove = "admin_member_remove"
)

// Notice reasons to a book's Admins when someone gives access that may
// reach themselves (SPEC-ENTERPRISE §6.1, §7.3).
const (
	ReasonSelfAdd     = "org_self_add"
	ReasonGroupChange = "book_group_change"
	ReasonGrantToOrg  = "grant_to_org"
	ReasonGrantToOwn  = "grant_to_own_group"
)

// BookMember is a direct member after PutBookMember.
type BookMember struct {
	UserID                uuid.UUID
	Username, DisplayName string
	Role                  domain.Role
	Owner                 bool
	JoinedAt              time.Time
}

// widens reports whether to grants a capability from does not (from nil:
// not a direct member, an add always widens).
func widens(from *domain.Role, to domain.Role) bool {
	if from == nil {
		return true
	}
	return slices.ContainsFunc(access.Expand(to.Capabilities), func(c domain.Capability) bool { return !from.Capabilities.Has(c) }) ||
		!from.Capabilities.Covers(to.Capabilities)
}

// bookTakesPeople refuses the books whose people are not managed here.
func bookTakesPeople(st access.BookMemberState) error {
	switch {
	case st.Kind == domain.KindPersonal:
		return domain.ErrBookKind
	case st.Mirror:
		return domain.ErrMirrorReadOnly
	case st.Follower:
		return domain.ErrFederatedBook
	}
	return nil
}

// keepsAdmin refuses to take the seed Admin role from the owner or from
// its only holder.
func keepsAdmin(st access.BookMemberState, vaultID, user uuid.UUID) error {
	if access.IsSeedAdmin(st.Target) {
		return nil
	}
	if user == st.Owner {
		return members.ErrOwnerProtection{VaultID: vaultID, UserID: user}
	}
	if access.IsSeedAdmin(st.Current) && st.OtherAdmins == 0 {
		return members.ErrSoleAdminProtection{VaultID: vaultID, UserID: user}
	}
	return nil
}

// PutBookMember adds a person to a book or changes their role. The
// refusal order is the contract's: step-up last, so nobody types a
// password for a change that cannot happen.
func (s *Service) PutBookMember(ctx context.Context, a Actor, vaultID, user, roleID uuid.UUID) (BookMember, bool, error) {
	if a.UserID == uuid.Nil {
		return BookMember{}, false, invalid("actor", "a person is needed (an lps_ panel session)")
	}
	var reason string
	st, err := s.store.ChangeBookMember(ctx, vaultID, user, &roleID, a.ptr(), func(st access.BookMemberState) (*domain.AuditEntry, error) {
		if err := bookTakesPeople(st); err != nil {
			return nil, err
		}
		switch {
		case !st.UserFound:
			return nil, domain.ErrNotFound
		case user == a.UserID:
			return nil, domain.ErrSelfAction
		case st.Target == nil:
			return nil, domain.ErrUnknownRole
		case st.Current != nil && st.Current.ID == st.Target.ID:
			return nil, nil
		}
		if err := keepsAdmin(st, vaultID, user); err != nil {
			return nil, err
		}
		wider := widens(st.Current, *st.Target)
		if st.UserDisabled && wider {
			return nil, &domain.CodedError{Status: 409, Code: "conflict", Detail: "the account is disabled", Base: domain.ErrConflict}
		}
		if st.Archived {
			return nil, domain.ErrVaultArchived
		}
		if (wider || sensitiveRole(*st.Target) || sensitiveRole(*st.Current)) && !a.StepUp {
			return nil, domain.ErrStepUpRequired
		}
		var e domain.AuditEntry
		if st.Current == nil {
			reason = ReasonAdminMemberAdd
			e = audit(a, &vaultID, domain.ActionMemberAdd, map[string]any{
				"member_user_id": user, "role_id": st.Target.ID, "role": st.Target.Name, "via": "admin",
			})
		} else {
			reason = ReasonAdminMemberRole
			e = audit(a, &vaultID, domain.ActionMemberRoleChange, map[string]any{
				"member_user_id": user, "role_id_old": st.Current.ID, "role_id_new": st.Target.ID,
				"role_old": st.Current.Name, "role_new": st.Target.Name, "via": "admin",
			})
		}
		return &e, nil
	})
	if err != nil {
		return BookMember{}, false, err
	}
	if reason != "" {
		s.memberChanged(ctx, vaultID, user, a.UserID, reason)
	}
	return BookMember{UserID: user, Username: st.Username, DisplayName: st.DisplayName, Role: *st.Target,
		Owner: user == st.Owner, JoinedAt: st.JoinedAt}, st.Current == nil, nil
}

// RemoveBookMember takes a person's direct role in a book away. What a
// group or the organization gives them stays.
func (s *Service) RemoveBookMember(ctx context.Context, a Actor, vaultID, user uuid.UUID) error {
	if a.UserID == uuid.Nil {
		return invalid("actor", "a person is needed (an lps_ panel session)")
	}
	_, err := s.store.ChangeBookMember(ctx, vaultID, user, nil, a.ptr(), func(st access.BookMemberState) (*domain.AuditEntry, error) {
		if err := bookTakesPeople(st); err != nil {
			return nil, err
		}
		if st.Current == nil {
			return nil, domain.ErrNotFound
		}
		if err := keepsAdmin(st, vaultID, user); err != nil {
			return nil, err
		}
		if sensitiveRole(*st.Current) && !a.StepUp {
			return nil, domain.ErrStepUpRequired
		}
		e := audit(a, &vaultID, domain.ActionMemberRemove, map[string]any{
			"member_user_id": user, "role_id": st.Current.ID, "role": st.Current.Name, "via": "admin",
		})
		return &e, nil
	})
	if err != nil {
		return err
	}
	s.memberChanged(ctx, vaultID, user, a.UserID, ReasonAdminMemberRemove)
	return nil
}

// memberChanged propagates a committed change (SPEC-ENTERPRISE §6.7) and
// tells the book's Admins and the person.
func (s *Service) memberChanged(ctx context.Context, vaultID, user, actor uuid.UUID, reason string) {
	s.resolver.InvalidateMember(vaultID, user)
	if s.remoteChanged != nil {
		s.remoteChanged(vaultID) // followers get the next control state
	}
	if s.notify == nil {
		return
	}
	s.notify.AccessChanged(vaultID, user)
	s.noticeBookAdmins(ctx, vaultID, actor, reason, user)
	if user != actor {
		s.notify.UserNotice([]uuid.UUID{user}, reason, map[string]any{"vault_id": vaultID, "actor": actor})
	}
}

// UserBook is one book a person reaches, and through what.
type UserBook struct {
	Book     access.BookName
	Owner    bool
	Level    string
	Via      []string
	Ceilings []string
	Direct   *domain.Role
	Groups   []access.GroupSource
	Org      *domain.Role
	// ManagedReason says why the admin member routes refuse the book:
	// personal, mirror or federated ("" when they take it).
	ManagedReason string
}

// UserBooks pages the books of one person by slug then id
// (GET /admin/v1/users/{id}/books): names, levels and sources, never
// content.
func (s *Service) UserBooks(ctx context.Context, user uuid.UUID, q, afterSlug string, afterID uuid.UUID, limit int) ([]UserBook, bool, error) {
	ids, err := s.resolver.CandidateBooks(ctx, user)
	if err != nil {
		return nil, false, err
	}
	names, more, err := s.store.BookNames(ctx, ids, user, q, afterSlug, afterID, limit)
	if err != nil {
		return nil, false, err
	}
	snap, err := s.resolver.Snapshot(ctx)
	if err != nil {
		return nil, false, err
	}
	page := make([]uuid.UUID, len(names))
	for i, n := range names {
		page[i] = n.ID
	}
	books, err := s.resolver.Books(ctx, page)
	if err != nil {
		return nil, false, err
	}
	direct, err := s.store.UserDirectRoles(ctx, user)
	if err != nil {
		return nil, false, err
	}
	out := make([]UserBook, 0, len(names))
	for _, n := range names {
		b := books[n.ID]
		if b == nil {
			continue // deleted meanwhile
		}
		ub := UserBook{Book: n, Owner: b.Owner == user, Level: "none"}
		if d, ok := direct[n.ID]; ok {
			ub.Direct = &d
		}
		ub.Groups, ub.Org = access.GrantSources(snap, b, user)
		var role domain.Role
		if n.Mirror || n.Follower {
			// Home decides: only the federation-aware resolver knows.
			if role, err = s.roles().RoleForUser(ctx, n.ID, user); err != nil && !errors.Is(err, domain.ErrNotFound) {
				return nil, false, err
			}
		} else {
			role = access.Resolve(snap, b, user, ub.Direct, false).Role
		}
		if role.Access != nil {
			ub.Level, ub.Via, ub.Ceilings = role.Access.Level, role.Access.Via, role.Access.Ceilings
		} else {
			ub.Level = access.Level(role.Capabilities)
			if role.MirrorReadOnly {
				ub.Ceilings = []string{access.CeilingMirror}
			}
		}
		switch {
		case n.Kind == domain.KindPersonal:
			ub.ManagedReason = "personal"
		case n.Mirror:
			ub.ManagedReason = "mirror"
		case n.Follower:
			ub.ManagedReason = "federated"
		}
		out = append(out, ub)
	}
	return out, more, nil
}
