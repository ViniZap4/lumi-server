// Package groups manages the organization's group tree and group
// memberships (docs/SPEC-ENTERPRISE.md §4): who may create, rename,
// re-parent and delete groups, who may set members and roles, the
// self-join rule (step-up, audit, notices) and the last-owner rule.
package groups

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/access"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/orgs"
)

// Store is the persistence the service needs (*pg.EnterpriseStore).
type Store interface {
	ListGroups(ctx context.Context) ([]access.GroupInfo, error)
	GetGroup(ctx context.Context, id uuid.UUID) (access.GroupInfo, error)
	GetGroupBySlug(ctx context.Context, slug string) (access.GroupInfo, error)
	CreateGroup(ctx context.Context, g access.GroupInfo, firstOwner *uuid.UUID, actor *uuid.UUID, entries []domain.AuditEntry) error
	UpdateGroup(ctx context.Context, id uuid.UUID, name, description *string, actor *uuid.UUID, e domain.AuditEntry) error
	Reparent(ctx context.Context, id uuid.UUID, parent *uuid.UUID, actor *uuid.UUID, e domain.AuditEntry) error
	DeleteGroup(ctx context.Context, id uuid.UUID, actor *uuid.UUID, e domain.AuditEntry) error
	GroupMembers(ctx context.Context, id uuid.UUID) ([]access.GroupMemberRow, error)
	UserGroups(ctx context.Context, userID uuid.UUID) ([]access.UserGroup, error)
	SetGroupMember(ctx context.Context, group, user uuid.UUID, role string, force bool, actor *uuid.UUID, entries []domain.AuditEntry) (string, error)
	RemoveGroupMember(ctx context.Context, group, user uuid.UUID, force bool, actor *uuid.UUID, entries func(prev string, moved []access.OwnerTransfer) ([]domain.AuditEntry, error)) ([]access.OwnerTransfer, error)
	GroupOwnsBooks(ctx context.Context, group uuid.UUID) (bool, error)
	GroupGrantBooks(ctx context.Context, group uuid.UUID, ancestors []uuid.UUID) ([]uuid.UUID, error)
}

// Notifier tells group owners about a self-join (*feed.Broker).
type Notifier interface {
	UserNotice(users []uuid.UUID, reason string, fields map[string]any)
}

// Service manages groups.
type Service struct {
	store  Store
	orgs   *orgs.Service
	notify Notifier
}

func NewService(store Store, o *orgs.Service) *Service { return &Service{store: store, orgs: o} }

// SetNotifier wires the feed.
func (s *Service) SetNotifier(n Notifier) { s.notify = n }

func (s *Service) snapshot(ctx context.Context) (*access.Snapshot, error) {
	snap, err := s.orgs.Resolver().Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if !snap.Exists {
		return nil, domain.ErrOrgRequired
	}
	return snap, nil
}

func role(snap *access.Snapshot, a orgs.Actor) string {
	if a.ServerAdmin {
		return access.OrgOwner
	}
	return snap.OrgRole(a.UserID)
}

func isAdmin(snap *access.Snapshot, a orgs.Actor) bool {
	r := role(snap, a)
	return r == access.OrgOwner || r == access.OrgAdmin
}

func entry(a orgs.Actor, action string, payload map[string]any) domain.AuditEntry {
	return orgs.Entry(a, nil, action, payload)
}

func actorPtr(a orgs.Actor) *uuid.UUID {
	if a.UserID == uuid.Nil {
		return nil
	}
	id := a.UserID
	return &id
}

func invalid(field, detail string) error {
	return fmt.Errorf("%w: %s: %s", domain.ErrValidation, field, detail)
}

// changed flushes the resolver (the snapshot holds the tree and every
// membership); the database notification re-checks feeds and sockets.
func (s *Service) changed() { s.orgs.Resolver().InvalidateAll() }

// ---- reads ---------------------------------------------------------------------------

// List returns the groups the actor may see: every group for members and
// above, only their own for guests (§4.4).
func (s *Service) List(ctx context.Context, a orgs.Actor) ([]access.GroupInfo, error) {
	snap, err := s.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	r := role(snap, a)
	if r == "" {
		return nil, domain.ErrOrgForbidden
	}
	all, err := s.store.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	if r != access.OrgGuest {
		return all, nil
	}
	out := make([]access.GroupInfo, 0)
	for _, g := range all {
		if snap.GroupRole(a.UserID, g.ID) != "" {
			out = append(out, g)
		}
	}
	return out, nil
}

// Get returns one group the actor may see.
func (s *Service) Get(ctx context.Context, a orgs.Actor, id uuid.UUID) (access.GroupInfo, error) {
	snap, err := s.snapshot(ctx)
	if err != nil {
		return access.GroupInfo{}, err
	}
	if err := s.canSee(snap, a, id); err != nil {
		return access.GroupInfo{}, err
	}
	return s.store.GetGroup(ctx, id)
}

func (s *Service) canSee(snap *access.Snapshot, a orgs.Actor, id uuid.UUID) error {
	if snap.Groups[id] == nil {
		return domain.ErrNotFound
	}
	switch role(snap, a) {
	case "":
		return domain.ErrOrgForbidden
	case access.OrgGuest:
		if snap.GroupRole(a.UserID, id) == "" {
			return domain.ErrNotFound
		}
	}
	return nil
}

// Members lists a group's members.
func (s *Service) Members(ctx context.Context, a orgs.Actor, id uuid.UUID) ([]access.GroupMemberRow, error) {
	snap, err := s.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.canSee(snap, a, id); err != nil {
		return nil, err
	}
	return s.store.GroupMembers(ctx, id)
}

// UserGroups lists a user's groups (GET /api/me/groups, admin).
func (s *Service) UserGroups(ctx context.Context, user uuid.UUID) ([]access.UserGroup, error) {
	return s.store.UserGroups(ctx, user)
}

// ---- tree ------------------------------------------------------------------------------

// CreateInput is POST /api/groups.
type CreateInput struct {
	Slug        string
	Name        string
	ParentID    *uuid.UUID
	Description string
}

// Create adds a group: a root by an org admin, a sub-group by an org
// admin or an owner of the parent (§4.3). A parent owner who creates a
// sub-group becomes its first owner.
func (s *Service) Create(ctx context.Context, a orgs.Actor, in CreateInput) (access.GroupInfo, error) {
	snap, err := s.snapshot(ctx)
	if err != nil {
		return access.GroupInfo{}, err
	}
	in.Slug = strings.TrimSpace(in.Slug)
	in.Name = strings.TrimSpace(in.Name)
	if !orgs.ValidSlug(in.Slug) {
		return access.GroupInfo{}, invalid("slug", "must match [a-z0-9][a-z0-9-]{0,62}")
	}
	if in.Name == "" || len(in.Name) > 200 {
		return access.GroupInfo{}, invalid("name", "required, at most 200 characters")
	}
	if len(in.Description) > 2000 {
		return access.GroupInfo{}, invalid("description", "at most 2000 characters")
	}
	admin := isAdmin(snap, a)
	var firstOwner *uuid.UUID
	if !admin {
		if in.ParentID == nil || snap.GroupRole(a.UserID, *in.ParentID) != access.GroupOwner || role(snap, a) == access.OrgGuest {
			return access.GroupInfo{}, domain.ErrOrgForbidden
		}
		firstOwner = actorPtr(a)
	}
	g := access.GroupInfo{ID: uuid.New(), Slug: in.Slug, Name: in.Name, ParentID: in.ParentID, Description: in.Description}
	payload := map[string]any{"group_id": g.ID, "slug": g.Slug, "name": g.Name}
	if in.ParentID != nil {
		payload["parent_id"] = *in.ParentID
	}
	entries := []domain.AuditEntry{entry(a, domain.ActionGroupCreate, payload)}
	if firstOwner != nil {
		entries = append(entries, entry(a, domain.ActionGroupMemberAdd, map[string]any{"group_id": g.ID, "user_id": *firstOwner, "role": access.GroupOwner}))
	}
	if err := s.store.CreateGroup(ctx, g, firstOwner, actorPtr(a), entries); err != nil {
		return access.GroupInfo{}, err
	}
	s.changed()
	return s.store.GetGroup(ctx, g.ID)
}

// Update renames a group or edits its description (group owner, org
// admin).
func (s *Service) Update(ctx context.Context, a orgs.Actor, id uuid.UUID, name, description *string) (access.GroupInfo, error) {
	snap, err := s.snapshot(ctx)
	if err != nil {
		return access.GroupInfo{}, err
	}
	if err := s.canSee(snap, a, id); err != nil {
		return access.GroupInfo{}, err
	}
	if !isAdmin(snap, a) && snap.GroupRole(a.UserID, id) != access.GroupOwner {
		return access.GroupInfo{}, domain.ErrOrgForbidden
	}
	payload := map[string]any{"group_id": id}
	if name != nil {
		n := strings.TrimSpace(*name)
		if n == "" || len(n) > 200 {
			return access.GroupInfo{}, invalid("name", "required, at most 200 characters")
		}
		name = &n
		payload["name"] = n
	}
	if description != nil {
		if len(*description) > 2000 {
			return access.GroupInfo{}, invalid("description", "at most 2000 characters")
		}
		payload["description_changed"] = true
	}
	if err := s.store.UpdateGroup(ctx, id, name, description, actorPtr(a), entry(a, domain.ActionGroupUpdate, payload)); err != nil {
		return access.GroupInfo{}, err
	}
	s.changed()
	return s.store.GetGroup(ctx, id)
}

// Reparent moves a group (org admin only, step-up; §4.3, §15.2).
func (s *Service) Reparent(ctx context.Context, a orgs.Actor, id uuid.UUID, parent *uuid.UUID) error {
	snap, err := s.snapshot(ctx)
	if err != nil {
		return err
	}
	if snap.Groups[id] == nil {
		return domain.ErrNotFound
	}
	if !isAdmin(snap, a) {
		return domain.ErrOrgForbidden
	}
	if !a.StepUp {
		return domain.ErrStepUpRequired
	}
	old := snap.Groups[id].ParentID
	payload := map[string]any{"group_id": id, "old_parent_id": old, "new_parent_id": parent}
	if err := s.store.Reparent(ctx, id, parent, actorPtr(a), entry(a, domain.ActionGroupReparent, payload)); err != nil {
		return err
	}
	s.changed()
	return nil
}

// Delete removes a group (org admin, step-up; refused with sub-groups or
// owned books).
func (s *Service) Delete(ctx context.Context, a orgs.Actor, id uuid.UUID) error {
	snap, err := s.snapshot(ctx)
	if err != nil {
		return err
	}
	g := snap.Groups[id]
	if g == nil {
		return domain.ErrNotFound
	}
	if !isAdmin(snap, a) {
		return domain.ErrOrgForbidden
	}
	if !a.StepUp {
		return domain.ErrStepUpRequired
	}
	if err := s.store.DeleteGroup(ctx, id, actorPtr(a), entry(a, domain.ActionGroupDelete, map[string]any{"group_id": id, "slug": g.Slug})); err != nil {
		return err
	}
	s.changed()
	return nil
}

// ---- members -----------------------------------------------------------------------------

var roleRank = map[string]int{access.GroupMember: 1, access.GroupMaintainer: 2, access.GroupOwner: 3}

// SetMember adds a member or changes their role (§4.3): members by group
// owners/maintainers and org admins; maintainer/owner roles by group
// owners and org admins. An org admin adding or raising themselves is a
// self-join: step-up, audit group.self_join, notices. Making anyone an
// owner of a group that owns books needs step-up too.
func (s *Service) SetMember(ctx context.Context, a orgs.Actor, group, user uuid.UUID, newRole string) error {
	if _, ok := roleRank[newRole]; !ok {
		return invalid("role", "owner, maintainer or member")
	}
	snap, err := s.snapshot(ctx)
	if err != nil {
		return err
	}
	if snap.Groups[group] == nil {
		return domain.ErrNotFound
	}
	if snap.OrgRole(user) == "" {
		return invalid("user", "not an org member")
	}
	cur := snap.GroupRole(user, group)
	if cur == newRole {
		return nil
	}
	admin := isAdmin(snap, a)
	mine := ""
	if a.UserID != uuid.Nil {
		mine = snap.GroupRole(a.UserID, group)
	}
	needs := newRole
	if roleRank[cur] > roleRank[needs] {
		needs = cur // demoting a maintainer/owner is a maintainer/owner-level act
	}
	switch {
	case admin:
	case mine == access.GroupOwner:
	case mine == access.GroupMaintainer && needs == access.GroupMember:
	default:
		return domain.ErrOrgForbidden
	}
	selfJoin := a.UserID == user && roleRank[newRole] > roleRank[cur] && mine != access.GroupOwner
	if selfJoin && !a.StepUp {
		return domain.ErrStepUpRequired
	}
	if newRole == access.GroupOwner && !a.StepUp {
		// Owners of a group manage the books it owns.
		if owns, err := s.store.GroupOwnsBooks(ctx, group); err != nil {
			return err
		} else if owns {
			return domain.ErrStepUpRequired
		}
	}
	payload := map[string]any{"group_id": group, "user_id": user, "role": newRole}
	action := domain.ActionGroupMemberAdd
	if cur != "" {
		action = domain.ActionGroupMemberRole
		payload["old_role"] = cur
	}
	entries := []domain.AuditEntry{entry(a, action, payload)}
	if selfJoin {
		entries = append(entries, entry(a, domain.ActionGroupSelfJoin, map[string]any{"group_id": group, "role": newRole, "old_role": cur}))
	}
	if _, err := s.store.SetGroupMember(ctx, group, user, newRole, admin, actorPtr(a), entries); err != nil {
		return err
	}
	s.changed()
	if selfJoin {
		s.selfJoinNotices(ctx, snap, group, a.UserID)
	}
	return nil
}

// RemoveMember removes a membership: the member themselves, group
// owners, maintainers (members only) and org admins. The last owner of a
// group that owns books stays unless an org admin removes them, in which
// case the books move (§4.3, §5.3). A removal that moves a book needs
// step-up.
func (s *Service) RemoveMember(ctx context.Context, a orgs.Actor, group, user uuid.UUID) error {
	snap, err := s.snapshot(ctx)
	if err != nil {
		return err
	}
	if snap.Groups[group] == nil {
		return domain.ErrNotFound
	}
	cur := snap.GroupRole(user, group)
	if cur == "" {
		return domain.ErrNotFound
	}
	admin := isAdmin(snap, a)
	mine := ""
	if a.UserID != uuid.Nil {
		mine = snap.GroupRole(a.UserID, group)
	}
	switch {
	case admin, a.UserID == user, mine == access.GroupOwner:
	case mine == access.GroupMaintainer && cur == access.GroupMember:
	default:
		return domain.ErrOrgForbidden
	}
	moved, err := s.store.RemoveGroupMember(ctx, group, user, admin, actorPtr(a), func(prev string, moved []access.OwnerTransfer) ([]domain.AuditEntry, error) {
		if len(moved) > 0 && !a.StepUp {
			return nil, domain.ErrStepUpRequired // someone else becomes a book's owner
		}
		out := []domain.AuditEntry{entry(a, domain.ActionGroupMemberRemove, map[string]any{"group_id": group, "user_id": user, "old_role": prev})}
		for _, m := range moved {
			e := entry(a, domain.ActionVaultOwnerAutoMove, map[string]any{
				"vault_id": m.VaultID, "owner_old": m.OldOwner, "owner_new": m.NewOwner, "reason": "left_group",
			})
			vid := m.VaultID
			e.VaultID = &vid
			out = append(out, e)
		}
		return out, nil
	})
	if err != nil {
		return err
	}
	s.changed()
	s.orgs.Moved(moved)
	return nil
}

// selfJoinNotices tells the group's owners and the Admins of every book
// the group's grants reach (§4.3).
func (s *Service) selfJoinNotices(ctx context.Context, snap *access.Snapshot, group, actor uuid.UUID) {
	if s.notify != nil {
		var owners []uuid.UUID
		for u, gs := range snap.Memberships {
			if gs[group] == access.GroupOwner && u != actor {
				owners = append(owners, u)
			}
		}
		if len(owners) > 0 {
			s.notify.UserNotice(owners, "group_self_join", map[string]any{"group_id": group, "actor": actor})
		}
	}
	books, err := s.store.GroupGrantBooks(ctx, group, snap.Ancestors(group))
	if err != nil {
		return
	}
	for _, b := range books {
		s.orgs.NoticeBookAdmins(ctx, b, actor, "group_self_join")
	}
}
