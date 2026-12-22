// Package orgs is the organization layer of docs/SPEC-ENTERPRISE.md
// (wave E1): the organization and its roles (§3), book kinds (§5), book
// grants (§6.1), admin visibility of books (§7), org self-add (§7.3),
// step-up for the public privilege actions (§13.4) and the erasure rules
// of §3.1 and §5.3. Groups live in internal/groups; both share the
// effective-access resolver of internal/access.
package orgs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/access"
	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/vaults"
)

// Store is the persistence the service needs (*pg.EnterpriseStore).
type Store interface {
	GetOrg(ctx context.Context) (access.Org, error)
	CreateOrg(ctx context.Context, o access.Org, owners []uuid.UUID, actor *uuid.UUID, e domain.AuditEntry) error
	UpdateOrg(ctx context.Context, name, defaultRole *string, actor *uuid.UUID, e domain.AuditEntry) error
	DeleteOrg(ctx context.Context, actor *uuid.UUID, e domain.AuditEntry) error
	ListOrgMembers(ctx context.Context, q, after string, limit int) ([]access.OrgMemberRow, bool, error)
	SetOrgRole(ctx context.Context, userID uuid.UUID, role string, actor *uuid.UUID, e domain.AuditEntry) (string, error)
	ListBookMeta(ctx context.Context, kind, q, after string, limit int) ([]access.BookMeta, bool, error)
	GetBookMeta(ctx context.Context, vaultID uuid.UUID) (access.BookMeta, error)
	GetGroup(ctx context.Context, id uuid.UUID) (access.GroupInfo, error)
	ListGrants(ctx context.Context, vaultID uuid.UUID) ([]access.GrantRow, error)
	GetGrant(ctx context.Context, vaultID, id uuid.UUID) (access.GrantRow, error)
	FindGrant(ctx context.Context, vaultID uuid.UUID, kind string, subject *uuid.UUID) (access.GrantRow, error)
	PutGrant(ctx context.Context, g access.GrantRow, actor *uuid.UUID, entry func(created bool, prev access.GrantRow) domain.AuditEntry) (access.GrantRow, bool, error)
	DeleteGrant(ctx context.Context, vaultID, id uuid.UUID, actor *uuid.UUID, entry func(access.GrantRow) domain.AuditEntry) error
	PersonalBlocker(ctx context.Context, vaultID uuid.UUID) (string, error)
	SetBookKind(ctx context.Context, vaultID uuid.UUID, kind string, group *uuid.UUID, actor *uuid.UUID, e domain.AuditEntry) error
	SetReadOnly(ctx context.Context, vaultID uuid.UUID, readOnly bool, actor *uuid.UUID, e domain.AuditEntry) error
	ChangeBookMember(ctx context.Context, vaultID, userID uuid.UUID, roleID, actor *uuid.UUID, decide func(access.BookMemberState) (*domain.AuditEntry, error)) (access.BookMemberState, error)
	BookNames(ctx context.Context, ids []uuid.UUID, user uuid.UUID, q, afterSlug string, afterID uuid.UUID, limit int) ([]access.BookName, bool, error)
	UserDirectRoles(ctx context.Context, userID uuid.UUID) (map[uuid.UUID]domain.Role, error)
	RoleByName(ctx context.Context, vaultID uuid.UUID, name string) (domain.Role, error)
	RoleByID(ctx context.Context, vaultID, roleID uuid.UUID) (domain.Role, error)
	IsFederated(ctx context.Context, vaultID uuid.UUID) (bool, error)
	MoveOwnedBooks(ctx context.Context, user uuid.UUID, entries func([]access.OwnerTransfer) []domain.AuditEntry) ([]access.OwnerTransfer, error)
}

// VaultLister lists books by membership or reach (*pg.VaultStore).
type VaultLister interface {
	ListForUser(ctx context.Context, userID uuid.UUID) ([]domain.Vault, error)
	ListAccessible(ctx context.Context, userID uuid.UUID, groups, ancestors, ownedGroups []uuid.UUID, orgGrant bool) ([]domain.Vault, error)
	GetByID(ctx context.Context, id uuid.UUID) (domain.Vault, error)
}

// Notifier carries the notices and vault events that the database
// triggers do not (*feed.Broker). Must not block.
type Notifier interface {
	Notice(vaultID uuid.UUID, users []uuid.UUID, reason string, actor uuid.UUID)
	UserNotice(users []uuid.UUID, reason string, fields map[string]any)
	VaultUpdated(vaultID uuid.UUID, fields ...string)
	AccessChanged(vaultID uuid.UUID, userIDs ...uuid.UUID)
}

// Service is the organization layer.
type Service struct {
	store    Store
	vaults   VaultLister
	resolver *access.Resolver
	notify   Notifier
	steps    *StepUps
	now      func() time.Time

	roleResolver capguard.Resolver
	mirror       func(ctx context.Context, vaultID uuid.UUID) bool

	remoteCheck   func(ctx context.Context, kind, ref string) (string, error)
	remoteChanged func(vaultID uuid.UUID)
}

func NewService(store Store, vaults VaultLister, resolver *access.Resolver, steps *StepUps) *Service {
	if steps == nil {
		steps = NewStepUps()
	}
	return &Service{store: store, vaults: vaults, resolver: resolver, steps: steps, now: time.Now}
}

// SetRoleResolver sets the resolver for the actor's own standing: the
// federation-aware one (mirror clamp, follower control state). Defaults
// to the access resolver.
func (s *Service) SetRoleResolver(r capguard.Resolver) { s.roleResolver = r }

func (s *Service) roles() capguard.Resolver {
	if s.roleResolver != nil {
		return s.roleResolver
	}
	return s.resolver
}

// SetMirrorCheck tells whether a book is a one-way mirror here (nothing
// but reads; docs/SPEC-ESPELHO-SELADO.md).
func (s *Service) SetMirrorCheck(fn func(ctx context.Context, vaultID uuid.UUID) bool) { s.mirror = fn }

func (s *Service) isMirror(ctx context.Context, vaultID uuid.UUID) bool {
	return s.mirror != nil && s.mirror(ctx, vaultID)
}

// SetNotifier wires the feed (after the broker exists).
func (s *Service) SetNotifier(n Notifier) { s.notify = n }

// Resolver exposes the access resolver (groups, admin).
func (s *Service) Resolver() *access.Resolver { return s.resolver }

// StepUps exposes the step-up marks (groups, auth route).
func (s *Service) StepUps() *StepUps { return s.steps }

// Actor is who performs a change: a user acting through the public API,
// or a server admin through /admin/v1 (who can do everything an org owner
// can, §3.2).
type Actor struct {
	UserID      uuid.UUID // uuid.Nil for an lpa_ token
	ServerAdmin bool
	// StepUp reports a fresh step-up of the session acting, or an lpa_
	// admin token or the host's terminal, which count as stepped up.
	StepUp bool
	IP, UA string
	// AdminToken names the /admin/v1 token or session acting (audit).
	AdminToken *uuid.UUID
}

func (a Actor) ptr() *uuid.UUID {
	if a.UserID == uuid.Nil {
		return nil
	}
	id := a.UserID
	return &id
}

func audit(a Actor, vault *uuid.UUID, action string, payload map[string]any) domain.AuditEntry {
	e := domain.AuditEntry{UserID: a.ptr(), VaultID: vault, Action: action}
	if a.AdminToken != nil {
		if payload == nil {
			payload = map[string]any{}
		}
		payload["actor"] = "admin"
		payload["token_id"] = a.AdminToken.String()
	}
	if payload != nil {
		e.Payload, _ = json.Marshal(payload)
	}
	if a.IP != "" {
		ip := a.IP
		e.IP = &ip
	}
	if a.UA != "" {
		ua := a.UA
		e.UserAgent = &ua
	}
	return e
}

// orgRole is the actor's org role; a server admin acts as an owner.
func orgRole(snap *access.Snapshot, a Actor) string {
	if a.ServerAdmin {
		return access.OrgOwner
	}
	return snap.OrgRole(a.UserID)
}

func isOrgAdmin(snap *access.Snapshot, a Actor) bool {
	r := orgRole(snap, a)
	return r == access.OrgOwner || r == access.OrgAdmin
}

// ---- organization --------------------------------------------------------------------

// OrgView is GET /api/org.
type OrgView struct {
	Org    access.Org
	MyRole string
}

// Org returns the organization as the user sees it (any org member).
func (s *Service) Org(ctx context.Context, user uuid.UUID) (OrgView, error) {
	snap, err := s.resolver.Snapshot(ctx)
	if err != nil {
		return OrgView{}, err
	}
	if !snap.Exists || snap.OrgRole(user) == "" {
		return OrgView{}, domain.ErrNotFound
	}
	o, err := s.store.GetOrg(ctx)
	if err != nil {
		return OrgView{}, err
	}
	return OrgView{Org: o, MyRole: snap.OrgRole(user)}, nil
}

// GetOrg reads the organization (admin API).
func (s *Service) GetOrg(ctx context.Context) (access.Org, error) { return s.store.GetOrg(ctx) }

// CreateOrgInput is POST /admin/v1/org.
type CreateOrgInput struct {
	Name               string
	Slug               string
	DefaultRole        string
	AuditRetentionDays int
	Owners             []uuid.UUID
}

var slugRE = func(s string) bool {
	if len(s) < 1 || len(s) > 63 {
		return false
	}
	for i, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || (r == '-' && i > 0)
		if !ok {
			return false
		}
	}
	return true
}

// ValidSlug reports the §4.1 slug shape ([a-z0-9][a-z0-9-]{0,62}).
func ValidSlug(s string) bool { return slugRE(s) }

func invalid(field, detail string) error {
	return fmt.Errorf("%w: %s: %s", domain.ErrValidation, field, detail)
}

// CreateOrg creates the organization (§3.1).
func (s *Service) CreateOrg(ctx context.Context, a Actor, in CreateOrgInput) (access.Org, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 200 {
		return access.Org{}, invalid("name", "required, at most 200 characters")
	}
	if !ValidSlug(in.Slug) {
		return access.Org{}, invalid("slug", "must match [a-z0-9][a-z0-9-]{0,62}")
	}
	if in.DefaultRole == "" {
		in.DefaultRole = access.OrgMember
	}
	if in.DefaultRole != access.OrgMember && in.DefaultRole != access.OrgGuest {
		return access.Org{}, invalid("default_role", "member or guest")
	}
	// The retention is asked explicitly (§3.1, §16.2): never defaulted.
	if in.AuditRetentionDays < 30 || in.AuditRetentionDays > 3650 {
		return access.Org{}, invalid("audit_retention_days", "between 30 and 3650")
	}
	if len(in.Owners) == 0 {
		return access.Org{}, invalid("owners", "at least one owner")
	}
	if _, err := s.store.GetOrg(ctx); err == nil {
		return access.Org{}, domain.ErrOrgExists
	} else if !errors.Is(err, domain.ErrNotFound) {
		return access.Org{}, err
	}
	if !a.StepUp { // §15.2
		return access.Org{}, domain.ErrStepUpRequired
	}
	o := access.Org{ID: uuid.New(), Name: in.Name, Slug: in.Slug, DefaultRole: in.DefaultRole, AuditRetentionDays: in.AuditRetentionDays}
	err := s.store.CreateOrg(ctx, o, in.Owners, a.ptr(), audit(a, nil, domain.ActionOrgCreate, map[string]any{
		"org_id": o.ID, "name": o.Name, "slug": o.Slug, "default_role": o.DefaultRole,
		"audit_retention_days": o.AuditRetentionDays, "owners": in.Owners,
	}))
	if err != nil {
		return access.Org{}, err
	}
	return s.store.GetOrg(ctx)
}

// UpdateOrg changes the name (owners) and/or default role.
func (s *Service) UpdateOrg(ctx context.Context, a Actor, name, defaultRole *string) (access.Org, error) {
	snap, err := s.resolver.Snapshot(ctx)
	if err != nil {
		return access.Org{}, err
	}
	if !snap.Exists {
		return access.Org{}, domain.ErrNotFound
	}
	if orgRole(snap, a) != access.OrgOwner {
		return access.Org{}, domain.ErrOrgForbidden
	}
	if name != nil {
		n := strings.TrimSpace(*name)
		if n == "" || len(n) > 200 {
			return access.Org{}, invalid("name", "required, at most 200 characters")
		}
		name = &n
	}
	if defaultRole != nil && *defaultRole != access.OrgMember && *defaultRole != access.OrgGuest {
		return access.Org{}, invalid("default_role", "member or guest")
	}
	payload := map[string]any{}
	if name != nil {
		payload["name"] = *name
	}
	if defaultRole != nil {
		payload["default_role"] = *defaultRole
	}
	if err := s.store.UpdateOrg(ctx, name, defaultRole, a.ptr(), audit(a, nil, domain.ActionOrgUpdate, payload)); err != nil {
		return access.Org{}, err
	}
	return s.store.GetOrg(ctx)
}

// DeleteOrg removes the organization (§3.1; 409 org_in_use).
func (s *Service) DeleteOrg(ctx context.Context, a Actor) error {
	if !a.ServerAdmin {
		return domain.ErrOrgForbidden
	}
	if _, err := s.store.GetOrg(ctx); err != nil {
		return err
	}
	if !a.StepUp { // §15.2
		return domain.ErrStepUpRequired
	}
	return s.store.DeleteOrg(ctx, a.ptr(), audit(a, nil, domain.ActionOrgDelete, nil))
}

// ListMembers lists accounts with their org role (member and above).
func (s *Service) ListMembers(ctx context.Context, a Actor, q, after string, limit int) ([]access.OrgMemberRow, bool, error) {
	snap, err := s.resolver.Snapshot(ctx)
	if err != nil {
		return nil, false, err
	}
	if !snap.Exists {
		return nil, false, domain.ErrNotFound
	}
	switch orgRole(snap, a) {
	case access.OrgOwner, access.OrgAdmin, access.OrgMember:
	default:
		return nil, false, domain.ErrOrgForbidden
	}
	return s.store.ListOrgMembers(ctx, q, after, limit)
}

// SetMemberRole changes an account's org role (§3.3): admins switch
// member↔guest; owners set any role, with step-up when owner/admin is
// involved (§15.2). The last owner stays (409 last_org_owner).
func (s *Service) SetMemberRole(ctx context.Context, a Actor, user uuid.UUID, role string) error {
	switch role {
	case access.OrgOwner, access.OrgAdmin, access.OrgMember, access.OrgGuest:
	default:
		return invalid("role", "owner, admin, member or guest")
	}
	snap, err := s.resolver.Snapshot(ctx)
	if err != nil {
		return err
	}
	if !snap.Exists {
		return domain.ErrNotFound
	}
	cur := snap.OrgRole(user)
	if cur == "" {
		return domain.ErrNotFound
	}
	if cur == role {
		return nil
	}
	privileged := func(r string) bool { return r == access.OrgOwner || r == access.OrgAdmin }
	switch orgRole(snap, a) {
	case access.OrgOwner:
	case access.OrgAdmin:
		if privileged(cur) || privileged(role) {
			return domain.ErrOrgForbidden
		}
	default:
		return domain.ErrOrgForbidden
	}
	if (privileged(cur) || privileged(role)) && !a.StepUp {
		return domain.ErrStepUpRequired
	}
	_, err = s.store.SetOrgRole(ctx, user, role, a.ptr(), audit(a, nil, domain.ActionOrgMemberRole, map[string]any{
		"user_id": user, "old": cur, "new": role,
	}))
	return err
}

// ListBooks lists book metadata for org admins (§7.1).
func (s *Service) ListBooks(ctx context.Context, a Actor, kind, q, after string, limit int) ([]access.BookMeta, bool, error) {
	snap, err := s.resolver.Snapshot(ctx)
	if err != nil {
		return nil, false, err
	}
	if !a.ServerAdmin && (!snap.Exists || !isOrgAdmin(snap, a)) {
		return nil, false, domain.ErrOrgForbidden
	}
	switch kind {
	case "", domain.KindStandard, domain.KindPersonal, domain.KindGroup, domain.KindOrg:
	default:
		return nil, false, invalid("kind", "standard, personal, group or org")
	}
	return s.store.ListBookMeta(ctx, kind, q, after, limit)
}

// SelfAdd makes an org admin a direct member of a group or org book
// (§7.3): step-up, audited, every book Admin notified.
func (s *Service) SelfAdd(ctx context.Context, a Actor, vaultID uuid.UUID, roleID *uuid.UUID, roleName string) error {
	if a.UserID == uuid.Nil {
		return invalid("actor", "self-add needs a user (an lps_ panel session)")
	}
	if s.isMirror(ctx, vaultID) { // first, like every write on a mirror
		return domain.ErrMirrorReadOnly
	}
	snap, err := s.resolver.Snapshot(ctx)
	if err != nil {
		return err
	}
	if !snap.Exists {
		return domain.ErrOrgRequired
	}
	if !isOrgAdmin(snap, a) {
		return domain.ErrOrgForbidden
	}
	var target uuid.UUID // stays nil, no role's id, for an unknown name
	switch {
	case roleID != nil:
		target = *roleID
	case roleName != "":
		r, err := s.store.RoleByName(ctx, vaultID, roleName)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		target = r.ID
	default:
		return invalid("role", "required")
	}
	changed := false
	if _, err := s.store.ChangeBookMember(ctx, vaultID, a.UserID, &target, a.ptr(), func(st access.BookMemberState) (*domain.AuditEntry, error) {
		if err := bookTakesPeople(st); err != nil {
			return nil, err
		}
		switch {
		case st.Kind != domain.KindGroup && st.Kind != domain.KindOrg:
			return nil, domain.ErrBookKind
		case st.Target == nil:
			return nil, domain.ErrUnknownRole
		case st.Current != nil && st.Current.ID == st.Target.ID:
			return nil, nil
		}
		if err := keepsAdmin(st, vaultID, a.UserID); err != nil {
			return nil, err
		}
		if st.Archived {
			return nil, domain.ErrVaultArchived
		}
		if !a.StepUp {
			return nil, domain.ErrStepUpRequired
		}
		changed = true
		e := audit(a, &vaultID, domain.ActionOrgSelfAdd, map[string]any{
			"vault_id": vaultID, "user_id": a.UserID, "role_id": st.Target.ID, "role": st.Target.Name,
		})
		return &e, nil
	}); err != nil {
		return err
	}
	if changed {
		s.memberChanged(ctx, vaultID, a.UserID, a.UserID, ReasonSelfAdd)
	}
	return nil
}

// noticeBookAdmins sends a vault.access notice to every Admin of the book
// except the actor and the others named.
func (s *Service) noticeBookAdmins(ctx context.Context, vaultID, actor uuid.UUID, reason string, except ...uuid.UUID) {
	if s.notify == nil {
		return
	}
	rows, err := s.resolver.MatrixForVault(ctx, vaultID)
	if err != nil {
		return
	}
	var admins []uuid.UUID
	for _, r := range rows {
		if r.Level == "admin" && r.UserID != actor && !slices.Contains(except, r.UserID) {
			admins = append(admins, r.UserID)
		}
	}
	if len(admins) > 0 {
		s.notify.Notice(vaultID, admins, reason, actor)
	}
}

// NoticeBookAdmins is noticeBookAdmins for the groups service.
func (s *Service) NoticeBookAdmins(ctx context.Context, vaultID, actor uuid.UUID, reason string) {
	s.noticeBookAdmins(ctx, vaultID, actor, reason)
}

// ---- erasure (§3.1, §5.3) --------------------------------------------------------------

// BeforeErase refuses erasing the last org owner and moves the group and
// org books the user owns to their next owner.
func (s *Service) BeforeErase(ctx context.Context, user uuid.UUID) error {
	full, err := s.resolver.Snapshot(ctx)
	if err != nil {
		return err
	}
	if !full.Exists {
		return nil
	}
	if full.OrgRole(user) == access.OrgOwner {
		owners := 0
		for _, r := range full.OrgRoles {
			if r == access.OrgOwner {
				owners++
			}
		}
		if owners <= 1 {
			return domain.ErrLastOrgOwner
		}
	}
	moved, err := s.store.MoveOwnedBooks(ctx, user, func(ms []access.OwnerTransfer) []domain.AuditEntry {
		out := make([]domain.AuditEntry, 0, len(ms))
		for _, m := range ms {
			vid := m.VaultID
			out = append(out, audit(Actor{}, &vid, domain.ActionVaultOwnerAutoMove, map[string]any{
				"vault_id": m.VaultID, "owner_old": m.OldOwner, "owner_new": m.NewOwner, "reason": "erasure",
			}))
		}
		return out
	})
	if err != nil {
		return err
	}
	s.Moved(moved)
	return nil
}

// Moved publishes automatic ownership moves (vault.updated{owner}).
func (s *Service) Moved(moved []access.OwnerTransfer) {
	for _, m := range moved {
		s.resolver.InvalidateVault(m.VaultID)
		if s.notify != nil {
			s.notify.VaultUpdated(m.VaultID, "owner")
			s.notify.AccessChanged(m.VaultID, m.NewOwner)
		}
	}
}

// ---- vaults.Enterprise -------------------------------------------------------------------

var _ vaults.Enterprise = (*Service)(nil)

// Accessible lists every book the user may reach.
func (s *Service) Accessible(ctx context.Context, userID uuid.UUID) ([]domain.Vault, error) {
	snap, err := s.resolver.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if !snap.Exists {
		return s.vaults.ListForUser(ctx, userID)
	}
	reach := snap.ReachOf(userID)
	return s.vaults.ListAccessible(ctx, userID, access.IDs(reach.Direct), access.IDs(reach.Inherited), access.IDs(reach.Owned), snap.ReceivesOrgGrants(userID))
}

// AuthorizeCreate applies §5.2.
func (s *Service) AuthorizeCreate(ctx context.Context, userID uuid.UUID, kind string, groupID *uuid.UUID) (string, error) {
	if kind == "" {
		kind = domain.KindStandard
	}
	snap, err := s.resolver.Snapshot(ctx)
	if err != nil {
		return "", err
	}
	role := snap.OrgRole(userID)
	switch kind {
	case domain.KindStandard:
		if groupID != nil {
			return "", invalid("group_id", "only for group books")
		}
		if role == access.OrgGuest {
			return "", domain.ErrOrgForbidden
		}
	case domain.KindPersonal:
		if groupID != nil {
			return "", invalid("group_id", "only for group books")
		}
	case domain.KindGroup:
		if !snap.Exists {
			return "", domain.ErrOrgRequired
		}
		if groupID == nil || snap.Groups[*groupID] == nil {
			return "", domain.ErrUnknownGroup
		}
		gr := snap.GroupRole(userID, *groupID)
		if gr != access.GroupOwner && gr != access.GroupMaintainer && role != access.OrgOwner && role != access.OrgAdmin {
			return "", domain.ErrOrgForbidden
		}
		if role == access.OrgGuest {
			return "", domain.ErrOrgForbidden
		}
	case domain.KindOrg:
		if !snap.Exists {
			return "", domain.ErrOrgRequired
		}
		if groupID != nil {
			return "", invalid("group_id", "only for group books")
		}
		if role != access.OrgOwner && role != access.OrgAdmin {
			return "", domain.ErrOrgForbidden
		}
	default:
		return "", invalid("kind", "standard, personal, group or org")
	}
	return kind, nil
}

// groupGrantRole resolves the seed role of a group book's grant.
func (s *Service) groupGrantRole(ctx context.Context, vaultID uuid.UUID, name string) (domain.Role, error) {
	if name == "" {
		name = "Editor"
	}
	r, err := s.store.RoleByName(ctx, vaultID, name)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return domain.Role{}, domain.ErrUnknownRole
		}
		return domain.Role{}, err
	}
	if !r.IsSeed {
		return domain.Role{}, domain.ErrUnknownRole.WithDetail("grant_role must name a seed role")
	}
	return r, nil
}

// AfterCreate writes the group grant of a new group book (§5.2).
func (s *Service) AfterCreate(ctx context.Context, v domain.Vault, actor uuid.UUID, grantRole string) error {
	if v.BookKind() != domain.KindGroup || v.OwnerGroupID == nil {
		return nil
	}
	role, err := s.groupGrantRole(ctx, v.ID, grantRole)
	if err != nil {
		return err
	}
	a := Actor{UserID: actor}
	return s.putGroupGrant(ctx, a, v.ID, *v.OwnerGroupID, role)
}

func (s *Service) putGroupGrant(ctx context.Context, a Actor, vaultID, group uuid.UUID, role domain.Role) error {
	vid := vaultID
	g := group
	_, _, err := s.store.PutGrant(ctx, access.GrantRow{VaultID: vaultID, SubjectKind: "group", SubjectID: &g, RoleID: role.ID},
		a.ptr(), func(created bool, prev access.GrantRow) domain.AuditEntry {
			action := domain.ActionGrantCreate
			if !created {
				action = domain.ActionGrantUpdate
			}
			return audit(a, &vid, action, map[string]any{
				"vault_id": vaultID, "subject_kind": "group", "subject_id": group, "role_id": role.ID, "role": role.Name,
			})
		})
	return err
}

// Patch applies kind/read-only changes (§5.4, §6.4).
func (s *Service) Patch(ctx context.Context, actor uuid.UUID, role domain.Role, v domain.Vault, p vaults.EnterprisePatch, ip, ua string) ([]string, error) {
	a := Actor{UserID: actor, IP: ip, UA: ua}
	var fields []string
	if p.Kind != nil || p.GroupID != nil {
		changed, err := s.changeKind(ctx, a, role, v, p)
		if err != nil {
			return nil, err
		}
		if changed {
			fields = append(fields, "kind")
		}
	}
	if p.ReadOnly != nil {
		if !role.Capabilities.Has(domain.CapVaultManage) {
			return fields, domain.ErrCapabilityMissing
		}
		if *p.ReadOnly != v.ReadOnly {
			vid := v.ID
			if err := s.store.SetReadOnly(ctx, v.ID, *p.ReadOnly, a.ptr(), audit(a, &vid, domain.ActionVaultReadOnly, map[string]any{
				"vault_id": v.ID, "read_only": *p.ReadOnly,
			})); err != nil {
				return fields, err
			}
			s.resolver.InvalidateVault(v.ID)
			fields = append(fields, "read_only")
		}
	}
	return fields, nil
}

// ChangeKindAdmin is PATCH /admin/v1/vaults/{id} {kind, group_id}: a
// server admin acts as an org owner, never on a personal book (§7.2).
func (s *Service) ChangeKindAdmin(ctx context.Context, a Actor, vaultID uuid.UUID, p vaults.EnterprisePatch) ([]string, error) {
	v, err := s.vaults.GetByID(ctx, vaultID)
	if err != nil {
		return nil, err
	}
	// The admin manages group and org books only (§7.3): a user's standard
	// book is theirs, and turning it into a group book would hand its
	// content to whoever owns that group.
	if k := v.BookKind(); k != domain.KindGroup && k != domain.KindOrg {
		return nil, domain.ErrBookKind
	}
	if s.isMirror(ctx, vaultID) {
		return nil, domain.ErrMirrorReadOnly
	}
	var fields []string
	if p.Kind != nil || p.GroupID != nil {
		admin := domain.Role{VaultID: vaultID, Name: "Admin", Capabilities: domain.CapabilitySet{domain.CapAll}}
		changed, err := s.changeKind(ctx, a, admin, v, p)
		if err != nil {
			return nil, err
		}
		if changed {
			fields = append(fields, "kind")
		}
	}
	if p.ReadOnly != nil && *p.ReadOnly != v.ReadOnly {
		vid := v.ID
		if err := s.store.SetReadOnly(ctx, v.ID, *p.ReadOnly, a.ptr(), audit(a, &vid, domain.ActionVaultReadOnly, map[string]any{
			"vault_id": v.ID, "read_only": *p.ReadOnly,
		})); err != nil {
			return fields, err
		}
		s.resolver.InvalidateVault(v.ID)
		fields = append(fields, "read_only")
	}
	if len(fields) > 0 && s.notify != nil {
		s.notify.VaultUpdated(vaultID, fields...)
	}
	return fields, nil
}

func (s *Service) changeKind(ctx context.Context, a Actor, role domain.Role, v domain.Vault, p vaults.EnterprisePatch) (bool, error) {
	to := v.BookKind()
	if p.Kind != nil {
		to = *p.Kind
	}
	from := v.BookKind()
	snap, err := s.resolver.Snapshot(ctx)
	if err != nil {
		return false, err
	}
	if !a.ServerAdmin && snap.OrgRole(a.UserID) == access.OrgGuest {
		return false, domain.ErrOrgForbidden
	}
	if !role.Capabilities.Has(domain.CapBookKind) {
		return false, domain.ErrCapabilityMissing
	}
	var group *uuid.UUID
	if to == domain.KindGroup {
		group = p.GroupID
		if group == nil {
			group = v.OwnerGroupID
		}
	} else if p.GroupID != nil {
		return false, invalid("group_id", "only for group books")
	}
	sameGroup := (group == nil && v.OwnerGroupID == nil) || (group != nil && v.OwnerGroupID != nil && *group == *v.OwnerGroupID)
	if to == from && sameGroup {
		return false, nil
	}
	if fed, err := s.store.IsFederated(ctx, v.ID); err != nil {
		return false, err
	} else if fed {
		return false, domain.ErrFederatedBook
	}
	admin := isOrgAdmin(snap, a)
	switch to {
	case domain.KindGroup:
		if !snap.Exists {
			return false, domain.ErrOrgRequired
		}
		if from == domain.KindPersonal {
			return false, domain.ErrBookKind.WithDetail("a personal book becomes standard first")
		}
		if group == nil || snap.Groups[*group] == nil {
			return false, domain.ErrUnknownGroup
		}
		gr := snap.GroupRole(a.UserID, *group)
		if !admin && gr != access.GroupOwner && gr != access.GroupMaintainer {
			return false, domain.ErrOrgForbidden
		}
	case domain.KindOrg:
		if !snap.Exists {
			return false, domain.ErrOrgRequired
		}
		if from == domain.KindPersonal {
			return false, domain.ErrBookKind.WithDetail("a personal book becomes standard first")
		}
		if !admin {
			return false, domain.ErrOrgForbidden
		}
	case domain.KindPersonal:
		if from != domain.KindStandard {
			return false, domain.ErrBookKind.WithDetail("only a standard book becomes personal")
		}
		if a.ServerAdmin || a.UserID != v.OwnerUserID {
			return false, domain.ErrOrgForbidden
		}
		why, err := s.store.PersonalBlocker(ctx, v.ID)
		if err != nil {
			return false, err
		}
		if why != "" {
			return false, domain.ErrBookKind.WithDetail("the book still has " + why)
		}
	case domain.KindStandard:
		if from == domain.KindPersonal && a.UserID != v.OwnerUserID {
			return false, domain.ErrOrgForbidden
		}
	default:
		return false, invalid("kind", "standard, personal, group or org")
	}
	// The grant a group book gets is checked like any grant (§6.5 no
	// escalation, §15.2 step-up) before anything changes.
	var grant *domain.Role
	if to == domain.KindGroup && group != nil {
		if _, err := s.store.FindGrant(ctx, v.ID, "group", group); errors.Is(err, domain.ErrNotFound) {
			r, err := s.groupGrantRole(ctx, v.ID, p.GrantRole)
			if err != nil {
				return false, err
			}
			book, err := s.resolver.Book(ctx, v.ID)
			if err != nil {
				return false, err
			}
			actorID := a.UserID
			if a.ServerAdmin {
				actorID = book.Owner
			}
			if err := grantError(access.AuthorizeGrant(snap, book, actorID, role.Capabilities, "group", *group, &r)); err != nil {
				return false, err
			}
			if sensitiveRole(r) && !a.StepUp {
				return false, domain.ErrStepUpRequired
			}
			grant = &r
		} else if err != nil {
			return false, err
		}
	}
	// The owning group's owners and grants decide who reaches the book, so
	// an admin who moves it is a person who just confirmed their password
	// (§15.2). On the public route the actor is the book's own Admin.
	if a.ServerAdmin && !sameGroup {
		if a.UserID == uuid.Nil && a.AdminToken != nil { // an lpa_ token, not the terminal
			return false, domain.ErrSessionRequired
		}
		if !a.StepUp {
			return false, domain.ErrStepUpRequired
		}
	}
	vid := v.ID
	payload := map[string]any{"vault_id": v.ID, "from": from, "to": to}
	if group != nil {
		payload["group_id"] = *group
	}
	if err := s.store.SetBookKind(ctx, v.ID, to, group, a.ptr(), audit(a, &vid, domain.ActionVaultKindChange, payload)); err != nil {
		return false, err
	}
	if grant != nil {
		if err := s.putGroupGrant(ctx, a, v.ID, *group, *grant); err != nil {
			return true, err
		}
	}
	s.resolver.InvalidateVault(v.ID)
	if !sameGroup {
		s.noticeBookAdmins(ctx, v.ID, a.UserID, ReasonGroupChange)
	}
	return true, nil
}

// CheckTransfer applies the recipient rules of §5.3.
func (s *Service) CheckTransfer(ctx context.Context, v domain.Vault, newOwner uuid.UUID) error {
	snap, err := s.resolver.Snapshot(ctx)
	if err != nil {
		return err
	}
	switch v.BookKind() {
	case domain.KindGroup:
		if v.OwnerGroupID == nil || snap.GroupRole(newOwner, *v.OwnerGroupID) == "" {
			return invalid("user_id", "the new owner must be a member of the owning group")
		}
	case domain.KindOrg:
		r := snap.OrgRole(newOwner)
		if r == "" || r == access.OrgGuest {
			return invalid("user_id", "the new owner must be an org member")
		}
	}
	return nil
}

// GroupRef names a group.
func (s *Service) GroupRef(ctx context.Context, id uuid.UUID) (*vaults.GroupRef, error) {
	snap, err := s.resolver.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	g := snap.Groups[id]
	if g == nil {
		return nil, domain.ErrNotFound
	}
	return &vaults.GroupRef{ID: g.ID, Slug: g.Slug, Name: g.Name}, nil
}

// Entry builds an audit row for the actor (groups package).
func Entry(a Actor, vault *uuid.UUID, action string, payload map[string]any) domain.AuditEntry {
	return audit(a, vault, action, payload)
}
