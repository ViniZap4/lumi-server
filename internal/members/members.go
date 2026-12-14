// Package members owns vault membership: who is in a vault, what role they
// hold, and the rules for adding/removing them.
package members

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/audit"
	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// MemberJoined is the JOIN-resolved view used by ListForVault.
type MemberJoined struct {
	Member domain.Member
	User   domain.User
	Role   domain.Role
}

// Repo is the persistence boundary for vault_members.
type Repo interface {
	Add(ctx context.Context, m domain.Member) error
	Remove(ctx context.Context, vaultID, userID uuid.UUID) error
	ChangeRole(ctx context.Context, vaultID, userID, newRoleID uuid.UUID) error
	Get(ctx context.Context, vaultID, userID uuid.UUID) (domain.Member, error)
	ListForVault(ctx context.Context, vaultID uuid.UUID) ([]MemberJoined, error)
	IsSoleAdmin(ctx context.Context, vaultID, userID uuid.UUID) (bool, error)
	RoleForUser(ctx context.Context, vaultID, userID uuid.UUID) (domain.Role, error)
}

// VaultOwnerLookup resolves a vault so the owner-protection guards can run.
// Implemented by *pg.VaultStore; wired via SetVaultLookup.
type VaultOwnerLookup interface {
	GetByID(ctx context.Context, id uuid.UUID) (domain.Vault, error)
}

// RoleLookup resolves a role by id so ChangeRole can verify the target
// role's vault and capabilities. Implemented by *pg.RoleStore.
type RoleLookup interface {
	GetByID(ctx context.Context, roleID uuid.UUID) (domain.Role, error)
}

// Service is the business-logic layer.
type Service struct {
	repo          Repo
	audit         audit.Recorder
	vaults        VaultOwnerLookup
	roles         RoleLookup
	grants        capguard.Resolver
	controlNotify ControlPlaneNotifier
	feed          AccessFeed
}

// AccessFeed hears membership changes so the account feed re-resolves the
// affected user's access (vault.access / vault.revoked). Implemented by
// *feed.Broker; must not block.
type AccessFeed interface {
	AccessChanged(vaultID uuid.UUID, userIDs ...uuid.UUID)
}

// SetFeed wires the account feed; nil disables.
func (s *Service) SetFeed(f AccessFeed) { s.feed = f }

func (s *Service) feedAccess(vaultID, userID uuid.UUID) {
	if s.feed != nil {
		s.feed.AccessChanged(vaultID, userID)
	}
}

func NewService(r Repo, a audit.Recorder) *Service {
	if a == nil {
		a = audit.Noop{}
	}
	return &Service{repo: r, audit: a}
}

// SetVaultLookup enables the owner-protection guards (v3 Phase O: the owner
// cannot be removed or demoted below Admin). nil disables — sole-admin
// protection still applies.
func (s *Service) SetVaultLookup(v VaultOwnerLookup) { s.vaults = v }

// SetRoleLookup wires direct role lookup for ChangeRole. When nil the role
// is searched among the vault's member rows (which only finds roles that
// someone already holds).
func (s *Service) SetRoleLookup(r RoleLookup) { s.roles = r }

// SetGrantResolver overrides the resolver used to read the ACTOR's role
// for the no-escalation check (e.g. the federation-aware resolver). nil
// falls back to this service's own repo.
func (s *Service) SetGrantResolver(r capguard.Resolver) { s.grants = r }

func (s *Service) grantResolver() capguard.Resolver {
	if s.grants != nil {
		return s.grants
	}
	return s
}

// lookupRole resolves roleID and verifies it belongs to vaultID.
func (s *Service) lookupRole(ctx context.Context, vaultID, roleID uuid.UUID) (domain.Role, error) {
	if s.roles != nil {
		r, err := s.roles.GetByID(ctx, roleID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return domain.Role{}, fmt.Errorf("%w: role does not belong to vault", domain.ErrValidation)
			}
			return domain.Role{}, err
		}
		if r.VaultID != vaultID {
			return domain.Role{}, fmt.Errorf("%w: role does not belong to vault", domain.ErrValidation)
		}
		return r, nil
	}
	joined, err := s.repo.ListForVault(ctx, vaultID)
	if err != nil {
		return domain.Role{}, err
	}
	for i := range joined {
		if joined[i].Role.ID == roleID && joined[i].Role.VaultID == vaultID {
			return joined[i].Role, nil
		}
	}
	return domain.Role{}, fmt.Errorf("%w: role does not belong to vault", domain.ErrValidation)
}

// ControlPlaneNotifier hears about membership changes so the federation
// control plane can re-push signed state to followers (v3 F3). Must be
// fast/non-blocking; implementations rebuild asynchronously.
type ControlPlaneNotifier interface {
	ControlChanged(vaultID uuid.UUID)
}

// SetControlNotifier wires the federation control plane; nil disables.
func (s *Service) SetControlNotifier(n ControlPlaneNotifier) { s.controlNotify = n }

func (s *Service) notifyControl(vaultID uuid.UUID) {
	if s.controlNotify != nil {
		s.controlNotify.ControlChanged(vaultID)
	}
}

// vaultOwner returns the owner id, or uuid.Nil when the lookup is not wired.
func (s *Service) vaultOwner(ctx context.Context, vaultID uuid.UUID) (uuid.UUID, error) {
	if s.vaults == nil {
		return uuid.Nil, nil
	}
	v, err := s.vaults.GetByID(ctx, vaultID)
	if err != nil {
		return uuid.Nil, err
	}
	return v.OwnerUserID, nil
}

// RoleForUser implements capguard.Resolver.
func (s *Service) RoleForUser(ctx context.Context, vaultID, userID uuid.UUID) (domain.Role, error) {
	return s.repo.RoleForUser(ctx, vaultID, userID)
}

func (s *Service) List(ctx context.Context, vaultID uuid.UUID) ([]MemberJoined, error) {
	return s.repo.ListForVault(ctx, vaultID)
}

// Add is used by the invite-accept flow.
func (s *Service) Add(ctx context.Context, m domain.Member, ip, ua string) error {
	if err := s.repo.Add(ctx, m); err != nil {
		return err
	}
	s.recordAudit(ctx, domain.ActionMemberAdd, m.UserID, m.VaultID, ip, ua, map[string]any{
		"member_user_id": m.UserID.String(),
		"role_id":        m.RoleID.String(),
	})
	s.notifyControl(m.VaultID)
	s.feedAccess(m.VaultID, m.UserID)
	return nil
}

// ChangeRole refuses to demote the sole admin or the vault owner, rejects
// roles from another vault, and enforces no-escalation: a non-owner actor
// may only assign a role whose capabilities they already hold, and may only
// re-role a member whose current role they also cover (so members.manage
// cannot demote an Admin either).
func (s *Service) ChangeRole(
	ctx context.Context,
	vaultID, userID, newRoleID uuid.UUID,
	actorID uuid.UUID,
	ip, ua string,
) error {
	current, err := s.repo.Get(ctx, vaultID, userID)
	if err != nil {
		return err
	}
	if current.RoleID == newRoleID {
		return nil
	}
	newRole, err := s.lookupRole(ctx, vaultID, newRoleID)
	if err != nil {
		return err
	}
	owner, err := s.vaultOwner(ctx, vaultID)
	if err != nil {
		return err
	}
	if owner == uuid.Nil || actorID != owner {
		vault := domain.Vault{ID: vaultID, OwnerUserID: owner}
		if err := capguard.AuthorizeGrant(ctx, s.grantResolver(), vault, actorID, newRole); err != nil {
			return err
		}
		if currentRole, err := s.lookupRole(ctx, vaultID, current.RoleID); err == nil {
			if err := capguard.AuthorizeGrant(ctx, s.grantResolver(), vault, actorID, currentRole); err != nil {
				return err
			}
		} else if !errors.Is(err, domain.ErrValidation) {
			return err
		}
	}
	sole, err := s.repo.IsSoleAdmin(ctx, vaultID, userID)
	if err != nil {
		return err
	}
	if sole || userID == owner {
		// The target must land on the seed Admin role: the sole admin (and
		// always the owner) keeps an Admin-equivalent grant.
		if !(newRole.IsSeed && newRole.Name == "Admin") {
			if userID == owner {
				return ErrOwnerProtection{VaultID: vaultID, UserID: userID}
			}
			return ErrSoleAdminProtection{VaultID: vaultID, UserID: userID}
		}
	}

	if err := s.repo.ChangeRole(ctx, vaultID, userID, newRoleID); err != nil {
		return err
	}
	s.recordAudit(ctx, domain.ActionMemberRoleChange, actorID, vaultID, ip, ua, map[string]any{
		"member_user_id": userID.String(),
		"role_id_old":    current.RoleID.String(),
		"role_id_new":    newRoleID.String(),
	})
	s.notifyControl(vaultID)
	s.feedAccess(vaultID, userID)
	return nil
}

// Remove refuses to remove the sole admin or the vault owner.
func (s *Service) Remove(
	ctx context.Context,
	vaultID, userID uuid.UUID,
	actorID uuid.UUID,
	ip, ua string,
) error {
	if _, err := s.repo.Get(ctx, vaultID, userID); err != nil {
		return err
	}
	owner, err := s.vaultOwner(ctx, vaultID)
	if err != nil {
		return err
	}
	if userID == owner {
		return ErrOwnerProtection{VaultID: vaultID, UserID: userID}
	}
	sole, err := s.repo.IsSoleAdmin(ctx, vaultID, userID)
	if err != nil {
		return err
	}
	if sole {
		return ErrSoleAdminProtection{VaultID: vaultID, UserID: userID}
	}
	// No removing a superior: a non-owner actor (members.manage) may only
	// remove a member whose role they cover. Leaving (self-removal) is
	// always allowed.
	if actorID != userID && (owner == uuid.Nil || actorID != owner) {
		target, err := s.repo.Get(ctx, vaultID, userID)
		if err != nil {
			return err
		}
		targetRole, err := s.lookupRole(ctx, vaultID, target.RoleID)
		if err != nil {
			return fmt.Errorf("%w: cannot resolve the member's role: %v", domain.ErrForbidden, err)
		}
		vault := domain.Vault{ID: vaultID, OwnerUserID: owner}
		if err := capguard.AuthorizeGrant(ctx, s.grantResolver(), vault, actorID, targetRole); err != nil {
			return err
		}
	}
	if err := s.repo.Remove(ctx, vaultID, userID); err != nil {
		return err
	}
	s.recordAudit(ctx, domain.ActionMemberRemove, actorID, vaultID, ip, ua, map[string]any{
		"member_user_id": userID.String(),
	})
	s.notifyControl(vaultID)
	s.feedAccess(vaultID, userID)
	return nil
}

type ErrSoleAdminProtection struct {
	VaultID uuid.UUID
	UserID  uuid.UUID
}

func (e ErrSoleAdminProtection) Error() string {
	return fmt.Sprintf("user %s is the sole admin of vault %s; promote another admin first", e.UserID, e.VaultID)
}

func (e ErrSoleAdminProtection) Unwrap() error { return domain.ErrConflict }

func IsSoleAdminProtection(err error) bool {
	var t ErrSoleAdminProtection
	return errors.As(err, &t)
}

// ErrOwnerProtection is returned when a mutation would strip the vault owner
// of their Admin-equivalent grant (removal, or demotion below Admin). Only
// transfer-ownership changes who the owner is.
type ErrOwnerProtection struct {
	VaultID uuid.UUID
	UserID  uuid.UUID
}

func (e ErrOwnerProtection) Error() string {
	return fmt.Sprintf("user %s owns vault %s; transfer ownership first", e.UserID, e.VaultID)
}

func (e ErrOwnerProtection) Unwrap() error { return domain.ErrConflict }

func IsOwnerProtection(err error) bool {
	var t ErrOwnerProtection
	return errors.As(err, &t)
}

func (s *Service) recordAudit(ctx context.Context, action string, userID, vaultID uuid.UUID, ip, ua string, payload map[string]any) {
	body, err := json.Marshal(payload)
	if err != nil {
		body = []byte(`{}`)
	}
	entry := domain.AuditEntry{Action: action, Payload: body}
	if userID != uuid.Nil {
		uid := userID
		entry.UserID = &uid
	}
	if vaultID != uuid.Nil {
		vid := vaultID
		entry.VaultID = &vid
	}
	if ip != "" {
		entry.IP = &ip
	}
	if ua != "" {
		entry.UserAgent = &ua
	}
	_ = s.audit.Record(ctx, entry)
}

// ---- Handlers --------------------------------------------------------------

type Handlers struct {
	svc      *Service
	resolver capguard.Resolver
}

func NewHandlers(svc *Service, resolver capguard.Resolver) *Handlers {
	return &Handlers{svc: svc, resolver: resolver}
}

func (h *Handlers) Register(r fiber.Router) {
	r.Get("/vaults/:vault/members", h.list)
	r.Patch("/vaults/:vault/members/:user",
		capguard.RequireCapability(h.resolver, domain.CapMembersManage),
		h.changeRole,
	)
	r.Delete("/vaults/:vault/members/:user",
		capguard.RequireCapability(h.resolver, domain.CapMembersManage),
		h.remove,
	)
}

type memberDTO struct {
	VaultID      uuid.UUID            `json:"vault_id"`
	UserID       uuid.UUID            `json:"user_id"`
	Username     string               `json:"username"`
	DisplayName  string               `json:"display_name"`
	RoleID       uuid.UUID            `json:"role_id"`
	RoleName     string               `json:"role_name"`
	Capabilities domain.CapabilitySet `json:"capabilities"`
	IsSeedRole   bool                 `json:"is_seed_role"`
	JoinedAt     string               `json:"joined_at"`
	// InvitedBy names who invited the member (LUMI-21); absent when
	// unknown (every membership before E1), so old payloads are unchanged.
	InvitedBy *uuid.UUID `json:"invited_by,omitempty"`
}

func toMemberDTO(m MemberJoined) memberDTO {
	caps := m.Role.Capabilities
	if caps == nil {
		caps = domain.CapabilitySet{}
	}
	return memberDTO{
		VaultID:      m.Member.VaultID,
		UserID:       m.Member.UserID,
		Username:     m.User.Username,
		DisplayName:  m.User.DisplayName,
		RoleID:       m.Role.ID,
		RoleName:     m.Role.Name,
		Capabilities: caps,
		IsSeedRole:   m.Role.IsSeed,
		JoinedAt:     m.Member.JoinedAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
		InvitedBy:    m.Member.InvitedBy,
	}
}

func (h *Handlers) list(c *fiber.Ctx) error {
	vid, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	if err := capguard.RequireMembership(c, h.resolver, vid); err != nil {
		return nil
	}
	rows, err := h.svc.List(c.UserContext(), vid)
	if err != nil {
		return mapError(c, err)
	}
	out := make([]memberDTO, 0, len(rows))
	for _, r := range rows {
		out = append(out, toMemberDTO(r))
	}
	return c.Status(http.StatusOK).JSON(fiber.Map{"members": out})
}

type changeRoleReq struct {
	RoleID uuid.UUID `json:"role_id"`
}

func (h *Handlers) changeRole(c *fiber.Ctx) error {
	vid, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	uid, err := capguard.WithUserID(c)
	if err != nil {
		return nil
	}
	var req changeRoleReq
	if err := c.BodyParser(&req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	if req.RoleID == uuid.Nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "role_id_required"})
	}
	actor, _ := capguard.UserIDFrom(c)
	if err := h.svc.ChangeRole(c.UserContext(), vid, uid, req.RoleID, actor, c.IP(), string(c.Request().Header.UserAgent())); err != nil {
		return mapError(c, err)
	}
	return c.SendStatus(http.StatusNoContent)
}

func (h *Handlers) remove(c *fiber.Ctx) error {
	vid, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	uid, err := capguard.WithUserID(c)
	if err != nil {
		return nil
	}
	actor, _ := capguard.UserIDFrom(c)
	if err := h.svc.Remove(c.UserContext(), vid, uid, actor, c.IP(), string(c.Request().Header.UserAgent())); err != nil {
		return mapError(c, err)
	}
	return c.SendStatus(http.StatusNoContent)
}

func mapError(c *fiber.Ctx, err error) error {
	switch {
	case IsOwnerProtection(err):
		return c.Status(http.StatusConflict).JSON(fiber.Map{
			"error":   "owner_protected",
			"message": err.Error(),
		})
	case IsSoleAdminProtection(err):
		return c.Status(http.StatusConflict).JSON(fiber.Map{
			"error":   "sole_admin",
			"message": err.Error(),
		})
	case errors.Is(err, domain.ErrNotFound):
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	case errors.Is(err, domain.ErrValidation):
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{
			"error":   "validation_failed",
			"message": err.Error(),
		})
	case errors.Is(err, domain.ErrConflict):
		return c.Status(http.StatusConflict).JSON(fiber.Map{
			"error":   "conflict",
			"message": err.Error(),
		})
	case errors.Is(err, domain.ErrForbidden):
		return c.Status(http.StatusForbidden).JSON(fiber.Map{
			"error":   "forbidden",
			"message": err.Error(),
		})
	default:
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
	}
}
