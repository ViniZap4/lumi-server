package vaults

import (
	"context"
	"errors"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Enterprise is the organization layer seen from the vault lifecycle
// (docs/SPEC-ENTERPRISE.md §5; *orgs.Service). Every method is a no-op or
// a refusal when no organization exists, so a server that configures
// nothing behaves as before (§2).
type Enterprise interface {
	// Accessible lists every book the user may reach (memberships,
	// grants, owned groups). Must include ListForUser's result.
	Accessible(ctx context.Context, userID uuid.UUID) ([]domain.Vault, error)
	// AuthorizeCreate checks who may create which kind (§5.2) and
	// normalises the kind ("" = standard).
	AuthorizeCreate(ctx context.Context, userID uuid.UUID, kind string, groupID *uuid.UUID) (string, error)
	// AfterCreate stamps kind/group and writes the group grant (§5.2).
	// grantRole names the seed role of the group grant ("" = Editor).
	AfterCreate(ctx context.Context, v domain.Vault, actor uuid.UUID, grantRole string) error
	// Patch applies the enterprise fields of PATCH /api/vaults/:vault
	// (kind, group_id, read_only) with their own checks (§5.4, §6.4).
	// Returns the feed fields that changed.
	Patch(ctx context.Context, actor uuid.UUID, role domain.Role, v domain.Vault, p EnterprisePatch, ip, ua string) ([]string, error)
	// CheckTransfer refuses an ownership transfer the kind forbids (§5.3).
	CheckTransfer(ctx context.Context, v domain.Vault, newOwner uuid.UUID) error
	// GroupRef names a group for the payload (§5.5).
	GroupRef(ctx context.Context, id uuid.UUID) (*GroupRef, error)
}

// EnterprisePatch holds the optional enterprise fields of a PATCH.
type EnterprisePatch struct {
	Kind     *string
	GroupID  *uuid.UUID
	ReadOnly *bool
	// GrantRole is the seed role of the group grant written when a book
	// becomes a group book.
	GrantRole string
}

// Empty reports whether no enterprise field is set.
func (p EnterprisePatch) Empty() bool { return p.Kind == nil && p.GroupID == nil && p.ReadOnly == nil }

// GroupRef is the "group" object of the payload.
type GroupRef struct {
	ID   uuid.UUID `json:"id"`
	Slug string    `json:"slug"`
	Name string    `json:"name"`
}

// SetEnterprise wires the organization layer; nil keeps the pre-E1
// behaviour.
func (s *Service) SetEnterprise(e Enterprise) { s.ent = e }

// listFor is the vault set ListViews resolves.
func (s *Service) listFor(ctx context.Context, userID uuid.UUID) ([]domain.Vault, error) {
	if s.ent != nil {
		return s.ent.Accessible(ctx, userID)
	}
	return s.repo.ListForUser(ctx, userID)
}

// enterpriseView fills the §5.5 fields when an organization exists.
func (s *Service) enterpriseView(ctx context.Context, v *View) error {
	if s.ent == nil || v.Role.Access == nil || !v.Role.Access.Org {
		return nil
	}
	ev := &EnterpriseView{Kind: v.Vault.BookKind(), Access: AccessDTO{
		Level: v.Role.Access.Level, ReadOnly: v.Role.Access.ReadOnly,
		Via: nonNil(v.Role.Access.Via), Ceilings: nonNil(v.Role.Access.Ceilings),
	}}
	if v.Vault.OwnerGroupID != nil {
		g, err := s.ent.GroupRef(ctx, *v.Vault.OwnerGroupID)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		ev.Group = g
	}
	v.Enterprise = ev
	return nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// EnterpriseView is the §5.5 payload of one book.
type EnterpriseView struct {
	Kind   string
	Group  *GroupRef
	Access AccessDTO
}

// AccessDTO is the "access" object (§5.5).
type AccessDTO struct {
	Level    string   `json:"level"`
	ReadOnly bool     `json:"read_only"`
	Via      []string `json:"via"`
	Ceilings []string `json:"ceilings"`
}

// enterpriseErr renders the coded enterprise refusals; ok=false when err
// is not one.
func enterpriseErr(c *fiber.Ctx, err error) (error, bool) {
	var coded *domain.CodedError
	if errors.As(err, &coded) {
		return c.Status(coded.Status).JSON(fiber.Map{"error": coded.Code}), true
	}
	return nil, false
}

// PatchEnterprise applies kind/group/read-only changes (§5.4, §6.4).
func (s *Service) PatchEnterprise(ctx context.Context, vaultID, actor uuid.UUID, p EnterprisePatch, ip, ua string) error {
	if s.ent == nil {
		return domain.ErrOrgRequired
	}
	v, err := s.repo.GetByID(ctx, vaultID)
	if err != nil {
		return err
	}
	role, err := s.resolver.RoleForUser(ctx, vaultID, actor)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return domain.ErrForbidden
		}
		return err
	}
	if role.MirrorReadOnly {
		return domain.ErrMirrorReadOnly
	}
	fields, err := s.ent.Patch(ctx, actor, role, v, p, ip, ua)
	if err != nil {
		return err
	}
	if len(fields) > 0 {
		s.feedUpdated(vaultID, fields...)
	}
	return nil
}
