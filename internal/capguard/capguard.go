// Package capguard centralises the "does this user have this capability in
// this vault" check. It lives in its own package so roles, members, notes,
// invites, and audit handlers all reuse the same logic without importing
// each other.
//
// On a denial we always respond with the same shape:
//
//	{ "error": "capability_missing", "capability": "<cap>" }
//
// — clients use that string to render targeted UI.
package capguard

import (
	"context"
	"errors"
	"fmt"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// userIDKey is the locals key set by the auth middleware once the bearer
// session is resolved.
const userIDKey = "lumi.user_id"

// Resolver returns the role a user holds within a vault. Returns
// domain.ErrNotFound when the user is not a member.
type Resolver interface {
	RoleForUser(ctx context.Context, vaultID, userID uuid.UUID) (domain.Role, error)
}

// Require enforces that the authenticated caller holds cap inside vaultID.
// On denial it writes a 403 JSON body and returns domain.ErrForbidden so
// callers can short-circuit. Membership absence is mapped to forbidden
// (not 404) to avoid leaking which vault IDs exist on the server. A role that
// cannot be read answers 500.
func Require(c *fiber.Ctx, r Resolver, vaultID uuid.UUID, cap domain.Capability) error {
	uid, ok := UserIDFrom(c)
	if !ok {
		return respondForbidden(c, cap)
	}
	role, err := r.RoleForUser(c.UserContext(), vaultID, uid)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return respondForbidden(c, cap)
		}
		return respondInternal(c, err)
	}
	if !role.Capabilities.Has(cap) {
		if role.MirrorReadOnly {
			return respondMirrorReadOnly(c, cap)
		}
		return respondForbidden(c, cap)
	}
	// Agent tokens (docs/SPEC-AI.md §3.2): role ∩ token scope ∩ book
	// ai_policy ceiling, never a hard-floor capability. The auth
	// middleware set the ceiling for this vault; a request whose ceiling
	// is for another vault (or none) is refused.
	if a := AgentFrom(c); a != nil {
		if domain.InAgentHardFloor(cap) {
			return respondAgentForbidden(c, "hard_floor")
		}
		if a.VaultID != vaultID {
			return respondAgentForbidden(c, "book_out_of_scope")
		}
		if !domain.AgentAllows(role.Capabilities, a.Ceiling, cap) {
			return respondForbidden(c, cap)
		}
	}
	setEventActor(c, uid)
	return attachView(c, vaultID, uid, role)
}

// setEventActor records the caller for the book event log
// (docs/SPEC-EVENTS.md §2.2): the user, and the origin `user` or, for an
// agent token, `ai:<runtime>`.
func setEventActor(c *fiber.Ctx, uid uuid.UUID) {
	origin := "user"
	if a := AgentFrom(c); a != nil {
		origin = "ai:" + a.Token.Runtime
	}
	c.SetUserContext(domain.WithEventActor(c.UserContext(), uid, origin))
}

// ViewHook attaches the caller's restricted-folder view (folders.View) to
// the request context once a vault check passed (docs/SPEC-ENTERPRISE.md
// §8.4). Set once at startup; nil = no folder rules anywhere (tests).
var ViewHook func(ctx context.Context, vaultID, userID uuid.UUID, caps domain.CapabilitySet) (context.Context, error)

// ViewVault reports the vault of the view already attached to ctx
// (uuid.Nil = none); set by the hook's package.
var ViewVault func(ctx context.Context) uuid.UUID

// attachView runs ViewHook for the request (once per vault). A failure
// answers 500: a request never proceeds without its filter.
func attachView(c *fiber.Ctx, vaultID, uid uuid.UUID, role domain.Role) error {
	if ViewHook == nil {
		return nil
	}
	ctx := c.UserContext()
	if ViewVault != nil && ViewVault(ctx) == vaultID {
		return nil
	}
	caps := role.Capabilities
	if a := AgentFrom(c); a != nil {
		// An agent sees exactly its owner's view, never more write than
		// its ceiling allows (§6.5).
		keep := domain.CapabilitySet{}
		for _, k := range []domain.Capability{domain.CapNoteRead, domain.CapNoteEdit} {
			if domain.AgentAllows(role.Capabilities, a.Ceiling, k) {
				keep = append(keep, k)
			}
		}
		caps = keep
	}
	next, err := ViewHook(ctx, vaultID, uid, caps)
	if err != nil {
		return respondInternal(c, err)
	}
	c.SetUserContext(next)
	return nil
}

// agentKey is the locals key of the agent context (lpk_ requests only).
const agentKey = "lumi.agent"

// SetAgent marks the request as an agent (`lpk_`) request.
func SetAgent(c *fiber.Ctx, a *domain.AgentContext) { c.Locals(agentKey, a) }

// AgentFrom returns the agent context, nil for a session request.
func AgentFrom(c *fiber.Ctx) *domain.AgentContext {
	a, _ := c.Locals(agentKey).(*domain.AgentContext)
	return a
}

// respondAgentForbidden is the denial of a route or capability no agent
// token may reach.
func respondAgentForbidden(c *fiber.Ctx, reason string) error {
	body := fiber.Map{"error": "agent_forbidden"}
	if reason != "" {
		body["details"] = fiber.Map{"reason": reason}
	}
	_ = c.Status(fiber.StatusForbidden).JSON(body)
	return domain.ErrForbidden
}

// RequireSession refuses agent tokens: the route is for people only.
// Returns domain.ErrForbidden after writing the 403.
func RequireSession(c *fiber.Ctx) error {
	if AgentFrom(c) != nil {
		return respondAgentForbidden(c, "session_only")
	}
	return nil
}

// respondMirrorReadOnly is the denial for a write to a vault this server
// only mirrors (docs/SPEC-ESPELHO-SELADO.md §A6): clients show "somente
// leitura" instead of a missing-permission message.
func respondMirrorReadOnly(c *fiber.Ctx, cap domain.Capability) error {
	body := fiber.Map{"error": "mirror_read_only"}
	if cap != "" {
		body["capability"] = string(cap)
	}
	_ = c.Status(fiber.StatusForbidden).JSON(body)
	return domain.ErrForbidden
}

// RequireMembership checks only that the caller is a member. Used for
// endpoints that any member may read.
func RequireMembership(c *fiber.Ctx, r Resolver, vaultID uuid.UUID) error {
	uid, ok := UserIDFrom(c)
	if !ok {
		return respondForbidden(c, "")
	}
	if a := AgentFrom(c); a != nil && a.VaultID != vaultID {
		return respondAgentForbidden(c, "book_out_of_scope")
	}
	role, err := r.RoleForUser(c.UserContext(), vaultID, uid)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return respondForbidden(c, "")
		}
		return respondInternal(c, err)
	}
	return attachView(c, vaultID, uid, role)
}

// WithVaultID parses the `:vault` URL parameter as a UUID. Returns 400 JSON
// on failure.
func WithVaultID(c *fiber.Ctx) (uuid.UUID, error) {
	raw := c.Params("vault")
	id, err := uuid.Parse(raw)
	if err != nil {
		_ = c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "invalid_vault_id",
			"message": "vault path parameter must be a valid UUID",
		})
		return uuid.Nil, domain.ErrValidation
	}
	return id, nil
}

// WithUserID parses the `:user` URL parameter as a UUID.
func WithUserID(c *fiber.Ctx) (uuid.UUID, error) {
	raw := c.Params("user")
	id, err := uuid.Parse(raw)
	if err != nil {
		_ = c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "invalid_user_id",
			"message": "user path parameter must be a valid UUID",
		})
		return uuid.Nil, domain.ErrValidation
	}
	return id, nil
}

// UserIDFrom retrieves the authenticated user id placed in fiber.Locals by
// the auth middleware.
func UserIDFrom(c *fiber.Ctx) (uuid.UUID, bool) {
	v := c.Locals(userIDKey)
	if v == nil {
		return uuid.Nil, false
	}
	switch t := v.(type) {
	case uuid.UUID:
		return t, true
	case string:
		id, err := uuid.Parse(t)
		if err != nil {
			return uuid.Nil, false
		}
		return id, true
	default:
		return uuid.Nil, false
	}
}

// SetUserID stores the authenticated user id in fiber.Locals. The auth
// middleware should call this once the session is validated.
func SetUserID(c *fiber.Ctx, id uuid.UUID) {
	c.Locals(userIDKey, id)
}

// RequireCapability is a middleware factory: builds a fiber.Handler that
// enforces cap on the vault id parsed from the URL.
func RequireCapability(r Resolver, cap domain.Capability) fiber.Handler {
	return func(c *fiber.Ctx) error {
		vid, err := WithVaultID(c)
		if err != nil {
			return nil
		}
		if err := Require(c, r, vid, cap); err != nil {
			return nil
		}
		return c.Next()
	}
}

// AuthorizeGrant enforces the no-escalation rule for handing out a role
// (invites, role changes): the vault owner may grant any role of the vault;
// everyone else may only grant a role whose capabilities are a subset of
// the role they themselves hold in that vault. The target role must belong
// to the vault. Returns a wrapped domain.ErrValidation for a foreign role
// and domain.ErrForbidden for an escalation attempt or non-member actor.
func AuthorizeGrant(ctx context.Context, r Resolver, vault domain.Vault, actorID uuid.UUID, target domain.Role) error {
	if target.VaultID != vault.ID || vault.ID == uuid.Nil {
		return fmt.Errorf("%w: role does not belong to vault", domain.ErrValidation)
	}
	if actorID != uuid.Nil && actorID == vault.OwnerUserID {
		return nil
	}
	if r == nil {
		return fmt.Errorf("%w: no capability resolver configured", domain.ErrForbidden)
	}
	actorRole, err := r.RoleForUser(ctx, vault.ID, actorID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return fmt.Errorf("%w: actor is not a member of the vault", domain.ErrForbidden)
		}
		return err
	}
	if actorRole.VaultID != uuid.Nil && actorRole.VaultID != vault.ID {
		return fmt.Errorf("%w: actor role does not belong to vault", domain.ErrForbidden)
	}
	if !actorRole.Capabilities.Covers(target.Capabilities) {
		return fmt.Errorf("%w: cannot grant a role with capabilities beyond your own", domain.ErrForbidden)
	}
	return nil
}

// respondInternal answers 500 for access that could not be read. Callers
// return nil once a check failed: with nothing written that is an empty 200,
// which a client takes as success.
func respondInternal(c *fiber.Ctx, err error) error {
	_ = c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
	return err
}

func respondForbidden(c *fiber.Ctx, cap domain.Capability) error {
	body := fiber.Map{"error": "capability_missing"}
	if cap != "" {
		body["capability"] = string(cap)
	}
	_ = c.Status(fiber.StatusForbidden).JSON(body)
	return domain.ErrForbidden
}
