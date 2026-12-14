package groups

import (
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/access"
	"github.com/ViniZap4/lumi-server/internal/orgs"
)

// Handlers serves the public group routes (§4.4). Session only.
type Handlers struct {
	svc   *Service
	steps *orgs.StepUps
}

func NewHandlers(svc *Service, steps *orgs.StepUps) *Handlers {
	return &Handlers{svc: svc, steps: steps}
}

// Register mounts the routes on the authenticated /api group.
func (h *Handlers) Register(r fiber.Router) {
	r.Get("/groups", h.list)
	r.Post("/groups", h.create)
	r.Get("/me/groups", h.mine)
	r.Get("/groups/:group", h.get)
	r.Patch("/groups/:group", h.update)
	r.Delete("/groups/:group", h.delete)
	r.Get("/groups/:group/members", h.members)
	r.Put("/groups/:group/members/:user", h.setMember)
	r.Delete("/groups/:group/members/:user", h.removeMember)
	r.Post("/groups/:group/parent", h.reparent)
}

// GroupJSON renders a group.
func GroupJSON(g access.GroupInfo) fiber.Map {
	return fiber.Map{
		"id": g.ID, "slug": g.Slug, "name": g.Name, "parent_id": g.ParentID, "depth": g.Depth,
		"description": g.Description, "members": g.Members, "created_at": g.CreatedAt.UTC().Format(time.RFC3339),
	}
}

// MemberJSON renders a group membership.
func MemberJSON(m access.GroupMemberRow) fiber.Map {
	return fiber.Map{
		"user_id": m.UserID, "username": m.Username, "display_name": m.DisplayName, "role": m.Role,
		"manual": m.Manual, "idp": m.IdP, "added_at": m.AddedAt.UTC().Format(time.RFC3339),
	}
}

// UserGroupJSON renders one of a user's groups.
func UserGroupJSON(ug access.UserGroup) fiber.Map {
	m := GroupJSON(ug.Group)
	m["my_role"] = ug.Role
	return m
}

func groupID(c *fiber.Ctx) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Params("group"))
	if err != nil {
		_ = c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_group"})
		return uuid.Nil, false
	}
	return id, true
}

func (h *Handlers) list(c *fiber.Ctx) error {
	a, ok := orgs.ActorFrom(c, h.steps)
	if !ok {
		return nil
	}
	gs, err := h.svc.List(c.UserContext(), a)
	if err != nil {
		return orgs.Fail(c, err)
	}
	out := make([]fiber.Map, 0, len(gs))
	for _, g := range gs {
		out = append(out, GroupJSON(g))
	}
	return c.JSON(fiber.Map{"groups": out})
}

func (h *Handlers) mine(c *fiber.Ctx) error {
	a, ok := orgs.ActorFrom(c, h.steps)
	if !ok {
		return nil
	}
	gs, err := h.svc.UserGroups(c.UserContext(), a.UserID)
	if err != nil {
		return orgs.Fail(c, err)
	}
	out := make([]fiber.Map, 0, len(gs))
	for _, g := range gs {
		out = append(out, UserGroupJSON(g))
	}
	return c.JSON(fiber.Map{"groups": out})
}

// CreateReq is POST /groups.
type CreateReq struct {
	Slug        string     `json:"slug"`
	Name        string     `json:"name"`
	ParentID    *uuid.UUID `json:"parent_id"`
	Description string     `json:"description"`
}

func (h *Handlers) create(c *fiber.Ctx) error {
	a, ok := orgs.ActorFrom(c, h.steps)
	if !ok {
		return nil
	}
	var req CreateReq
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	g, err := h.svc.Create(c.UserContext(), a, CreateInput(req))
	if err != nil {
		return orgs.Fail(c, err)
	}
	return c.Status(fiber.StatusCreated).JSON(GroupJSON(g))
}

func (h *Handlers) get(c *fiber.Ctx) error {
	a, ok := orgs.ActorFrom(c, h.steps)
	if !ok {
		return nil
	}
	id, ok := groupID(c)
	if !ok {
		return nil
	}
	g, err := h.svc.Get(c.UserContext(), a, id)
	if err != nil {
		return orgs.Fail(c, err)
	}
	return c.JSON(GroupJSON(g))
}

// UpdateReq is PATCH /groups/:group.
type UpdateReq struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
}

func (h *Handlers) update(c *fiber.Ctx) error {
	a, ok := orgs.ActorFrom(c, h.steps)
	if !ok {
		return nil
	}
	id, ok := groupID(c)
	if !ok {
		return nil
	}
	var req UpdateReq
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	g, err := h.svc.Update(c.UserContext(), a, id, req.Name, req.Description)
	if err != nil {
		return orgs.Fail(c, err)
	}
	return c.JSON(GroupJSON(g))
}

func (h *Handlers) delete(c *fiber.Ctx) error {
	a, ok := orgs.ActorFrom(c, h.steps)
	if !ok {
		return nil
	}
	id, ok := groupID(c)
	if !ok {
		return nil
	}
	if err := h.svc.Delete(c.UserContext(), a, id); err != nil {
		return orgs.Fail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *Handlers) members(c *fiber.Ctx) error {
	a, ok := orgs.ActorFrom(c, h.steps)
	if !ok {
		return nil
	}
	id, ok := groupID(c)
	if !ok {
		return nil
	}
	ms, err := h.svc.Members(c.UserContext(), a, id)
	if err != nil {
		return orgs.Fail(c, err)
	}
	out := make([]fiber.Map, 0, len(ms))
	for _, m := range ms {
		out = append(out, MemberJSON(m))
	}
	return c.JSON(fiber.Map{"members": out})
}

// RoleReq is PUT /groups/:group/members/:user.
type RoleReq struct {
	Role string `json:"role"`
}

func userID(c *fiber.Ctx) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Params("user"))
	if err != nil {
		_ = c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_user"})
		return uuid.Nil, false
	}
	return id, true
}

func (h *Handlers) setMember(c *fiber.Ctx) error {
	a, ok := orgs.ActorFrom(c, h.steps)
	if !ok {
		return nil
	}
	id, ok := groupID(c)
	if !ok {
		return nil
	}
	user, ok := userID(c)
	if !ok {
		return nil
	}
	var req RoleReq
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	if err := h.svc.SetMember(c.UserContext(), a, id, user, req.Role); err != nil {
		return orgs.Fail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *Handlers) removeMember(c *fiber.Ctx) error {
	a, ok := orgs.ActorFrom(c, h.steps)
	if !ok {
		return nil
	}
	id, ok := groupID(c)
	if !ok {
		return nil
	}
	user, ok := userID(c)
	if !ok {
		return nil
	}
	if err := h.svc.RemoveMember(c.UserContext(), a, id, user); err != nil {
		return orgs.Fail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// ParentReq is POST /groups/:group/parent.
type ParentReq struct {
	ParentID *uuid.UUID `json:"parent_id"`
}

func (h *Handlers) reparent(c *fiber.Ctx) error {
	a, ok := orgs.ActorFrom(c, h.steps)
	if !ok {
		return nil
	}
	id, ok := groupID(c)
	if !ok {
		return nil
	}
	var req ParentReq
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	if err := h.svc.Reparent(c.UserContext(), a, id, req.ParentID); err != nil {
		return orgs.Fail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}
