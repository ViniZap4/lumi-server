package admin

import (
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/sso"
)

// Access requests of single sign-on (docs/SPEC-ENTERPRISE.md §10.7):
// people who signed in and have no account. Every decision asks a panel
// session for a fresh step-up, like a pre-link, and is audited with it.

const defaultRequestLimit = 50

func (h *HTTP) registerSSORequests(v1 fiber.Router) {
	v1.Get("/sso/requests", h.ssoRequests)
	v1.Post("/sso/requests/:id/approve", h.ssoRequestApprove)
	v1.Post("/sso/requests/:id/link", h.ssoRequestLink)
	v1.Post("/sso/requests/:id/block", h.ssoRequestBlock(true))
	v1.Post("/sso/requests/:id/unblock", h.ssoRequestBlock(false))
	v1.Delete("/sso/requests/:id", h.ssoRequestDelete)
}

func (h *HTTP) ssoRequests(c *fiber.Ctx) error {
	f := sso.RequestFilter{State: c.Query("state", sso.RequestPending)}
	switch f.State {
	case sso.RequestPending, sso.RequestLinking, sso.RequestBlocked:
	default:
		return badRequest(c, "state", "must be pending, linking or blocked")
	}
	var err error
	if f.Limit, err = queryLimit(c, defaultRequestLimit, maxListLimit); err != nil {
		return err
	}
	if f.ProviderID, err = queryUUID(c, "provider_id"); err != nil {
		return err
	}
	if f.Query, err = querySearch(c); err != nil {
		return err
	}
	cur, err := queryCursor(c, "cursor")
	if err != nil {
		return err
	}
	if cur != nil {
		if f.BeforeID, err = uuid.Parse(cur.Key); err != nil {
			return badRequest(c, "cursor", "must be the next cursor of the previous page")
		}
		f.Before = &cur.Time
	}
	p, err := h.Providers.ListAccessRequests(c.UserContext(), f)
	if err != nil {
		return h.ssoFail(c, err)
	}
	var next *string
	if n := len(p.Items); p.More && n > 0 {
		s := encodeCursor(p.Items[n-1].LastSeenAt, p.Items[n-1].ID.String())
		next = &s
	}
	return c.JSON(fiber.Map{"items": p.Items, "next_cursor": next, "pending_total": p.PendingTotal})
}

// ssoDecision reads the id and checks the step-up; when ok is false the
// answer is written.
func (h *HTTP) ssoDecision(c *fiber.Ctx) (id uuid.UUID, ok bool) {
	id, ok = idParam(c, "id")
	if !ok {
		_ = notFound(c)
		return id, false
	}
	return id, h.trustStepUp(c)
}

func (h *HTTP) ssoRequestApprove(c *fiber.Ctx) error {
	id, ok := h.ssoDecision(c)
	if !ok {
		return nil
	}
	var req struct {
		Username string      `json:"username"`
		GroupIDs []uuid.UUID `json:"group_ids"`
	}
	if len(c.Body()) > 0 {
		if err := decode(c, &req); err != nil {
			return err
		}
	}
	u, err := h.Providers.ApproveAccessRequest(c.UserContext(), ssoActor(c), id, req.Username, req.GroupIDs)
	if err != nil {
		return h.ssoFail(c, err)
	}
	return c.JSON(fiber.Map{"user": u})
}

func (h *HTTP) ssoRequestLink(c *fiber.Ctx) error {
	id, ok := h.ssoDecision(c)
	if !ok {
		return nil
	}
	var req struct {
		UserID uuid.UUID `json:"user_id"`
	}
	if err := decode(c, &req); err != nil {
		return err
	}
	l, err := h.Providers.LinkAccessRequest(c.UserContext(), ssoActor(c), id, req.UserID)
	if err != nil {
		return h.ssoFail(c, err)
	}
	return c.JSON(fiber.Map{"user": l.User, "link": fiber.Map{"expires_at": l.ExpiresAt}})
}

func (h *HTTP) ssoRequestBlock(blocked bool) fiber.Handler {
	return func(c *fiber.Ctx) error {
		id, ok := h.ssoDecision(c)
		if !ok {
			return nil
		}
		if err := h.Providers.BlockAccessRequest(c.UserContext(), ssoActor(c), id, blocked); err != nil {
			return h.ssoFail(c, err)
		}
		return c.SendStatus(fiber.StatusNoContent)
	}
}

func (h *HTTP) ssoRequestDelete(c *fiber.Ctx) error {
	id, ok := h.ssoDecision(c)
	if !ok {
		return nil
	}
	if err := h.Providers.DeleteAccessRequest(c.UserContext(), ssoActor(c), id); err != nil {
		return h.ssoFail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}
