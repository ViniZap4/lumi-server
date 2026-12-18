package admin

import (
	"context"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/webhooks"
)

// WebhooksAdmin is the server-wide webhook view of docs/SPEC-EVENTS.md
// §11 (*webhooks.Service): every subscription with its host and masked
// path, status and counts, never a URL, a secret, a payload or a note id.
type WebhooksAdmin interface {
	AdminList(ctx context.Context, vaultID *uuid.UUID, status string) ([]webhooks.SubView, error)
	AdminAction(ctx context.Context, actorUser, tokenID *uuid.UUID, ip string, id uuid.UUID, action string) error
	AdminDelete(ctx context.Context, actorUser, tokenID *uuid.UUID, ip string, id uuid.UUID) error
	AdminStats(ctx context.Context) (webhooks.Stats, error)
}

func (h *HTTP) registerWebhooks(v1 fiber.Router) {
	if h.Webhooks == nil {
		return
	}
	v1.Get("/webhooks", h.webhooksList)
	v1.Get("/webhooks/stats", h.webhooksStats)
	v1.Post("/webhooks/:id/pause", h.webhookAction("pause"))
	v1.Post("/webhooks/:id/resume", h.webhookAction("resume"))
	v1.Post("/webhooks/:id/disable", h.webhookAction("disable"))
	v1.Delete("/webhooks/:id", h.webhookDelete)
}

func (h *HTTP) webhooksList(c *fiber.Ctx) error {
	var vault *uuid.UUID
	if raw := c.Query("vault"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			return badRequest(c, "vault", "not a uuid")
		}
		vault = &id
	}
	status := c.Query("status")
	switch status {
	case "", webhooks.StatusActive, webhooks.StatusPaused, webhooks.StatusDisabled:
	default:
		return badRequest(c, "status", "active, paused or disabled")
	}
	items, err := h.Webhooks.AdminList(c.UserContext(), vault, status)
	if err != nil {
		return h.fail(c, err)
	}
	if items == nil {
		items = []webhooks.SubView{}
	}
	return c.JSON(fiber.Map{"items": items})
}

func (h *HTTP) webhooksStats(c *fiber.Ctx) error {
	st, err := h.Webhooks.AdminStats(c.UserContext())
	if err != nil {
		return h.fail(c, err)
	}
	return c.JSON(st)
}

// webhookActor is the admin actor of a webhook action: the panel user of
// an lps_ session, or the lpa_ token.
func webhookActor(c *fiber.Ctx) (*uuid.UUID, *uuid.UUID, string) {
	a := actorOf(c)
	t := tokenOf(c)
	var user *uuid.UUID
	if t.IsSession() && t.UserID != nil {
		u := *t.UserID
		user = &u
	}
	return user, a.TokenID, a.IP
}

// webhookAction pauses, resumes or disables (step-up, audited
// webhook.admin.*; the owner and the book Admins are told).
func (h *HTTP) webhookAction(action string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		if !h.trustStepUp(c) {
			return nil
		}
		id, ok := idParam(c, "id")
		if !ok {
			return notFound(c)
		}
		user, token, ip := webhookActor(c)
		if err := h.Webhooks.AdminAction(c.UserContext(), user, token, ip, id, action); err != nil {
			return h.fail(c, err)
		}
		return c.SendStatus(fiber.StatusNoContent)
	}
}

func (h *HTTP) webhookDelete(c *fiber.Ctx) error {
	if !h.trustStepUp(c) {
		return nil
	}
	id, ok := idParam(c, "id")
	if !ok {
		return notFound(c)
	}
	user, token, ip := webhookActor(c)
	if err := h.Webhooks.AdminDelete(c.UserContext(), user, token, ip, id); err != nil {
		return h.fail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}
