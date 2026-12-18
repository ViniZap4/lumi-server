package webhooks

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// StepUp reports a fresh step-up on the request's session
// (*orgs.StepUps.FreshSession).
type StepUp interface {
	FreshSession(sess *domain.Session) bool
}

// Handlers mount the public routes (§3, §5, §11 book UI).
type Handlers struct {
	svc      *Service
	resolver capguard.Resolver
	steps    StepUp
}

// NewHandlers builds the handlers.
func NewHandlers(svc *Service, resolver capguard.Resolver, steps StepUp) *Handlers {
	return &Handlers{svc: svc, resolver: resolver, steps: steps}
}

// Register mounts the routes on the authed /api group. Every /webhooks
// route is session only and needs webhook.manage: agent tokens never
// reach them (the route allowlist and the hard floor, §6.3). The pull
// API needs note.read and admits agents (§5).
func (h *Handlers) Register(r fiber.Router) {
	r.Get("/vaults/:vault/events", h.pull)
	r.Get("/vaults/:vault/event-log", h.logGet)
	r.Put("/vaults/:vault/event-log", h.logPut)
	r.Get("/vaults/:vault/webhooks", h.list)
	r.Post("/vaults/:vault/webhooks", h.create)
	r.Get("/vaults/:vault/webhooks/:id", h.get)
	r.Patch("/vaults/:vault/webhooks/:id", h.update)
	r.Delete("/vaults/:vault/webhooks/:id", h.delete)
	r.Post("/vaults/:vault/webhooks/:id/rotate", h.rotate)
	r.Post("/vaults/:vault/webhooks/:id/test", h.test)
	r.Get("/vaults/:vault/webhooks/:id/deliveries", h.deliveries)
	r.Post("/vaults/:vault/webhooks/:id/deliveries/:did/redeliver", h.redeliver)
	r.Post("/vaults/:vault/webhooks/:id/redrive", h.redrive)
}

// gate is the common check of the /webhooks and /event-log routes:
// session only, webhook.manage on the book. ok=false after answering.
func (h *Handlers) gate(c *fiber.Ctx) (uuid.UUID, Actor, bool) {
	vaultID, err := capguard.WithVaultID(c)
	if err != nil {
		return uuid.Nil, Actor{}, false
	}
	if capguard.RequireSession(c) != nil || capguard.Require(c, h.resolver, vaultID, domain.CapWebhookManage) != nil {
		return uuid.Nil, Actor{}, false
	}
	uid, _ := capguard.UserIDFrom(c)
	a := Actor{UserID: uid, IP: c.IP(), UA: string(c.Request().Header.UserAgent())}
	if h.steps != nil {
		a.StepUp = h.steps.FreshSession(auth.SessionFromCtx(c))
	}
	return vaultID, a, true
}

// webhooksGate also answers 404 while webhooks are off on the server,
// after the capability check: a caller without webhook.manage (or on a
// mirror, 403 mirror_read_only) learns nothing about the server's
// configuration.
func (h *Handlers) webhooksGate(c *fiber.Ctx) (uuid.UUID, Actor, bool) {
	vaultID, a, ok := h.gate(c)
	if !ok {
		return uuid.Nil, Actor{}, false
	}
	if !h.svc.Enabled() {
		_ = c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
		return uuid.Nil, Actor{}, false
	}
	return vaultID, a, true
}

func needStepUp(c *fiber.Ctx, a Actor) bool {
	if a.StepUp {
		return false
	}
	_ = fail(c, domain.ErrStepUpRequired)
	return true
}

func subID(c *fiber.Ctx) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		_ = c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
		return uuid.Nil, false
	}
	return id, true
}

func fail(c *fiber.Ctx, err error) error {
	var coded *domain.CodedError
	var resync *ResyncError
	switch {
	case errors.As(err, &coded):
		return c.Status(coded.Status).JSON(fiber.Map{"error": coded.Code})
	case errors.As(err, &resync):
		return c.Status(http.StatusGone).JSON(fiber.Map{"error": "resync_required", "head": resync.Head})
	case errors.Is(err, domain.ErrNotFound):
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	case errors.Is(err, domain.ErrValidation):
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "validation"})
	case errors.Is(err, domain.ErrConflict):
		return c.Status(http.StatusConflict).JSON(fiber.Map{"error": "conflict"})
	case errors.Is(err, domain.ErrForbidden):
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	}
	return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
}

func bad(c *fiber.Ctx) error {
	return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
}

// pull — GET /api/vaults/:vault/events?after=N&limit=500 (§5).
func (h *Handlers) pull(c *fiber.Ctx) error {
	vaultID, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	if capguard.Require(c, h.resolver, vaultID, domain.CapNoteRead) != nil {
		return nil
	}
	var after int64
	if raw := c.Query("after"); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_after"})
		}
		after = n
	}
	limit := PullDefault
	if raw := c.Query("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_limit"})
		}
		limit = n
	}
	page, err := h.svc.Pull(c.UserContext(), vaultID, after, limit)
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(page)
}

func (h *Handlers) logGet(c *fiber.Ctx) error {
	vaultID, _, ok := h.gate(c)
	if !ok {
		return nil
	}
	st, err := h.svc.EventLog(c.UserContext(), vaultID)
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(st)
}

func (h *Handlers) logPut(c *fiber.Ctx) error {
	vaultID, a, ok := h.gate(c)
	if !ok {
		return nil
	}
	var req struct {
		Log *bool `json:"log"`
	}
	if json.Unmarshal(c.Body(), &req) != nil || req.Log == nil {
		return bad(c)
	}
	st, err := h.svc.SetEventLog(c.UserContext(), a, vaultID, *req.Log)
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(st)
}

func (h *Handlers) list(c *fiber.Ctx) error {
	vaultID, _, ok := h.webhooksGate(c)
	if !ok {
		return nil
	}
	items, err := h.svc.List(c.UserContext(), vaultID)
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(fiber.Map{"items": items})
}

func (h *Handlers) create(c *fiber.Ctx) error {
	vaultID, a, ok := h.webhooksGate(c)
	if !ok || needStepUp(c, a) {
		return nil
	}
	var in CreateInput
	if json.Unmarshal(c.Body(), &in) != nil {
		return bad(c)
	}
	out, err := h.svc.Create(c.UserContext(), a, vaultID, in)
	if err != nil {
		return fail(c, err)
	}
	return c.Status(http.StatusCreated).JSON(out)
}

func (h *Handlers) get(c *fiber.Ctx) error {
	vaultID, _, ok := h.webhooksGate(c)
	if !ok {
		return nil
	}
	id, ok := subID(c)
	if !ok {
		return nil
	}
	v, err := h.svc.Get(c.UserContext(), vaultID, id)
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(v)
}

func (h *Handlers) update(c *fiber.Ctx) error {
	vaultID, a, ok := h.webhooksGate(c)
	if !ok {
		return nil
	}
	id, ok := subID(c)
	if !ok {
		return nil
	}
	var in UpdateInput
	if json.Unmarshal(c.Body(), &in) != nil {
		return bad(c)
	}
	// resuming or widening what is sent is a step-up action; pausing is not
	if (in.Status != nil && *in.Status == StatusActive) || in.Types != nil || in.Filter != nil {
		if needStepUp(c, a) {
			return nil
		}
	}
	v, err := h.svc.Update(c.UserContext(), a, vaultID, id, in)
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(v)
}

func (h *Handlers) delete(c *fiber.Ctx) error {
	vaultID, a, ok := h.webhooksGate(c)
	if !ok {
		return nil
	}
	id, ok := subID(c)
	if !ok {
		return nil
	}
	if err := h.svc.Delete(c.UserContext(), a, vaultID, id); err != nil {
		return fail(c, err)
	}
	return c.SendStatus(http.StatusNoContent)
}

func (h *Handlers) rotate(c *fiber.Ctx) error {
	vaultID, a, ok := h.webhooksGate(c)
	if !ok || needStepUp(c, a) {
		return nil
	}
	id, ok := subID(c)
	if !ok {
		return nil
	}
	var req struct {
		OverlapSeconds int64 `json:"overlap_seconds"`
	}
	if len(c.Body()) > 0 && json.Unmarshal(c.Body(), &req) != nil {
		return bad(c)
	}
	out, err := h.svc.Rotate(c.UserContext(), a, vaultID, id, time.Duration(req.OverlapSeconds)*time.Second)
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(out)
}

func (h *Handlers) test(c *fiber.Ctx) error {
	vaultID, a, ok := h.webhooksGate(c)
	if !ok {
		return nil
	}
	id, ok := subID(c)
	if !ok {
		return nil
	}
	r, err := h.svc.Test(c.UserContext(), a, vaultID, id)
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(r)
}

func (h *Handlers) deliveries(c *fiber.Ctx) error {
	vaultID, _, ok := h.webhooksGate(c)
	if !ok {
		return nil
	}
	id, ok := subID(c)
	if !ok {
		return nil
	}
	items, err := h.svc.Deliveries(c.UserContext(), vaultID, id)
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(fiber.Map{"items": items})
}

func (h *Handlers) redeliver(c *fiber.Ctx) error {
	vaultID, a, ok := h.webhooksGate(c)
	if !ok {
		return nil
	}
	id, ok := subID(c)
	if !ok {
		return nil
	}
	did, err := strconv.ParseInt(c.Params("did"), 10, 64)
	if err != nil || did < 1 {
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	}
	if err := h.svc.Redeliver(c.UserContext(), a, vaultID, id, did); err != nil {
		return fail(c, err)
	}
	return c.SendStatus(http.StatusAccepted)
}

func (h *Handlers) redrive(c *fiber.Ctx) error {
	vaultID, a, ok := h.webhooksGate(c)
	if !ok {
		return nil
	}
	id, ok := subID(c)
	if !ok {
		return nil
	}
	var req struct {
		From *int64 `json:"from"`
		To   *int64 `json:"to"`
	}
	if len(c.Body()) > 0 && json.Unmarshal(c.Body(), &req) != nil {
		return bad(c)
	}
	n, err := h.svc.Redrive(c.UserContext(), a, vaultID, id, req.From, req.To)
	if err != nil {
		return fail(c, err)
	}
	return c.Status(http.StatusAccepted).JSON(fiber.Map{"count": n})
}
