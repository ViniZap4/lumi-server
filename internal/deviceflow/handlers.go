package deviceflow

import (
	"errors"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v2"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Handlers serves the device-flow routes (docs/SPEC-ENTERPRISE.md §11.1).
type Handlers struct {
	svc      *Service
	users    UserLookup
	clientIP func(*fiber.Ctx) string
}

// NewHandlers builds the handlers. clientIP resolves the client address
// (honouring trusted proxies); nil uses the socket address.
func NewHandlers(svc *Service, clientIP func(*fiber.Ctx) string) *Handlers {
	if clientIP == nil {
		clientIP = func(c *fiber.Ctx) string { return c.IP() }
	}
	return &Handlers{svc: svc, users: svc.cfg.Users, clientIP: clientIP}
}

// Register mounts the routes; required is the session middleware
// (auth.Required) guarding verify, approve and deny.
func (h *Handlers) Register(r fiber.Router, required fiber.Handler) {
	r.Post("/api/auth/device/code", h.code)
	r.Post("/api/auth/device/token", h.token)
	r.Post("/api/auth/device/verify", required, h.verify)
	r.Post("/api/auth/device/approve", required, h.approve)
	r.Post("/api/auth/device/deny", required, h.deny)
}

func noStore(c *fiber.Ctx) {
	c.Set(fiber.HeaderCacheControl, "no-store")
	c.Set("Pragma", "no-cache")
}

func (h *Handlers) fail(c *fiber.Ctx, err error) error {
	var e *Error
	if errors.As(err, &e) {
		if e.Status == fiber.StatusTooManyRequests {
			c.Set(fiber.HeaderRetryAfter, strconv.Itoa(e.RetryAfter))
		}
		return c.Status(e.Status).JSON(fiber.Map{"error": e.Code})
	}
	h.svc.cfg.Logger.Error().Err(err).Msg("deviceflow: request failed")
	return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
}

func (h *Handlers) code(c *fiber.Ctx) error {
	noStore(c)
	var body struct {
		Client string `json:"client"`
		Label  string `json:"label"`
	}
	if err := c.BodyParser(&body); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_request"})
	}
	g, err := h.svc.Code(c.UserContext(), body.Client, body.Label, h.clientIP(c))
	if err != nil {
		return h.fail(c, err)
	}
	return c.JSON(g)
}

func (h *Handlers) token(c *fiber.Ctx) error {
	noStore(c)
	var body struct {
		DeviceCode string `json:"device_code"`
	}
	if err := c.BodyParser(&body); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_request"})
	}
	sess, err := h.svc.Token(c.UserContext(), body.DeviceCode, h.clientIP(c))
	if err != nil {
		return h.fail(c, err)
	}
	user := fiber.Map{"id": sess.UserID.String()}
	if u, err := h.users.GetByID(c.UserContext(), sess.UserID); err == nil {
		user = fiber.Map{"id": u.ID.String(), "username": u.Username, "display_name": u.DisplayName}
	}
	return c.JSON(fiber.Map{
		"token":      sess.Token,
		"user":       user,
		"expires_at": sess.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

type userCodeReq struct {
	UserCode string `json:"user_code"`
}

func (h *Handlers) session(c *fiber.Ctx) (domain.Session, string, bool) {
	var body userCodeReq
	sess := auth.SessionFromCtx(c)
	if sess == nil {
		_ = c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
		return domain.Session{}, "", false
	}
	if err := c.BodyParser(&body); err != nil {
		_ = c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_request"})
		return domain.Session{}, "", false
	}
	return *sess, body.UserCode, true
}

func (h *Handlers) verify(c *fiber.Ctx) error {
	noStore(c)
	sess, code, ok := h.session(c)
	if !ok {
		return nil
	}
	req, err := h.svc.Verify(c.UserContext(), sess, code)
	if err != nil {
		return h.fail(c, err)
	}
	return c.JSON(fiber.Map{
		"client":     req.Client,
		"label":      req.Label,
		"created_at": req.CreatedAt.UTC().Format(time.RFC3339),
		"requester":  req.Requester,
	})
}

func (h *Handlers) approve(c *fiber.Ctx) error {
	noStore(c)
	sess, code, ok := h.session(c)
	if !ok {
		return nil
	}
	if err := h.svc.Approve(c.UserContext(), sess, code, h.clientIP(c)); err != nil {
		return h.fail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *Handlers) deny(c *fiber.Ctx) error {
	noStore(c)
	sess, code, ok := h.session(c)
	if !ok {
		return nil
	}
	if err := h.svc.Deny(c.UserContext(), sess, code, h.clientIP(c)); err != nil {
		return h.fail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}
