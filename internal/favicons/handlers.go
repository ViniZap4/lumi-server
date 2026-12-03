package favicons

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v2"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/capguard"
)

// Response headers.
const (
	cacheHit  = "private, max-age=86400"
	cacheMiss = "private, max-age=3600"
	headerCSP = "default-src 'none'; sandbox"
)

// Handlers mounts `GET /api/favicons/:host` on the authed /api group.
// Session only: `lpk_` agent tokens are not on the agent allowlist, and
// RequireSession refuses them again as defence in depth.
type Handlers struct {
	svc *Service
}

func NewHandlers(svc *Service) *Handlers { return &Handlers{svc: svc} }

// Register mounts the route on the authed /api group.
func (h *Handlers) Register(r fiber.Router) {
	r.Get("/favicons/:host", h.get)
}

func (h *Handlers) get(c *fiber.Ctx) error {
	if err := capguard.RequireSession(c); err != nil {
		return nil
	}
	u := auth.UserFromCtx(c)
	if u == nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}
	host := NormalizeHost(c.Params("host"))
	if host == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_host"})
	}
	c.Set(fiber.HeaderXContentTypeOptions, "nosniff")
	ic, wait, err := h.svc.Get(c.UserContext(), u.ID, host)
	switch {
	case errors.Is(err, ErrRateLimited):
		secs := int(math.Ceil(wait.Seconds()))
		if secs < 1 {
			secs = 1
		}
		c.Set(fiber.HeaderRetryAfter, strconv.Itoa(secs))
		c.Set(fiber.HeaderCacheControl, "no-store")
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"error": "rate_limited"})
	case err != nil:
		// No icon, blocked host and fetch failure all look the same.
		c.Set(fiber.HeaderCacheControl, cacheMiss)
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "favicon_not_found"})
	}
	sum := sha256.Sum256(ic.Data)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	c.Set(fiber.HeaderETag, etag)
	c.Set(fiber.HeaderCacheControl, cacheHit)
	c.Set(fiber.HeaderContentSecurityPolicy, headerCSP)
	if etagMatch(c.Get(fiber.HeaderIfNoneMatch), etag) {
		return c.SendStatus(fiber.StatusNotModified)
	}
	c.Set(fiber.HeaderContentType, ic.Type)
	return c.Status(fiber.StatusOK).Send(ic.Data)
}

// etagMatch implements If-None-Match's weak comparison.
func etagMatch(header, etag string) bool {
	for _, t := range strings.Split(header, ",") {
		t = strings.TrimPrefix(strings.TrimSpace(t), "W/")
		if t == "*" || t == etag {
			return true
		}
	}
	return false
}
