package calendar

// HTTP for the dates layer (docs/SPEC-DATES.md §5, §6):
//
//	GET    /api/vaults/:vault/settings   note.read     book settings (defaults applied)
//	PATCH  /api/vaults/:vault/settings   vault.manage  {timezone?, daily?}
//	GET    /api/calendars                session       the user's calendar tokens
//	POST   /api/calendars                session       {name?, books:[ids]} → {token, path, calendar}
//	DELETE /api/calendars/:id            session       revoke
//	GET    /api/calendars/:token.ics     public        the ICS feed (no cookies, rate-limited)
//
// The token routes are for people only: an `lpk_` agent token never
// reaches them (capguard.RequireSession, and they are outside the agent
// route allowlist, SPEC-AI §3.4).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// Feed rate limits.
const (
	FeedPerIPPerMinute    = 60
	FeedPerTokenPerMinute = 30
)

// Handlers serves the routes.
type Handlers struct {
	svc   *Service
	roles capguard.Resolver
	ipRL  *windowLimiter
	tokRL *windowLimiter
	clock func() time.Time
	// ClientIP keys the per-IP limit (c.IP() by default).
	ClientIP func(*fiber.Ctx) string
}

// NewHandlers builds the handlers.
func NewHandlers(svc *Service, roles capguard.Resolver) *Handlers {
	return &Handlers{svc: svc, roles: roles,
		ipRL:     newWindowLimiter(FeedPerIPPerMinute, time.Minute),
		tokRL:    newWindowLimiter(FeedPerTokenPerMinute, time.Minute),
		clock:    time.Now,
		ClientIP: func(c *fiber.Ctx) string { return c.IP() }}
}

// RegisterPublic mounts the feed (before the authenticated /api group).
func (h *Handlers) RegisterPublic(r fiber.Router) {
	r.Get("/api/calendars/:file", h.feed)
}

// Register mounts the authenticated routes.
func (h *Handlers) Register(r fiber.Router) {
	r.Get("/vaults/:vault/settings", h.getSettings)
	r.Patch("/vaults/:vault/settings", h.patchSettings)
	r.Get("/calendars", h.list)
	r.Post("/calendars", h.create)
	r.Delete("/calendars/:id", h.revoke)
}

func mapErr(c *fiber.Ctx, err error) error {
	var inUse *InUseError
	switch {
	case errors.As(err, &inUse):
		return c.Status(http.StatusConflict).JSON(fiber.Map{"error": "in_use", "field": inUse.Field, "in_use": inUse.InUse,
			"message_pt": "Há issues usando um id removido; use issue.remap antes."})
	case errors.Is(err, domain.ErrValidation):
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_request", "message": err.Error()})
	case errors.Is(err, domain.ErrNotFound):
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	case errors.Is(err, domain.ErrConflict):
		return c.Status(http.StatusConflict).JSON(fiber.Map{"error": "too_many_tokens", "message_pt": "Limite de calendários ativos atingido."})
	}
	return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
}

func sessionUser(c *fiber.Ctx) (uuid.UUID, bool) {
	if capguard.RequireSession(c) != nil {
		return uuid.Nil, false
	}
	u := auth.UserFromCtx(c)
	if u == nil {
		_ = c.Status(http.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
		return uuid.Nil, false
	}
	return u.ID, true
}

func decodeStrict(c *fiber.Ctx, v any) bool {
	dec := json.NewDecoder(strings.NewReader(string(c.Body())))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		_ = c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
		return false
	}
	return true
}

// ---- settings --------------------------------------------------------------------

func (h *Handlers) getSettings(c *fiber.Ctx) error {
	vid, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	if err := capguard.Require(c, h.roles, vid, domain.CapNoteRead); err != nil {
		return nil
	}
	v, err := h.svc.Settings(c.UserContext(), vid)
	if err != nil {
		return mapErr(c, err)
	}
	return c.JSON(filterSettings(folders.ForVault(c.UserContext(), vid), v))
}

func (h *Handlers) patchSettings(c *fiber.Ctx) error {
	uid, ok := sessionUser(c)
	if !ok {
		return nil
	}
	vid, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	if err := capguard.Require(c, h.roles, vid, domain.CapVaultManage); err != nil {
		return nil
	}
	var p SettingsPatch
	if !decodeStrict(c, &p) {
		return nil
	}
	if fv := folders.ForVault(c.UserContext(), vid); fv.Restricted() {
		cur, err := h.svc.Settings(c.UserContext(), vid)
		if err != nil {
			return mapErr(c, err)
		}
		if !guardPatch(fv, cur, &p) {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "folder_denied"})
		}
	}
	v, err := h.svc.UpdateSettings(c.UserContext(), uid, vid, p)
	if err != nil {
		return mapErr(c, err)
	}
	return c.JSON(filterSettings(folders.ForVault(c.UserContext(), vid), v))
}

// ---- tokens ----------------------------------------------------------------------

func (h *Handlers) list(c *fiber.Ctx) error {
	uid, ok := sessionUser(c)
	if !ok {
		return nil
	}
	ts, err := h.svc.List(c.UserContext(), uid)
	if err != nil {
		return mapErr(c, err)
	}
	out := make([]TokenView, 0, len(ts))
	for _, t := range ts {
		out = append(out, ViewOf(t))
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.JSON(fiber.Map{"calendars": out})
}

func (h *Handlers) create(c *fiber.Ctx) error {
	uid, ok := sessionUser(c)
	if !ok {
		return nil
	}
	var req struct {
		Name  string      `json:"name"`
		Books []uuid.UUID `json:"books"`
	}
	if !decodeStrict(c, &req) {
		return nil
	}
	secret, t, err := h.svc.Create(c.UserContext(), uid, req.Name, req.Books)
	if err != nil {
		return mapErr(c, err)
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.Status(http.StatusCreated).JSON(fiber.Map{"token": secret, "path": FeedPath(secret), "calendar": ViewOf(t)})
}

func (h *Handlers) revoke(c *fiber.Ctx) error {
	uid, ok := sessionUser(c)
	if !ok {
		return nil
	}
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	}
	if err := h.svc.Revoke(c.UserContext(), uid, id); err != nil {
		return mapErr(c, err)
	}
	return c.SendStatus(http.StatusNoContent)
}

// ---- feed --------------------------------------------------------------------------

// feedHeaders: private cache for 5 minutes, no cookies, no referrer.
func feedHeaders(c *fiber.Ctx) {
	c.Set(fiber.HeaderCacheControl, "private, max-age=300")
	c.Set(fiber.HeaderXContentTypeOptions, "nosniff")
	c.Set(fiber.HeaderReferrerPolicy, "no-referrer")
	c.Set(fiber.HeaderContentSecurityPolicy, "default-src 'none'; sandbox")
	c.Set("X-Robots-Tag", "noindex, nofollow")
	c.Response().Header.Del(fiber.HeaderSetCookie)
}

func (h *Handlers) fail(c *fiber.Ctx, status int, code string) error {
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.Status(status).JSON(fiber.Map{"error": code})
}

func (h *Handlers) limited(c *fiber.Ctx, wait time.Duration) error {
	secs := int((wait + time.Second - 1) / time.Second)
	if secs < 1 {
		secs = 1
	}
	c.Set(fiber.HeaderRetryAfter, strconv.Itoa(secs))
	return h.fail(c, http.StatusTooManyRequests, "rate_limited")
}

func (h *Handlers) feed(c *fiber.Ctx) error {
	feedHeaders(c)
	now := h.clock()
	if ok, wait := h.ipRL.allow(h.ClientIP(c), now); !ok {
		return h.limited(c, wait)
	}
	file := c.Params("file")
	if !strings.HasSuffix(file, ".ics") {
		return h.fail(c, http.StatusNotFound, "not_found")
	}
	secret := strings.TrimSuffix(file, ".ics")
	t, err := h.svc.Resolve(c.UserContext(), secret)
	if errors.Is(err, domain.ErrNotFound) {
		return h.fail(c, http.StatusNotFound, "not_found")
	}
	if err != nil { // a 404 makes a calendar app forget the feed
		return h.fail(c, http.StatusServiceUnavailable, "unavailable")
	}
	if ok, wait := h.tokRL.allow(t.ID.String(), now); !ok {
		return h.limited(c, wait)
	}
	body, err := h.svc.Feed(c.UserContext(), t)
	if err != nil {
		return h.fail(c, http.StatusServiceUnavailable, "unavailable")
	}
	sum := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	c.Set(fiber.HeaderETag, etag)
	if inm := c.Get(fiber.HeaderIfNoneMatch); inm != "" && inm == etag {
		return c.SendStatus(http.StatusNotModified)
	}
	c.Set(fiber.HeaderContentType, "text/calendar; charset=utf-8")
	c.Set(fiber.HeaderContentDisposition, `inline; filename="lumi.ics"`)
	return c.Status(http.StatusOK).Send(body)
}

// windowLimiter is a fixed-window counter per key, swept as it goes.
type windowLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	m      map[string]*window
	swept  time.Time
}

type window struct {
	start time.Time
	n     int
}

func newWindowLimiter(limit int, d time.Duration) *windowLimiter {
	return &windowLimiter{limit: limit, window: d, m: map[string]*window{}}
}

func (l *windowLimiter) allow(key string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.swept) > l.window {
		for k, w := range l.m {
			if now.Sub(w.start) >= l.window {
				delete(l.m, k)
			}
		}
		l.swept = now
	}
	w := l.m[key]
	if w == nil || now.Sub(w.start) >= l.window {
		w = &window{start: now}
		l.m[key] = w
	}
	if w.n >= l.limit {
		return false, w.start.Add(l.window).Sub(now)
	}
	w.n++
	return true, 0
}
