package auth

import (
	"context"
	"errors"
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

const (
	HeaderToken      = "X-Lumi-Token"
	HeaderAuthBearer = "Authorization"
	QueryToken       = "token"
)

// queryTokenPathPrefixes is the allow-list for ?token= fallback. Anywhere
// else a query-string token is ignored to prevent leakage via referer/log.
// The v2 WebSocket sync endpoint lives under /api/vaults/.../sync; we
// allow ?token= there because browsers cannot set custom auth headers
// on a WebSocket upgrade. The path-shape check is tightened in
// isQueryTokenAllowed so other /api/ routes still reject the fallback.
var queryTokenPathPrefixes = []string{
	"/api/files/",
	"/ws",
}

// Required returns a middleware that demands a valid session.
func Required(svc *Service) fiber.Handler {
	if svc == nil {
		panic("auth: Required called with nil Service")
	}
	return func(c *fiber.Ctx) error {
		token := extractToken(c)
		if token == "" {
			return unauthorized(c)
		}
		if strings.HasPrefix(token, domain.AgentTokenPrefix) {
			return requireAgent(c, svc, token)
		}
		sess, user, err := svc.validate(c.UserContext(), token)
		if err != nil {
			return mapValidateErr(c, err)
		}
		if sess.Restricted != "" && !RestrictedAllowed(c.Method(), c.Path()) {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "mfa_enrolment_required"})
		}
		// Token-exchange sessions: default-deny route allow-list
		// (docs/SPEC-ENTERPRISE.md §9.12.5).
		if sess.IsExchange() && !ExchangeAllowed(c.Method(), c.Path()) {
			return exchangeForbidden(c)
		}
		bind(c, sess, user)
		return c.Next()
	}
}

// Optional attaches user/session if present, but does not error on miss.
func Optional(svc *Service) fiber.Handler {
	if svc == nil {
		panic("auth: Optional called with nil Service")
	}
	return func(c *fiber.Ctx) error {
		token := extractToken(c)
		// An agent token never binds on an optional route.
		if token == "" || strings.HasPrefix(token, domain.AgentTokenPrefix) {
			return c.Next()
		}
		sess, user, err := svc.Validate(c.UserContext(), token)
		// An exchange session never binds on an optional route: those
		// routes are outside its allow-list (§9.12.5).
		if err != nil || sess.IsExchange() {
			return c.Next()
		}
		bind(c, sess, user)
		return c.Next()
	}
}

// ExtractToken returns the session token from the request (header, bearer,
// or ?token= on the allow-listed WebSocket paths). Exposed for handlers
// that authenticate themselves, e.g. the WS sync upgrade, which must
// complete the upgrade to report auth failures as close codes.
func ExtractToken(c *fiber.Ctx) string { return extractToken(c) }

func extractToken(c *fiber.Ctx) string {
	if t := strings.TrimSpace(c.Get(HeaderToken)); t != "" {
		return t
	}
	if a := strings.TrimSpace(c.Get(HeaderAuthBearer)); a != "" {
		const prefix = "Bearer "
		if len(a) > len(prefix) && strings.EqualFold(a[:len(prefix)], prefix) {
			return strings.TrimSpace(a[len(prefix):])
		}
	}
	if isQueryTokenAllowed(c.Path()) {
		if q := strings.TrimSpace(c.Query(QueryToken)); q != "" {
			return q
		}
	}
	return ""
}

func isQueryTokenAllowed(path string) bool {
	for _, prefix := range queryTokenPathPrefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
		if prefix == "/ws" && (path == "/ws" || strings.HasPrefix(path, "/ws/") || strings.HasPrefix(path, "/ws?")) {
			return true
		}
	}
	// v2 WebSocket sync route: /api/vaults/<uuid>/notes/<id>/sync. Strict
	// suffix + segment match so a stray ?token= on a REST endpoint can't
	// piggyback the allow-list.
	if strings.HasPrefix(path, "/api/vaults/") &&
		strings.Contains(path, "/notes/") &&
		strings.HasSuffix(path, "/sync") {
		return true
	}
	return false
}

func bind(c *fiber.Ctx, sess domain.Session, user domain.User) {
	sCopy := sess
	uCopy := user
	c.Locals(ctxKeySession, &sCopy)
	c.Locals(ctxKeyUser, &uCopy)
	// Also publish to capguard so capability handlers can read the user id
	// without importing this package.
	capguard.SetUserID(c, user.ID)
}

func mapValidateErr(c *fiber.Ctx, err error) error {
	switch {
	case errors.Is(err, domain.ErrTokenExpired):
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "token_expired"})
	case errors.Is(err, domain.ErrTokenInvalid):
		return unauthorized(c)
	case errors.Is(err, domain.ErrMFAEnrolmentRequired):
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "mfa_enrolment_required"})
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"error": "timeout"})
	default:
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
	}
}

func unauthorized(c *fiber.Ctx) error {
	return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
}

// AgentGate authenticates `lpk_` agent tokens (internal/agent,
// docs/SPEC-AI.md). Begin writes the refusal itself and returns ok =
// false; End runs after the handler.
type AgentGate interface {
	Begin(c *fiber.Ctx, token string) (userID uuid.UUID, ok bool)
	End(c *fiber.Ctx)
}

// SetAgentGate enables agent tokens on Required routes. Without it every
// `lpk_` token is 401.
func (s *Service) SetAgentGate(g AgentGate) { s.agent = g }

// requireAgent is Required for an `lpk_` token: only as a Bearer (never
// X-Lumi-Token or ?token=), through the agent gate, bound to its owning
// user with no session.
func requireAgent(c *fiber.Ctx, svc *Service, token string) error {
	if svc.agent == nil || !bearerCarries(c, token) {
		return unauthorized(c)
	}
	uid, ok := svc.agent.Begin(c, token)
	if !ok {
		return nil
	}
	user, err := svc.users.GetByID(c.UserContext(), uid)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		capguard.SetAgent(c, nil)
		return mapValidateErr(c, err)
	}
	if err != nil || user.DisabledAt != nil {
		capguard.SetAgent(c, nil)
		return unauthorized(c)
	}
	uCopy := user
	c.Locals(ctxKeyUser, &uCopy)
	capguard.SetUserID(c, user.ID)
	err = c.Next()
	svc.agent.End(c)
	return err
}

// bearerCarries reports whether token came in the Authorization header.
func bearerCarries(c *fiber.Ctx, token string) bool {
	if strings.TrimSpace(c.Get(HeaderToken)) != "" {
		return false
	}
	a := strings.TrimSpace(c.Get(HeaderAuthBearer))
	const prefix = "Bearer "
	return len(a) > len(prefix) && strings.EqualFold(a[:len(prefix)], prefix) && strings.TrimSpace(a[len(prefix):]) == token
}
