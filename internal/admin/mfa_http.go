package admin

import (
	"errors"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v2"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

type sessionMFAReq struct {
	MFAToken string `json:"mfa_token"`
	Method   string `json:"method"`
	Code     string `json:"code"`
}

// createSessionMFA — POST /admin/v1/session/mfa {mfa_token, method, code},
// no bearer: the second step of a panel login answered mfa_required.
// 201 like POST /session; 401 invalid_code (an attempt spent, counted
// toward the lockout and the per-IP budget), 401 invalid_mfa_token, 423
// account_locked.
func (h *HTTP) createSessionMFA(c *fiber.Ctx) error {
	ip := h.clientIP(c)
	key := limiterKey(ip)
	if ok, wait := h.Limiter.Peek(key); !ok {
		return rateLimited(c, wait)
	}
	var req sessionMFAReq
	if err := decode(c, &req); err != nil {
		return err
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	raw, t, err := h.Service.CreateSessionMFA(c.UserContext(), ipString(ip), c.Get(fiber.HeaderUserAgent), req.MFAToken, req.Method, req.Code)
	switch {
	case err == nil:
		out := tokenRef(t)
		out["token"] = raw
		return c.Status(fiber.StatusCreated).JSON(out)
	case errors.Is(err, domain.ErrRateLimited):
		return rateLimited(c, time.Minute)
	case errors.Is(err, domain.ErrAccountLocked):
		var locked *domain.AccountLockedError
		secs := 60
		if errors.As(err, &locked) {
			secs = locked.RetryAfterSeconds()
		}
		c.Set(fiber.HeaderRetryAfter, strconv.Itoa(secs))
		return c.Status(fiber.StatusLocked).JSON(fiber.Map{"error": "account_locked", "retry_after": secs})
	case errors.Is(err, domain.ErrMFAInvalidCode), errors.Is(err, domain.ErrMFATokenInvalid),
		errors.Is(err, domain.ErrInvalidCredentials):
		if ok, wait := h.Limiter.Allow(key); !ok {
			return rateLimited(c, wait)
		}
		var coded *domain.CodedError
		if errors.As(err, &coded) {
			return errorJSON(c, coded.Status, coded.Code, "")
		}
		return errorJSON(c, fiber.StatusUnauthorized, "invalid_credentials", "")
	case errors.Is(err, errSessionLoginOff):
		return errorJSON(c, fiber.StatusNotFound, "not_found", "")
	}
	return h.internal(c, err)
}

type stepUpReq struct {
	Password string `json:"password"`
	Method   string `json:"method"`
	Code     string `json:"code"`
}

// stepUp — POST /admin/v1/step-up {password, method?, code?} (lps_ only):
// 200 {"expires_at"}; 401 invalid_credentials, 401 mfa_required (the
// admin has a factor and sent no code), 401 invalid_code, 409 for an
// lpa_ token. 5 failures in 10 minutes end the session.
func (h *HTTP) stepUp(c *fiber.Ctx) error {
	var req stepUpReq
	if err := decode(c, &req); err != nil {
		return err
	}
	if req.Password == "" {
		return badRequest(c, "password", "is required")
	}
	exp, err := h.Service.StepUp(c.UserContext(), actorOf(c), tokenOf(c), req.Password, req.Method, req.Code)
	switch {
	case err == nil:
		return c.JSON(fiber.Map{"expires_at": ts(exp)})
	case errors.Is(err, domain.ErrInvalidCredentials):
		return errorJSON(c, fiber.StatusUnauthorized, "invalid_credentials", "")
	case errors.Is(err, domain.ErrMFACodeRequired):
		methods, _ := h.Service.factorMethods(c.UserContext(), tokenOf(c))
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "mfa_required", "methods": methods})
	}
	return h.fail(c, err)
}

type resetMFAReq struct {
	Username string `json:"username"`
}

// resetMFA — POST /admin/v1/users/{id}/mfa/reset {username} (re-typed):
// 200 {"factors": n}. Ends every session of the user and leaves the §7.4
// notice; an lps_ session needs a fresh POST /step-up (428
// step_up_required).
func (h *HTTP) resetMFA(c *fiber.Ctx) error {
	id, ok := pathUUID(c)
	if !ok {
		return errorJSON(c, fiber.StatusNotFound, "not_found", "")
	}
	var req resetMFAReq
	if err := decode(c, &req); err != nil {
		return err
	}
	n, err := h.Service.ResetMFA(c.UserContext(), actorOf(c), tokenOf(c), id, req.Username)
	if errors.Is(err, errMFAOff) {
		return errorJSON(c, fiber.StatusNotFound, "not_found", "")
	}
	if err != nil {
		return h.fail(c, err)
	}
	return c.JSON(fiber.Map{"factors": n})
}
