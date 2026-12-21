package auth

import (
	"errors"
	"strconv"

	"github.com/gofiber/fiber/v2"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

type Handlers struct {
	svc *Service
}

func NewHandlers(svc *Service) *Handlers {
	if svc == nil {
		panic("auth: NewHandlers called with nil Service")
	}
	return &Handlers{svc: svc}
}

// Register attaches the routes documented in SPEC.md "API surface".
func (h *Handlers) Register(app fiber.Router) {
	app.Post("/api/auth/register", h.RegisterHandler)
	app.Post("/api/auth/login", h.Login)
	app.Post("/api/auth/mfa/verify", h.VerifyMFA)
	app.Post("/api/auth/logout", Required(h.svc), h.Logout)
	app.Post("/api/auth/device-links", Required(h.svc), h.IssueDeviceLink)
	app.Post("/api/auth/device-links/redeem", h.RedeemDeviceLink)

	app.Get("/api/users/me", Required(h.svc), h.Me)
	app.Patch("/api/users/me", Required(h.svc), h.UpdateMe)
	app.Post("/api/users/me/password", Required(h.svc), h.ChangePassword)
}

type registerReq struct {
	Username    string `json:"username"`
	Password    string `json:"password"`
	DisplayName string `json:"display_name"`
	Consent     struct {
		TosVersion     string `json:"tos_version"`
		PrivacyVersion string `json:"privacy_version"`
	} `json:"consent"`
	// Client is the optional client kind: web, tui, apple or cli
	// (default). The operations executor derives op:<client> from it.
	Client string `json:"client"`
}

type loginReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
	// Client: see registerReq.Client.
	Client string `json:"client"`
}

type logoutReq struct {
	Scope string `json:"scope"`
}

type issueLinkReq struct {
	Challenge string `json:"challenge"`
	Label     string `json:"label"`
}

type issueLinkResp struct {
	Code      string `json:"code"`
	ExpiresAt string `json:"expires_at"`
}

type redeemLinkReq struct {
	Code     string `json:"code"`
	Verifier string `json:"verifier"`
	Label    string `json:"label"`
	// Client: see registerReq.Client.
	Client string `json:"client"`
}

type updateMeReq struct {
	DisplayName string `json:"display_name"`
}

type changePasswordReq struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

type sessionResp struct {
	Token     string  `json:"token"`
	ExpiresAt string  `json:"expires_at"`
	User      userDTO `json:"user"`
	// Restricted is "mfa_enrolment" for an enrolment-only session
	// (docs/SPEC-ENTERPRISE.md §13.3); absent otherwise.
	Restricted string `json:"restricted,omitempty"`
}

type mfaVerifyReq struct {
	MFAToken string `json:"mfa_token"`
	Method   string `json:"method"`
	Code     string `json:"code"`
}

type userDTO struct {
	ID          string `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
}

func registrationClosed(c *fiber.Ctx) error {
	return errorJSON(c, fiber.StatusForbidden, "registration_closed",
		"public registration is disabled; use an invite link")
}

func (h *Handlers) RegisterHandler(c *fiber.Ctx) error {
	if h.svc.Registration(c.UserContext()) != PolicyOpen {
		return registrationClosed(c)
	}
	var body registerReq
	if err := c.BodyParser(&body); err != nil {
		return errorJSON(c, fiber.StatusBadRequest, "validation_failed", "invalid json body")
	}
	sess, err := h.svc.Register(c.UserContext(), RegisterInput{
		Username:    body.Username,
		Password:    body.Password,
		DisplayName: body.DisplayName,
		Consent: ConsentInput{
			TosVersion:     body.Consent.TosVersion,
			PrivacyVersion: body.Consent.PrivacyVersion,
		},
		IP:        c.IP(),
		UserAgent: c.Get(fiber.HeaderUserAgent),
		Client:    body.Client,
	})
	if errors.Is(err, errRegistrationClosed) {
		return registrationClosed(c)
	}
	if err != nil {
		var locked *domain.AccountLockedError
		if errors.As(err, &locked) {
			return accountLocked(c, locked)
		}
		return mapServiceErr(c, err)
	}
	user, err := h.svc.users.GetByID(c.UserContext(), sess.UserID)
	if err != nil {
		return c.Status(fiber.StatusCreated).JSON(sessionResp{
			Token:      sess.Token,
			ExpiresAt:  sess.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
			User:       userDTO{ID: sess.UserID.String()},
			Restricted: sess.Restricted,
		})
	}
	return c.Status(fiber.StatusCreated).JSON(sessionResp{
		Token:     sess.Token,
		ExpiresAt: sess.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
		User: userDTO{
			ID:          user.ID.String(),
			Username:    user.Username,
			DisplayName: user.DisplayName,
		},
		Restricted: sess.Restricted,
	})
}

func (h *Handlers) Login(c *fiber.Ctx) error {
	var body loginReq
	if err := c.BodyParser(&body); err != nil {
		return errorJSON(c, fiber.StatusBadRequest, "validation_failed", "invalid json body")
	}
	sess, err := h.svc.Login(c.UserContext(), LoginInput{
		Username:  body.Username,
		Password:  body.Password,
		IP:        c.IP(),
		UserAgent: c.Get(fiber.HeaderUserAgent),
		Client:    body.Client,
	})
	if err != nil {
		var locked *domain.AccountLockedError
		if errors.As(err, &locked) {
			return accountLocked(c, locked)
		}
		var mfa *domain.MFARequiredError
		if errors.As(err, &mfa) {
			return MFARequired(c, mfa)
		}
		return mapServiceErr(c, err)
	}
	return h.sessionOK(c, sess)
}

// MFARequired answers a right password on an account with a factor:
// 401 {"error":"mfa_required","mfa_token":"lmf_…","methods":[…],"expires_at"}.
func MFARequired(c *fiber.Ctx, e *domain.MFARequiredError) error {
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
		"error":      "mfa_required",
		"mfa_token":  e.Token,
		"methods":    e.Methods,
		"expires_at": e.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
	})
}

func (h *Handlers) sessionOK(c *fiber.Ctx, sess domain.Session) error {
	user, err := h.svc.users.GetByID(c.UserContext(), sess.UserID)
	if err != nil {
		return mapServiceErr(c, err)
	}
	return c.Status(fiber.StatusOK).JSON(sessionResp{
		Token:     sess.Token,
		ExpiresAt: sess.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
		User: userDTO{
			ID:          user.ID.String(),
			Username:    user.Username,
			DisplayName: user.DisplayName,
		},
		Restricted: sess.Restricted,
	})
}

// VerifyMFA — POST /api/auth/mfa/verify {mfa_token, method, code}: 200
// with the session; 401 invalid_code (attempt spent), 401
// invalid_mfa_token (unknown, expired, used up), 423 account_locked.
func (h *Handlers) VerifyMFA(c *fiber.Ctx) error {
	var body mfaVerifyReq
	if err := c.BodyParser(&body); err != nil {
		return errorJSON(c, fiber.StatusBadRequest, "validation_failed", "invalid json body")
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	sess, err := h.svc.CompleteMFALogin(c.UserContext(), MFAVerifyInput{
		Token: body.MFAToken, Method: body.Method, Code: body.Code,
		IP: c.IP(), UserAgent: c.Get(fiber.HeaderUserAgent),
	})
	if err != nil {
		var locked *domain.AccountLockedError
		if errors.As(err, &locked) {
			return accountLocked(c, locked)
		}
		return mapServiceErr(c, err)
	}
	return h.sessionOK(c, sess)
}

// Logout ends the caller's session. With {"scope":"device"} it also ends
// every session linked to it by a device link (SPEC-LIVROS §8.1).
func (h *Handlers) Logout(c *fiber.Ctx) error {
	sess := SessionFromCtx(c)
	if sess == nil {
		return errorJSON(c, fiber.StatusUnauthorized, "unauthorized", "")
	}
	var body logoutReq
	if len(c.Body()) > 0 {
		if err := c.BodyParser(&body); err != nil {
			return errorJSON(c, fiber.StatusBadRequest, "validation_failed", "invalid json body")
		}
	}
	switch body.Scope {
	case "", "session":
	case "device":
		if sess.IsExchange() {
			return errorJSON(c, fiber.StatusForbidden, "exchange_forbidden", "")
		}
		if _, err := h.svc.LogoutDevice(c.UserContext(), sess.Token); err != nil {
			return mapServiceErr(c, err)
		}
		return c.Status(fiber.StatusNoContent).Send(nil)
	default:
		return errorJSON(c, fiber.StatusBadRequest, "validation_failed", "scope must be session or device")
	}
	if err := h.svc.Logout(c.UserContext(), sess.Token); err != nil {
		return mapServiceErr(c, err)
	}
	return c.Status(fiber.StatusNoContent).Send(nil)
}

// IssueDeviceLink mints a single-use code for another client of the same
// user on this machine (SPEC-LIVROS §8.4).
func (h *Handlers) IssueDeviceLink(c *fiber.Ctx) error {
	sess := SessionFromCtx(c)
	if sess == nil {
		return errorJSON(c, fiber.StatusUnauthorized, "unauthorized", "")
	}
	var body issueLinkReq
	if err := c.BodyParser(&body); err != nil {
		return errorJSON(c, fiber.StatusBadRequest, "validation_failed", "invalid json body")
	}
	code, exp, err := h.svc.IssueDeviceLink(c.UserContext(), *sess, body.Challenge, body.Label)
	if err != nil {
		return mapServiceErr(c, err)
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.Status(fiber.StatusCreated).JSON(issueLinkResp{
		Code:      code,
		ExpiresAt: exp.UTC().Format("2006-01-02T15:04:05Z07:00"),
	})
}

// RedeemDeviceLink trades a code + PKCE verifier for a new session.
func (h *Handlers) RedeemDeviceLink(c *fiber.Ctx) error {
	var body redeemLinkReq
	if err := c.BodyParser(&body); err != nil {
		return errorJSON(c, fiber.StatusBadRequest, "validation_failed", "invalid json body")
	}
	sess, err := h.svc.RedeemDeviceLinkAs(c.UserContext(), body.Code, body.Verifier, body.Label, body.Client,
		c.IP(), c.Get(fiber.HeaderUserAgent))
	if err != nil {
		var locked *domain.AccountLockedError
		if errors.As(err, &locked) {
			return accountLocked(c, locked)
		}
		return mapServiceErr(c, err)
	}
	user, err := h.svc.users.GetByID(c.UserContext(), sess.UserID)
	if err != nil {
		return mapServiceErr(c, err)
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.Status(fiber.StatusOK).JSON(sessionResp{
		Token:     sess.Token,
		ExpiresAt: sess.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
		User: userDTO{
			ID:          user.ID.String(),
			Username:    user.Username,
			DisplayName: user.DisplayName,
		},
	})
}

func (h *Handlers) Me(c *fiber.Ctx) error {
	user := UserFromCtx(c)
	if user == nil {
		return errorJSON(c, fiber.StatusUnauthorized, "unauthorized", "")
	}
	return c.Status(fiber.StatusOK).JSON(userDTO{
		ID:          user.ID.String(),
		Username:    user.Username,
		DisplayName: user.DisplayName,
	})
}

func (h *Handlers) UpdateMe(c *fiber.Ctx) error {
	user := UserFromCtx(c)
	if user == nil {
		return errorJSON(c, fiber.StatusUnauthorized, "unauthorized", "")
	}
	var body updateMeReq
	if err := c.BodyParser(&body); err != nil {
		return errorJSON(c, fiber.StatusBadRequest, "validation_failed", "invalid json body")
	}
	if err := h.svc.UpdateDisplayName(c.UserContext(), user.ID, body.DisplayName); err != nil {
		return mapServiceErr(c, err)
	}
	updated, err := h.svc.users.GetByID(c.UserContext(), user.ID)
	if err != nil {
		return mapServiceErr(c, err)
	}
	return c.Status(fiber.StatusOK).JSON(userDTO{
		ID:          updated.ID.String(),
		Username:    updated.Username,
		DisplayName: updated.DisplayName,
	})
}

func (h *Handlers) ChangePassword(c *fiber.Ctx) error {
	user := UserFromCtx(c)
	if user == nil {
		return errorJSON(c, fiber.StatusUnauthorized, "unauthorized", "")
	}
	var body changePasswordReq
	if err := c.BodyParser(&body); err != nil {
		return errorJSON(c, fiber.StatusBadRequest, "validation_failed", "invalid json body")
	}
	if err := h.svc.ChangePassword(c.UserContext(), user.ID, body.OldPassword, body.NewPassword); err != nil {
		return mapServiceErr(c, err)
	}
	return c.Status(fiber.StatusNoContent).Send(nil)
}

// accountLocked answers a right password on a locked account:
// 423 {"error":"account_locked","retry_after":<s>} with Retry-After.
func accountLocked(c *fiber.Ctx, e *domain.AccountLockedError) error {
	secs := e.RetryAfterSeconds()
	c.Set(fiber.HeaderRetryAfter, strconv.Itoa(secs))
	return c.Status(fiber.StatusLocked).JSON(fiber.Map{"error": "account_locked", "retry_after": secs})
}

func mapServiceErr(c *fiber.Ctx, err error) error {
	var coded *domain.CodedError
	if errors.As(err, &coded) {
		return errorJSON(c, coded.Status, coded.Code, coded.Detail)
	}
	switch {
	case errors.Is(err, ErrInvalidLink):
		return errorJSON(c, fiber.StatusUnauthorized, "invalid_link", "")
	case errors.Is(err, ErrDeviceLinksDisabled):
		return errorJSON(c, fiber.StatusNotFound, "not_found", "device links are disabled")
	case errors.Is(err, domain.ErrValidation):
		return errorJSON(c, fiber.StatusBadRequest, "validation_failed", err.Error())
	case errors.Is(err, domain.ErrConsentRequired):
		return errorJSON(c, fiber.StatusBadRequest, "consent_required", "")
	case errors.Is(err, domain.ErrInvalidCredentials):
		return errorJSON(c, fiber.StatusUnauthorized, "invalid_credentials", "")
	case errors.Is(err, domain.ErrUnauthorized), errors.Is(err, domain.ErrTokenInvalid):
		return errorJSON(c, fiber.StatusUnauthorized, "unauthorized", "")
	case errors.Is(err, domain.ErrTokenExpired):
		return errorJSON(c, fiber.StatusUnauthorized, "token_expired", "")
	case errors.Is(err, domain.ErrConflict):
		return errorJSON(c, fiber.StatusConflict, "conflict", "")
	case errors.Is(err, domain.ErrRateLimited):
		return errorJSON(c, fiber.StatusTooManyRequests, "rate_limited", "")
	case errors.Is(err, domain.ErrNotFound):
		return errorJSON(c, fiber.StatusNotFound, "not_found", "")
	default:
		return errorJSON(c, fiber.StatusInternalServerError, "internal", "")
	}
}

func errorJSON(c *fiber.Ctx, status int, code, detail string) error {
	body := fiber.Map{"error": code}
	if detail != "" {
		body["detail"] = detail
	}
	return c.Status(status).JSON(body)
}
