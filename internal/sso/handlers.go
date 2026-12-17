package sso

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// BindingCookie binds a started sign-in to the browser that started it
// (§9.3, T12).
const BindingCookie = "__Host-lumi_sso"

// Handlers serves the public SSO routes.
type Handlers struct {
	svc      *Service
	clientIP func(*fiber.Ctx) string
	stepUp   func(token string) bool
}

// NewHandlers builds the handlers; clientIP nil uses the socket address,
// stepUp (nil = never) reports a fresh step-up mark for a session token.
func NewHandlers(svc *Service, clientIP func(*fiber.Ctx) string, stepUp func(string) bool) *Handlers {
	if clientIP == nil {
		clientIP = func(c *fiber.Ctx) string { return c.IP() }
	}
	return &Handlers{svc: svc, clientIP: clientIP, stepUp: stepUp}
}

// Register mounts the routes; required is auth.Required.
func (h *Handlers) Register(r fiber.Router, required fiber.Handler) {
	r.Get("/api/auth/sso/providers", h.providers)
	r.Get("/api/auth/sso/:id/start", h.start)
	r.Get("/api/auth/sso/:id/callback", h.callback)
	r.Post("/api/auth/sso/:id/link-start", required, h.linkStart)
	r.Post("/api/auth/sso/link/confirm", h.linkConfirm)
	r.Post("/api/auth/sso/mfa", h.mfa)
	r.Post("/api/auth/sso/link/complete", required, h.linkComplete)
	r.Get("/api/users/me/identities", required, h.myIdentities)
	r.Delete("/api/users/me/identities/:id", required, h.unlink)
	r.Post("/api/users/me/identities/:id/confirm", required, h.confirm)
	// The exchange answers 404 unless LUMI_TOKEN_EXCHANGE=on and an
	// enabled client exists (§9.12.1): one answer, no feature oracle.
	r.Post("/api/auth/exchange", h.exchange)
}

func noStore(c *fiber.Ctx) {
	c.Set(fiber.HeaderCacheControl, "no-store")
	c.Set("Referrer-Policy", "no-referrer")
}

func errJSON(c *fiber.Ctx, err error) error {
	var locked *domain.AccountLockedError
	if errors.As(err, &locked) {
		secs := locked.RetryAfterSeconds()
		c.Set(fiber.HeaderRetryAfter, strconv.Itoa(secs))
		return c.Status(fiber.StatusLocked).JSON(fiber.Map{"error": "account_locked", "retry_after": secs})
	}
	var coded *domain.CodedError
	if errors.As(err, &coded) {
		return c.Status(coded.Status).JSON(fiber.Map{"error": coded.Code})
	}
	if errors.Is(err, domain.ErrRateLimited) {
		return c.Status(http.StatusTooManyRequests).JSON(fiber.Map{"error": "rate_limited"})
	}
	var e *Error
	if errors.As(err, &e) {
		body := fiber.Map{"error": e.Code}
		if e.Reason != "" && e.Code != e.Reason {
			body["details"] = fiber.Map{"reason": e.Reason}
		}
		return c.Status(e.Status).JSON(body)
	}
	if errors.Is(err, domain.ErrNotFound) {
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	}
	return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
}

func (h *Handlers) providers(c *fiber.Ctx) error {
	ps, err := h.svc.EnabledProviders(c.UserContext())
	if err != nil {
		return errJSON(c, err)
	}
	return c.JSON(ps)
}

func (h *Handlers) start(c *fiber.Ctx) error {
	noStore(c)
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	}
	var res StartResult
	if link := c.Query("link"); link != "" {
		res, err = h.svc.StartLink(c.UserContext(), id, link, h.clientIP(c))
		if errors.Is(err, ErrStateInvalid) || isCode(err, "sso_state_invalid") {
			return h.static(c)
		}
	} else {
		res, err = h.svc.Start(c.UserContext(), id, StartInput{
			Client: c.Query("client"), Challenge: c.Query("challenge"), ReturnTo: c.Query("return_to"), IP: h.clientIP(c),
		})
	}
	if err != nil {
		return errJSON(c, err)
	}
	h.setBinding(c, res.Binding)
	return c.Redirect(res.Location, http.StatusSeeOther)
}

func (h *Handlers) setBinding(c *fiber.Ctx, v string) {
	c.Cookie(&fiber.Cookie{
		Name: BindingCookie, Value: v, Path: "/", Secure: true, HTTPOnly: true, SameSite: fiber.CookieSameSiteLaxMode,
		MaxAge: int(StateTTL / time.Second),
	})
}

// staticError is the page for an invalid state: no redirect, no
// script, nothing taken from the request (T11).
const staticError = `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><title>lumi</title></head>` +
	`<body><p>Este link de entrada é inválido ou expirou. Volte ao lumi e tente de novo.</p>` +
	`<p lang="en">This sign-in link is invalid or has expired. Go back to lumi and try again.</p></body></html>`

func (h *Handlers) callback(c *fiber.Ctx) error {
	noStore(c)
	// Clear the binding whatever happens.
	c.Cookie(&fiber.Cookie{Name: BindingCookie, Value: "", Path: "/", Secure: true, HTTPOnly: true,
		SameSite: fiber.CookieSameSiteLaxMode, MaxAge: -1, Expires: time.Unix(0, 0)})
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return h.static(c)
	}
	loc, err := h.svc.Callback(c.UserContext(), id, CallbackInput{
		Code: c.Query("code"), State: c.Query("state"), IdPError: c.Query("error"),
		Binding: c.Cookies(BindingCookie), IP: h.clientIP(c),
	})
	if err != nil {
		if errors.Is(err, ErrStateInvalid) {
			return h.static(c)
		}
		h.svc.opts.Logger.Error().Str("route", "sso_callback").Msg("sso: callback failed")
		return h.static(c)
	}
	return c.Redirect(loc, http.StatusSeeOther)
}

func (h *Handlers) static(c *fiber.Ctx) error {
	c.Set(fiber.HeaderContentType, "text/html; charset=utf-8")
	c.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	return c.Status(http.StatusBadRequest).SendString(staticError)
}

type linkStartReq struct {
	Challenge string `json:"challenge"`
	ReturnTo  string `json:"return_to"`
	Client    string `json:"client"`
}

// linkStart answers {url, expires_in}: a single-use start URL that
// carries the link binding; the browser navigation to it sets the
// binding cookie.
func (h *Handlers) linkStart(c *fiber.Ctx) error {
	noStore(c)
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	}
	var body linkStartReq
	if err := c.BodyParser(&body); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "validation_failed"})
	}
	sess := auth.SessionFromCtx(c)
	if sess == nil {
		return c.Status(http.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}
	stepped := h.stepUp != nil && h.stepUp(sess.Token)
	if body.Client == "" {
		body.Client = "web"
	}
	u, err := h.svc.LinkStart(c.UserContext(), *sess, stepped, id, StartInput{
		Client: body.Client, Challenge: body.Challenge, ReturnTo: body.ReturnTo, IP: h.clientIP(c),
	})
	if err != nil {
		return errJSON(c, err)
	}
	return c.JSON(fiber.Map{"url": u, "expires_in": int(linkStartTTL / time.Second)})
}

type linkConfirmReq struct {
	Ticket   string `json:"link_ticket"`
	Pending  string `json:"pending"`
	Username string `json:"username"`
	Password string `json:"password"`
	Verifier string `json:"verifier"`
	Label    string `json:"label"`
}

func (h *Handlers) linkConfirm(c *fiber.Ctx) error {
	noStore(c)
	var body linkConfirmReq
	if err := c.BodyParser(&body); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "validation_failed"})
	}
	if body.Ticket == "" {
		body.Ticket = body.Pending
	}
	sess, err := h.svc.LinkConfirm(c.UserContext(), LinkConfirmInput{
		Ticket: body.Ticket, Username: body.Username, Password: body.Password, Verifier: body.Verifier,
		Label: body.Label, IP: h.clientIP(c), UserAgent: c.Get(fiber.HeaderUserAgent),
	})
	if err != nil {
		var mr *domain.MFARequiredError
		if errors.As(err, &mr) {
			return auth.MFARequired(c, mr)
		}
		return errJSON(c, err)
	}
	u, _ := h.svc.store.UserInfo(c.UserContext(), sess.UserID)
	out := fiber.Map{
		"token":      sess.Token,
		"expires_at": sess.ExpiresAt.UTC().Format(time.RFC3339),
		"user":       fiber.Map{"id": sess.UserID.String(), "username": u.Username},
	}
	if sess.Restricted != "" {
		out["restricted"] = sess.Restricted
	}
	return c.JSON(out)
}

func (h *Handlers) myIdentities(c *fiber.Ctx) error {
	u := auth.UserFromCtx(c)
	out, err := h.svc.MyIdentities(c.UserContext(), u.ID)
	if err != nil {
		return errJSON(c, err)
	}
	return c.JSON(out)
}

func (h *Handlers) unlink(c *fiber.Ctx) error {
	u := auth.UserFromCtx(c)
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	}
	if err := h.svc.Unlink(c.UserContext(), u.ID, id, h.clientIP(c)); err != nil {
		return errJSON(c, err)
	}
	return c.SendStatus(http.StatusNoContent)
}

func isCode(err error, code string) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == code
}

func (h *Handlers) confirm(c *fiber.Ctx) error {
	sess := auth.SessionFromCtx(c)
	id, err := uuid.Parse(c.Params("id"))
	if err != nil || sess == nil {
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	}
	stepped := h.stepUp != nil && h.stepUp(sess.Token)
	if err := h.svc.ConfirmPrelink(c.UserContext(), *sess, stepped, id, h.clientIP(c)); err != nil {
		return errJSON(c, err)
	}
	return c.SendStatus(http.StatusNoContent)
}

func (h *Handlers) linkComplete(c *fiber.Ctx) error {
	noStore(c)
	sess := auth.SessionFromCtx(c)
	if sess == nil {
		return c.Status(http.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}
	var body struct {
		Code     string `json:"code"`
		Verifier string `json:"verifier"`
	}
	if err := c.BodyParser(&body); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "validation_failed"})
	}
	if err := h.svc.CompleteLink(c.UserContext(), *sess, body.Code, body.Verifier, h.clientIP(c)); err != nil {
		return errJSON(c, err)
	}
	return c.SendStatus(http.StatusNoContent)
}

type mfaReq struct {
	MFAToken string `json:"mfa_token"`
	Method   string `json:"method"`
	Code     string `json:"code"`
}

// mfa is POST /api/auth/sso/mfa {mfa_token, method, code}: the lumi
// factor of an SSO sign-in (the #sso_mfa token of the callback, or the
// mfa_token of a pre-link confirm). 200 {"sso": "<handoff code>"}, which
// the app redeems with its PKCE verifier like a #sso= code; 401
// invalid_code (attempt spent) | invalid_mfa_token; 423 account_locked;
// 429 rate_limited; 403 sso_provider_unavailable.
func (h *Handlers) mfa(c *fiber.Ctx) error {
	noStore(c)
	var body mfaReq
	if err := c.BodyParser(&body); err != nil || len(body.MFAToken) > 256 || len(body.Code) > 64 {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "validation_failed"})
	}
	code, err := h.svc.CompleteMFA(c.UserContext(), MFAInput{
		Token: body.MFAToken, Method: body.Method, Code: body.Code,
		IP: h.clientIP(c), UserAgent: c.Get(fiber.HeaderUserAgent),
	})
	if err != nil {
		return errJSON(c, err)
	}
	return c.JSON(fiber.Map{"sso": code})
}
