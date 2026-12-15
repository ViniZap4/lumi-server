package mfa

import (
	"errors"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Handlers serves the signed-in MFA routes (docs/SPEC-ENTERPRISE.md §13).
// Session only: an lpk_ agent token is refused (403 session_required).
type Handlers struct {
	svc  *Service
	auth *auth.Service
}

func NewHandlers(svc *Service, a *auth.Service) *Handlers { return &Handlers{svc: svc, auth: a} }

// Register mounts the routes on the authenticated /api group. The
// enrolment routes are also open to an enrolment-only session
// (auth.RestrictedAllowed).
func (h *Handlers) Register(r fiber.Router) {
	r.Get("/auth/mfa", h.status)
	r.Post("/auth/mfa/totp", h.beginTOTP)
	r.Post("/auth/mfa/totp/:id/confirm", h.confirmTOTP)
	r.Delete("/auth/mfa/factors/:id", h.removeFactor)
	r.Post("/auth/mfa/recovery-codes", h.regenerate)
	r.Get("/users/me/notices", h.notices)
	r.Post("/users/me/notices/:id/seen", h.ackNotice)
}

func caller(c *fiber.Ctx) (*domain.User, *domain.Session, bool) {
	u := auth.UserFromCtx(c)
	sess := auth.SessionFromCtx(c)
	if u == nil || sess == nil || capguard.AgentFrom(c) != nil {
		_ = c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "session_required"})
		return nil, nil, false
	}
	return u, sess, true
}

func fail(c *fiber.Ctx, err error) error {
	var coded *domain.CodedError
	if errors.As(err, &coded) {
		body := fiber.Map{"error": coded.Code}
		if coded.Detail != "" {
			body["detail"] = coded.Detail
		}
		return c.Status(coded.Status).JSON(body)
	}
	switch {
	case errors.Is(err, domain.ErrNotFound):
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	case errors.Is(err, domain.ErrValidation):
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "validation_failed"})
	}
	return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func tsPtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return ts(*t)
}

// status — GET /api/auth/mfa: factors (metadata only), recovery codes
// left, whether the policy requires a factor, and whether this server
// can enrol TOTP (LUMI_SECRET_KEY set).
func (h *Handlers) status(c *fiber.Ctx) error {
	u, sess, ok := caller(c)
	if !ok {
		return nil
	}
	st, err := h.svc.Status(c.UserContext(), *u)
	if err != nil {
		return fail(c, err)
	}
	factors := make([]fiber.Map, 0, len(st.Factors))
	for _, f := range st.Factors {
		factors = append(factors, fiber.Map{"id": f.ID, "kind": f.Kind, "name": f.Name,
			"created_at": ts(f.CreatedAt), "last_used_at": tsPtr(f.LastUsedAt)})
	}
	out := fiber.Map{
		"factors":             factors,
		"recovery_remaining":  st.RecoveryRemaining,
		"required":            st.Required,
		"policy":              st.Policy,
		"enrolment_available": st.SecretKey,
	}
	if sess.Restricted != "" {
		out["restricted"] = sess.Restricted
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.JSON(out)
}

type beginReq struct {
	Name string `json:"name"`
}

// beginTOTP — POST /api/auth/mfa/totp {name?} → 201 {id, secret,
// otpauth_uri}. The seed is shown once, here; 409 secret_key_missing
// without LUMI_SECRET_KEY.
func (h *Handlers) beginTOTP(c *fiber.Ctx) error {
	u, sess, ok := caller(c)
	if !ok {
		return nil
	}
	var req beginReq
	if len(c.Body()) > 0 {
		if err := c.BodyParser(&req); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "validation_failed"})
		}
	}
	// Adding a factor to an account that has one needs that factor first
	// (a fresh step-up, §13.4): a stolen session or an enrolment-only
	// session opened with the password alone cannot plant its own.
	has, err := h.svc.HasFactor(c.UserContext(), u.ID)
	if err != nil {
		return fail(c, err)
	}
	if has && !auth.StepUpFresh(sess, h.svc.now()) {
		return fail(c, domain.ErrStepUpRequired)
	}
	e, err := h.svc.BeginTOTP(c.UserContext(), *u, req.Name)
	if err != nil {
		return fail(c, err)
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.Status(fiber.StatusCreated).JSON(fiber.Map{"id": e.FactorID, "secret": e.Secret, "otpauth_uri": e.OTPAuthURI})
}

type codeReq struct {
	Code string `json:"code"`
}

// confirmTOTP — POST /api/auth/mfa/totp/:id/confirm {code} → 200
// {"recovery_codes": [...]} (the first factor only; shown once). On an
// enrolment-only session the restriction is lifted: the user proved the
// password at login and now holds the factor.
func (h *Handlers) confirmTOTP(c *fiber.Ctx) error {
	u, sess, ok := caller(c)
	if !ok {
		return nil
	}
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	}
	var req codeReq
	if err := c.BodyParser(&req); err != nil || req.Code == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "code_required"})
	}
	codes, err := h.svc.ConfirmTOTP(c.UserContext(), u.ID, id, req.Code, auth.StepUpFresh(sess, h.svc.now()))
	if err != nil {
		return fail(c, err)
	}
	out := fiber.Map{"id": id}
	if codes != nil {
		out["recovery_codes"] = codes
	}
	// Other enrolment-only sessions were opened with the password alone:
	// they end now. This one proved the new factor and becomes full.
	if err := h.auth.EndRestrictedSessions(c.UserContext(), u.ID, sess.Token); err != nil {
		return fail(c, err)
	}
	if sess.Restricted != "" {
		if err := h.auth.ClearRestriction(c.UserContext(), sess.Token); err != nil {
			return fail(c, err)
		}
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.JSON(out)
}

// removeFactor — DELETE /api/auth/mfa/factors/:id: needs a fresh step-up
// (428 step_up_required); 409 mfa_required_by_policy for the last factor
// while the policy requires one.
func (h *Handlers) removeFactor(c *fiber.Ctx) error {
	u, sess, ok := caller(c)
	if !ok {
		return nil
	}
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	}
	if !auth.StepUpFresh(sess, h.svc.now()) {
		return fail(c, domain.ErrStepUpRequired)
	}
	if err := h.svc.RemoveFactor(c.UserContext(), *u, id); err != nil {
		return fail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// regenerate — POST /api/auth/mfa/recovery-codes: fresh step-up; voids
// the old set and returns 10 new codes once.
func (h *Handlers) regenerate(c *fiber.Ctx) error {
	u, sess, ok := caller(c)
	if !ok {
		return nil
	}
	if !auth.StepUpFresh(sess, h.svc.now()) {
		return fail(c, domain.ErrStepUpRequired)
	}
	codes, err := h.svc.RegenerateRecovery(c.UserContext(), u.ID)
	if err != nil {
		return fail(c, err)
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.JSON(fiber.Map{"recovery_codes": codes})
}

// notices — GET /api/users/me/notices: unseen §7.4 notices
// [{id, kind, created_at}].
func (h *Handlers) notices(c *fiber.Ctx) error {
	u, _, ok := caller(c)
	if !ok {
		return nil
	}
	ns, err := h.svc.Notices(c.UserContext(), u.ID)
	if err != nil {
		return fail(c, err)
	}
	out := make([]fiber.Map, 0, len(ns))
	for _, n := range ns {
		out = append(out, fiber.Map{"id": n.ID, "kind": n.Kind, "created_at": ts(n.CreatedAt)})
	}
	return c.JSON(fiber.Map{"notices": out})
}

// ackNotice — POST /api/users/me/notices/:id/seen → 204.
func (h *Handlers) ackNotice(c *fiber.Ctx) error {
	u, _, ok := caller(c)
	if !ok {
		return nil
	}
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	}
	if err := h.svc.AckNotice(c.UserContext(), u.ID, id); err != nil {
		return fail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}
