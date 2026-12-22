package orgs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/access"
	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/members"
)

// PasswordChecker verifies the caller's password for step-up
// (*auth.Service).
type PasswordChecker interface {
	CheckPassword(ctx context.Context, userID uuid.UUID, password string) error
}

// FactorChecker is the second factor seen from the step-up (*mfa.Service).
// With a confirmed factor the step-up asks it too (§13.4, T6).
type FactorChecker interface {
	Methods(ctx context.Context, user uuid.UUID) ([]string, error)
	VerifyFactor(ctx context.Context, user uuid.UUID, method, code, context string) error
}

// AuditRecorder writes one audit row (step-up).
type AuditRecorder interface {
	RecordAudit(ctx context.Context, e domain.AuditEntry) error
}

// Handlers serves the public organization routes (§3.3, §6.1, §7.3,
// §13.4). Session only: an lpk_ agent token is refused.
type Handlers struct {
	svc      *Service
	password PasswordChecker
	audit    AuditRecorder
	factors  FactorChecker
}

// WithFactors makes the step-up ask the factor of accounts that have one.
func (h *Handlers) WithFactors(f FactorChecker) *Handlers {
	h.factors = f
	return h
}

func NewHandlers(svc *Service, password PasswordChecker, audit AuditRecorder) *Handlers {
	return &Handlers{svc: svc, password: password, audit: audit}
}

// Register mounts the routes on the authenticated /api group.
func (h *Handlers) Register(r fiber.Router) {
	r.Post("/auth/step-up", h.stepUp)
	r.Get("/org", h.getOrg)
	r.Get("/org/members", h.listMembers)
	r.Patch("/org/members/:user", h.setMemberRole)
	r.Get("/org/books", h.listBooks)
	r.Post("/org/books/:vault/self-add", h.selfAdd)
	r.Get("/vaults/:vault/grants", h.listGrants)
	r.Put("/vaults/:vault/grants", h.putGrant)
	r.Delete("/vaults/:vault/grants/:id", h.deleteGrant)
}

// SessionKey hashes a session token like the feed does.
func SessionKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ActorFrom builds the actor of a public request; ok=false after writing
// the refusal (no user, or an agent token).
func ActorFrom(c *fiber.Ctx, steps *StepUps) (Actor, bool) {
	u := auth.UserFromCtx(c)
	sess := auth.SessionFromCtx(c)
	if u == nil || sess == nil || capguard.AgentFrom(c) != nil {
		_ = c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "session_required"})
		return Actor{}, false
	}
	return Actor{
		UserID: u.ID,
		StepUp: steps != nil && steps.FreshSession(sess),
		IP:     c.IP(),
		UA:     string(c.Request().Header.UserAgent()),
	}, true
}

// Fail renders a service error.
func Fail(c *fiber.Ctx, err error) error {
	var coded *domain.CodedError
	if errors.As(err, &coded) {
		body := fiber.Map{"error": coded.Code}
		if coded.Detail != "" {
			body["detail"] = coded.Detail
		}
		return c.Status(coded.Status).JSON(body)
	}
	switch {
	case errors.As(err, new(members.ErrOwnerProtection)):
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": "owner_protected"})
	case errors.As(err, new(members.ErrSoleAdminProtection)):
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": "sole_admin"})
	case errors.Is(err, domain.ErrNotFound):
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	case errors.Is(err, domain.ErrValidation):
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "validation", "detail": validationDetail(err)})
	case errors.Is(err, domain.ErrMirrorReadOnly):
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "mirror_read_only"})
	case errors.Is(err, domain.ErrCapabilityMissing):
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "capability_missing"})
	case errors.Is(err, domain.ErrForbidden):
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	case errors.Is(err, domain.ErrConflict):
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": "conflict"})
	}
	return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
}

func validationDetail(err error) string {
	msg := err.Error()
	prefix := domain.ErrValidation.Error() + ": "
	for i := 0; i+len(prefix) <= len(msg); i++ {
		if msg[i:i+len(prefix)] == prefix {
			return msg[i+len(prefix):]
		}
	}
	return ""
}

// PageArgs reads ?after=&limit= (limit 1..200, default 50).
func PageArgs(c *fiber.Ctx) (string, int) {
	limit := 50
	if v, err := strconv.Atoi(c.Query("limit")); err == nil && v > 0 {
		limit = v
	}
	if limit > 200 {
		limit = 200
	}
	return c.Query("after"), limit
}

func parseID(c *fiber.Ctx, name string) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Params(name))
	if err != nil {
		_ = c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_" + name})
		return uuid.Nil, false
	}
	return id, true
}

// ---- step-up -----------------------------------------------------------------------------

type stepUpReq struct {
	Password string `json:"password"`
	// Method and Code: the second factor, required when the account has
	// one (§13.4): "totp" or "recovery".
	Method string `json:"method"`
	Code   string `json:"code"`
}

func (h *Handlers) stepUp(c *fiber.Ctx) error {
	a, ok := ActorFrom(c, nil)
	if !ok {
		return nil
	}
	var req stepUpReq
	if err := c.BodyParser(&req); err != nil || req.Password == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "password_required"})
	}
	steps := h.svc.StepUps()
	if !steps.Allow(a.UserID) {
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"error": "rate_limited"})
	}
	ctx := c.UserContext()
	if err := h.password.CheckPassword(ctx, a.UserID, req.Password); err != nil {
		if errors.Is(err, domain.ErrInvalidCredentials) {
			steps.Fail(a.UserID)
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "invalid_credentials"})
		}
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
	}
	method := "password"
	if h.factors != nil {
		methods, err := h.factors.Methods(ctx, a.UserID)
		if err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
		}
		if len(methods) > 0 {
			// The password was right: asking for the factor spends no
			// budget; a wrong factor does.
			if req.Code == "" {
				return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "mfa_required", "methods": methods})
			}
			if err := h.factors.VerifyFactor(ctx, a.UserID, req.Method, req.Code, "step_up"); err != nil {
				if errors.Is(err, domain.ErrMFAInvalidCode) {
					steps.Fail(a.UserID)
					return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "invalid_code"})
				}
				return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
			}
			method = "password+" + req.Method
		}
	}
	at, err := steps.MarkSession(ctx, auth.SessionFromCtx(c))
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
	}
	if h.audit != nil {
		_ = h.audit.RecordAudit(ctx, audit(a, nil, domain.ActionAuthStepUp, map[string]any{"method": method}))
	}
	return c.JSON(fiber.Map{"expires_at": at.Add(StepUpTTL).UTC().Format(time.RFC3339)})
}

// ---- org ---------------------------------------------------------------------------------

func (h *Handlers) getOrg(c *fiber.Ctx) error {
	a, ok := ActorFrom(c, h.svc.StepUps())
	if !ok {
		return nil
	}
	v, err := h.svc.Org(c.UserContext(), a.UserID)
	if err != nil {
		return Fail(c, err)
	}
	// mfa and password_login are the E2/E4 policies; until then they hold
	// today's behaviour.
	return c.JSON(fiber.Map{"name": v.Org.Name, "slug": v.Org.Slug, "my_role": v.MyRole, "mfa": "off", "password_login": true})
}

// MemberJSON renders an org member.
func MemberJSON(m access.OrgMemberRow) fiber.Map {
	return fiber.Map{"user_id": m.UserID, "username": m.Username, "display_name": m.DisplayName, "role": m.Role}
}

func (h *Handlers) listMembers(c *fiber.Ctx) error {
	a, ok := ActorFrom(c, h.svc.StepUps())
	if !ok {
		return nil
	}
	after, limit := PageArgs(c)
	rows, more, err := h.svc.ListMembers(c.UserContext(), a, c.Query("q"), after, limit)
	if err != nil {
		return Fail(c, err)
	}
	out := make([]fiber.Map, 0, len(rows))
	for _, m := range rows {
		out = append(out, MemberJSON(m))
	}
	body := fiber.Map{"members": out}
	if more && len(rows) > 0 {
		body["next_cursor"] = rows[len(rows)-1].Username
	}
	return c.JSON(body)
}

type roleReq struct {
	Role string `json:"role"`
}

func (h *Handlers) setMemberRole(c *fiber.Ctx) error {
	a, ok := ActorFrom(c, h.svc.StepUps())
	if !ok {
		return nil
	}
	user, ok := parseID(c, "user")
	if !ok {
		return nil
	}
	var req roleReq
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	if err := h.svc.SetMemberRole(c.UserContext(), a, user, req.Role); err != nil {
		return Fail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// BookJSON renders book metadata (§7.1). Personal books carry only the
// metadata columns.
func BookJSON(b access.BookMeta) fiber.Map {
	m := fiber.Map{
		"id": b.ID, "slug": b.Slug, "name": b.Name, "kind": b.Kind,
		"owner":     fiber.Map{"id": b.OwnerID, "username": b.OwnerUsername},
		"read_only": b.ReadOnly, "archived": b.Archived,
		"created_at": b.CreatedAt.UTC().Format(time.RFC3339),
		"bytes":      b.Bytes, "notes": b.Notes, "attachments": b.Attachments,
		"last_activity_at": nil,
	}
	if b.LastActivityAt != nil {
		m["last_activity_at"] = b.LastActivityAt.UTC().Format(time.RFC3339)
	}
	if b.Kind != domain.KindPersonal {
		m["members"] = b.Members
		m["grants"] = b.Grants
		m["federation_links"] = b.FederationLinks
		if b.GroupID != nil {
			m["group"] = fiber.Map{"id": *b.GroupID, "slug": b.GroupSlug, "name": b.GroupName}
		}
	}
	return m
}

func (h *Handlers) listBooks(c *fiber.Ctx) error {
	a, ok := ActorFrom(c, h.svc.StepUps())
	if !ok {
		return nil
	}
	after, limit := PageArgs(c)
	rows, more, err := h.svc.ListBooks(c.UserContext(), a, c.Query("kind"), c.Query("q"), after, limit)
	if err != nil {
		return Fail(c, err)
	}
	out := make([]fiber.Map, 0, len(rows))
	for _, b := range rows {
		out = append(out, BookJSON(b))
	}
	body := fiber.Map{"books": out}
	if more && len(rows) > 0 {
		body["next_cursor"] = rows[len(rows)-1].Slug
	}
	return c.JSON(body)
}

// SelfAddReq is the self-add body: a role id or a role name.
type SelfAddReq struct {
	Role   string     `json:"role"`
	RoleID *uuid.UUID `json:"role_id"`
}

func (h *Handlers) selfAdd(c *fiber.Ctx) error {
	a, ok := ActorFrom(c, h.svc.StepUps())
	if !ok {
		return nil
	}
	vault, ok := parseID(c, "vault")
	if !ok {
		return nil
	}
	var req SelfAddReq
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	if err := h.svc.SelfAdd(c.UserContext(), a, vault, req.RoleID, req.Role); err != nil {
		return Fail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// ---- grants -----------------------------------------------------------------------------

// GrantJSON renders a grant.
func GrantJSON(g access.GrantRow) fiber.Map {
	m := fiber.Map{
		"id": g.ID, "subject_kind": g.SubjectKind, "subject_id": g.SubjectID,
		"role_id": g.RoleID, "role": g.RoleName, "no_inherit": g.NoInherit,
		"created_at": g.CreatedAt.UTC().Format(time.RFC3339),
	}
	if g.SubjectKind == "group" {
		m["group"] = fiber.Map{"slug": g.GroupSlug, "name": g.GroupName}
	}
	if g.SubjectKind == "remote_group" {
		m["subject_ref"] = g.SubjectRef
	}
	return m
}

func (h *Handlers) listGrants(c *fiber.Ctx) error {
	a, ok := ActorFrom(c, h.svc.StepUps())
	if !ok {
		return nil
	}
	vault, ok := parseID(c, "vault")
	if !ok {
		return nil
	}
	rows, err := h.svc.ListGrants(c.UserContext(), a, vault)
	if err != nil {
		return Fail(c, err)
	}
	out := make([]fiber.Map, 0, len(rows))
	for _, g := range rows {
		out = append(out, GrantJSON(g))
	}
	return c.JSON(fiber.Map{"grants": out})
}

// GrantReq is the PUT grants body.
type GrantReq struct {
	SubjectKind string     `json:"subject_kind"`
	SubjectID   *uuid.UUID `json:"subject_id"`
	SubjectRef  string     `json:"subject_ref"`
	RoleID      uuid.UUID  `json:"role_id"`
	NoInherit   bool       `json:"no_inherit"`
}

func (h *Handlers) putGrant(c *fiber.Ctx) error {
	a, ok := ActorFrom(c, h.svc.StepUps())
	if !ok {
		return nil
	}
	vault, ok := parseID(c, "vault")
	if !ok {
		return nil
	}
	var req GrantReq
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	g, created, err := h.svc.PutGrant(c.UserContext(), a, vault, GrantInput(req))
	if err != nil {
		return Fail(c, err)
	}
	status := fiber.StatusOK
	if created {
		status = fiber.StatusCreated
	}
	return c.Status(status).JSON(GrantJSON(g))
}

func (h *Handlers) deleteGrant(c *fiber.Ctx) error {
	a, ok := ActorFrom(c, h.svc.StepUps())
	if !ok {
		return nil
	}
	vault, ok := parseID(c, "vault")
	if !ok {
		return nil
	}
	// A malformed grant id is a missing grant, answered after the book
	// checks (mirror, membership) like any other.
	id, _ := uuid.Parse(c.Params("id"))
	if err := h.svc.DeleteGrant(c.UserContext(), a, vault, id); err != nil {
		return Fail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}
