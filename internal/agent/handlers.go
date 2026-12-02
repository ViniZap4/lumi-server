package agent

// REST for the AI layer (docs/SPEC-AI.md §2.2, §4.1, §5, §6.3). Mounted
// on the authenticated /api group. Everything except token introspection,
// a confirmation's status and reading a book's policy is for sessions
// only (capguard.RequireSession), on top of the agent route allowlist.

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Handlers serves the AI REST routes.
type Handlers struct {
	svc   *Service
	roles capguard.Resolver
}

// NewHandlers builds the handlers.
func NewHandlers(svc *Service, roles capguard.Resolver) *Handlers {
	return &Handlers{svc: svc, roles: roles}
}

// Register mounts the routes on the authenticated /api group.
func (h *Handlers) Register(r fiber.Router) {
	r.Post("/agent-tokens", h.mint)
	r.Get("/agent-tokens", h.list)
	r.Get("/agent-tokens/self", h.self)
	r.Delete("/agent-tokens/:id", h.revoke)

	r.Get("/vaults/:vault/ai-policy", h.getPolicy)
	r.Put("/vaults/:vault/ai-policy", h.setPolicy)

	r.Get("/ai/consents", h.listConsents)
	r.Get("/ai/consents/export", h.exportConsents)
	r.Put("/ai/consents", h.setConsent)
	r.Delete("/ai/consents", h.eraseConsents)
	r.Delete("/ai/consents/:id", h.deleteConsent)

	r.Get("/ai/confirmations", h.listConfirmations)
	r.Get("/ai/confirmations/:id", h.getConfirmation)
	r.Post("/ai/confirmations/:id/approve", func(c *fiber.Ctx) error { return h.decide(c, true) })
	r.Post("/ai/confirmations/:id/deny", func(c *fiber.Ctx) error { return h.decide(c, false) })
}

func userID(c *fiber.Ctx) (uuid.UUID, bool) {
	u := auth.UserFromCtx(c)
	if u == nil {
		_ = c.Status(http.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
		return uuid.Nil, false
	}
	return u.ID, true
}

// sessionUser is userID for session-only routes.
func sessionUser(c *fiber.Ctx) (uuid.UUID, bool) {
	if capguard.RequireSession(c) != nil {
		return uuid.Nil, false
	}
	return userID(c)
}

func mapErr(c *fiber.Ctx, err error) error {
	switch {
	case errors.Is(err, domain.ErrValidation):
		msg := err.Error()
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_request", "message": msg})
	case errors.Is(err, domain.ErrNotFound):
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	case errors.Is(err, domain.ErrConflict):
		return c.Status(http.StatusConflict).JSON(fiber.Map{"error": "too_many_tokens", "message": "Limite de tokens de IA ativos atingido."})
	case errors.Is(err, ErrNeedsApp):
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "confirmation_needs_app", "message_pt": "Aprove pelo app lumi ou pelo TUI."})
	}
	return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
}

// ---- tokens -------------------------------------------------------------------

type mintReq struct {
	Name          string          `json:"name"`
	Runtime       string          `json:"runtime"`
	Provider      string          `json:"provider"`
	Books         json.RawMessage `json:"books"`
	Scope         []string        `json:"scope"`
	ExpiresInDays int             `json:"expires_in_days"`
}

func (h *Handlers) mint(c *fiber.Ctx) error {
	uid, ok := sessionUser(c)
	if !ok {
		return nil
	}
	var req mintReq
	dec := json.NewDecoder(strings.NewReader(string(c.Body())))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	in := MintInput{Name: req.Name, Runtime: req.Runtime, Provider: req.Provider, Scope: req.Scope, ExpiresInDays: req.ExpiresInDays}
	var all string
	if err := json.Unmarshal(req.Books, &all); err == nil {
		if all != "*" {
			return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_request", "message": `books must be "*" or a list of book ids`})
		}
		in.AllBooks = true
	} else if err := json.Unmarshal(req.Books, &in.Books); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_request", "message": `books must be "*" or a list of book ids`})
	}
	secret, t, err := h.svc.Mint(c.UserContext(), uid, in)
	if err != nil {
		return mapErr(c, err)
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.Status(http.StatusCreated).JSON(fiber.Map{"token": secret, "agent_token": h.svc.ViewOf(t)})
}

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
		out = append(out, h.svc.ViewOf(t))
	}
	return c.JSON(fiber.Map{"agent_tokens": out})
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

// self — GET /api/agent-tokens/self: the token's own view plus, per book
// in scope, its policy and effective scope.
func (h *Handlers) self(c *fiber.Ctx) error {
	a := capguard.AgentFrom(c)
	if a == nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "not_an_agent_token"})
	}
	type book struct {
		VaultID uuid.UUID `json:"vault_id"`
		Policy  string    `json:"ai_policy"`
		Shared  bool      `json:"shared"`
		Scope   []string  `json:"scope"`
		Error   string    `json:"error,omitempty"`
	}
	var ids []uuid.UUID
	if a.Token.AllBooks {
		// "*" covers the user's books: list the ones they belong to.
		if h.svc.books != nil {
			ids, _ = h.svc.books(c.UserContext(), a.Token.UserID)
		}
	} else {
		ids = a.Token.Books
	}
	books := make([]book, 0, len(ids))
	for _, vid := range ids {
		b := book{VaultID: vid, Scope: []string{}}
		scoped, d := h.svc.GateVault(c.UserContext(), a, vid)
		if d != nil {
			b.Error = d.Code
		} else {
			b.Policy, b.Shared = scoped.Policy, scoped.Shared
			if role, err := h.roles.RoleForUser(c.UserContext(), vid, a.Token.UserID); err == nil {
				for _, sc := range []struct {
					name string
					cap  domain.Capability
				}{{domain.AIScopeRead, domain.CapNoteRead}, {domain.AIScopeWrite, domain.CapNoteEdit}, {domain.AIScopeDestructive, domain.CapNoteDelete}} {
					if domain.AgentAllows(role.Capabilities, scoped.Ceiling, sc.cap) && (sc.name != domain.AIScopeDestructive || scoped.Ceiling.Destructive) {
						b.Scope = append(b.Scope, sc.name)
					}
				}
			} else {
				b.Error = "capability_missing"
			}
		}
		books = append(books, b)
	}
	return c.JSON(fiber.Map{"agent_token": h.svc.ViewOf(a.Token), "run_id": a.RunID, "tainted": a.Tainted, "books": books})
}

// ---- policy -------------------------------------------------------------------

func (h *Handlers) getPolicy(c *fiber.Ctx) error {
	vid, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	if err := capguard.RequireMembership(c, h.roles, vid); err != nil {
		return nil
	}
	v, err := h.svc.Policy(c.UserContext(), vid)
	if err != nil {
		return mapErr(c, err)
	}
	return c.JSON(v)
}

func (h *Handlers) setPolicy(c *fiber.Ctx) error {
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
	var req struct {
		Policy *string `json:"policy"`
	}
	if err := json.Unmarshal(c.Body(), &req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	p := ""
	if req.Policy != nil {
		p = *req.Policy
		if p == "" {
			return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_request", "message": "policy must be off, read, allowed or null"})
		}
	}
	v, err := h.svc.SetPolicy(c.UserContext(), vid, uid, p)
	if err != nil {
		return mapErr(c, err)
	}
	return c.JSON(v)
}

// ---- consents -----------------------------------------------------------------

func (h *Handlers) listConsents(c *fiber.Ctx) error {
	uid, ok := sessionUser(c)
	if !ok {
		return nil
	}
	rows, err := h.svc.ListConsents(c.UserContext(), uid)
	if err != nil {
		return mapErr(c, err)
	}
	return c.JSON(fiber.Map{"ai_consents": rows})
}

func (h *Handlers) exportConsents(c *fiber.Ctx) error {
	uid, ok := sessionUser(c)
	if !ok {
		return nil
	}
	data, err := h.svc.ExportAI(c.UserContext(), uid)
	if err != nil {
		return mapErr(c, err)
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	c.Set(fiber.HeaderContentDisposition, `attachment; filename="lumi-ai.json"`)
	return c.JSON(data)
}

func (h *Handlers) setConsent(c *fiber.Ctx) error {
	uid, ok := sessionUser(c)
	if !ok {
		return nil
	}
	var req struct {
		Provider string     `json:"provider"`
		VaultID  *uuid.UUID `json:"vault_id"`
		Scope    string     `json:"scope"`
	}
	if err := json.Unmarshal(c.Body(), &req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	row, err := h.svc.SetConsent(c.UserContext(), uid, req.Provider, req.VaultID, req.Scope)
	if err != nil {
		return mapErr(c, err)
	}
	return c.JSON(row)
}

func (h *Handlers) deleteConsent(c *fiber.Ctx) error {
	uid, ok := sessionUser(c)
	if !ok {
		return nil
	}
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	}
	if err := h.svc.DeleteConsent(c.UserContext(), uid, id); err != nil {
		return mapErr(c, err)
	}
	return c.SendStatus(http.StatusNoContent)
}

func (h *Handlers) eraseConsents(c *fiber.Ctx) error {
	uid, ok := sessionUser(c)
	if !ok {
		return nil
	}
	n, err := h.svc.EraseConsents(c.UserContext(), uid)
	if err != nil {
		return mapErr(c, err)
	}
	return c.JSON(fiber.Map{"erased": n})
}

// ---- confirmations ----------------------------------------------------------------

func (h *Handlers) listConfirmations(c *fiber.Ctx) error {
	uid, ok := sessionUser(c)
	if !ok {
		return nil
	}
	rows, err := h.svc.PendingConfirmations(c.UserContext(), uid)
	if err != nil {
		return mapErr(c, err)
	}
	return c.JSON(fiber.Map{"confirmations": rows})
}

// getConfirmation — the user's session, or the token that caused it
// (status polling).
func (h *Handlers) getConfirmation(c *fiber.Ctx) error {
	uid, ok := userID(c)
	if !ok {
		return nil
	}
	v, err := h.svc.ConfirmationFor(c.UserContext(), c.Params("id"), uid, capguard.AgentFrom(c))
	if err != nil {
		return mapErr(c, err)
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.JSON(v)
}

// decide — approve/deny from a session of a client with a human UI.
func (h *Handlers) decide(c *fiber.Ctx, approve bool) error {
	uid, ok := sessionUser(c)
	if !ok {
		return nil
	}
	sess := auth.SessionFromCtx(c)
	if sess == nil {
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "agent_forbidden"})
	}
	v, err := h.svc.Decide(c.UserContext(), uid, sess.ClientOf(), c.Params("id"), approve)
	if err != nil {
		return mapErr(c, err)
	}
	return c.JSON(v)
}
