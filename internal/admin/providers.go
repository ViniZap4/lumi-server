package admin

import (
	"errors"
	"strconv"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/sso"
)

// Identity provider, mapping and policy routes (docs/SPEC-ENTERPRISE.md
// §12, §15.1, wave E2). Secrets are write-only: no answer carries one.
// Every mutation is audited by the sso service and asks a panel session
// for a fresh step-up (§15.2): a provider or a mapping decides who signs
// in and which groups they get.

func (h *HTTP) registerProviders(v1 fiber.Router) {
	if h.Providers == nil {
		return
	}
	v1.Get("/providers", h.provList)
	v1.Post("/providers", h.provCreate)
	v1.Get("/providers/:id", h.provGet)
	v1.Patch("/providers/:id", h.provUpdate)
	v1.Delete("/providers/:id", h.provDelete)
	v1.Post("/providers/:id/test", h.provTest)
	// 405, not the catch-all's 404: a client can tell the route exists
	// without running a test.
	v1.Get("/providers/:id/test", func(c *fiber.Ctx) error {
		c.Set(fiber.HeaderAllow, fiber.MethodPost)
		return fiber.ErrMethodNotAllowed
	})
	v1.Get("/providers/:id/mappings", h.provMappings)
	v1.Put("/providers/:id/mappings", h.provCreateMapping)
	v1.Delete("/providers/:id/mappings/:m", h.provDeleteMapping)
	v1.Post("/users/:id/identities", h.provPrelink)
	v1.Delete("/users/:id/identities/:iid", h.provAdminUnlink)
	// Exchange clients (§9.12.2): 404 unless LUMI_TOKEN_EXCHANGE=on.
	v1.Get("/providers/:id/exchange-clients", h.exList)
	v1.Post("/providers/:id/exchange-clients", h.exCreate)
	v1.Get("/providers/:id/exchange-clients/:cid", h.exGet)
	v1.Patch("/providers/:id/exchange-clients/:cid", h.exUpdate)
	v1.Delete("/providers/:id/exchange-clients/:cid", h.exDelete)
	v1.Post("/providers/:id/exchange-clients/:cid/keys", h.exKeyAdd)
	v1.Delete("/providers/:id/exchange-clients/:cid/keys/:kid", h.exKeyRemove)
	h.registerSSORequests(v1)
	v1.Get("/policies", h.polGet)
	v1.Put("/policies/:key", h.polSet)
}

func ssoActor(c *fiber.Ctx) sso.Actor {
	a := actorOf(c)
	t := tokenOf(c)
	out := sso.Actor{IP: a.IP, IsSession: t.IsSession()}
	if a.TokenID != nil {
		out.AdminTokenID = *a.TokenID
	}
	if t.IsSession() && t.UserID != nil {
		u := *t.UserID
		out.UserID = &u
	}
	return out
}

func (h *HTTP) ssoFail(c *fiber.Ctx, err error) error {
	var e *sso.Error
	if errors.As(err, &e) {
		return errorJSON(c, e.Status, e.Code, e.Reason)
	}
	return h.fail(c, err)
}

func (h *HTTP) provList(c *fiber.Ctx) error {
	out, err := h.Providers.ListProviderViews(c.UserContext())
	if err != nil {
		return h.ssoFail(c, err)
	}
	return c.JSON(fiber.Map{"items": out})
}

type providerOut struct {
	sso.ProviderView
	OnlySignIn int `json:"only_sign_in_accounts"`
}

func (h *HTTP) provGet(c *fiber.Ctx) error {
	id, ok := idParam(c, "id")
	if !ok {
		return notFound(c)
	}
	v, err := h.Providers.GetProviderView(c.UserContext(), id)
	if err != nil {
		return h.ssoFail(c, err)
	}
	n, _ := h.Providers.OnlySignIn(c.UserContext(), id)
	return c.JSON(providerOut{ProviderView: v, OnlySignIn: n})
}

func (h *HTTP) provCreate(c *fiber.Ctx) error {
	if !h.trustStepUp(c) {
		return nil
	}
	var in sso.ProviderInput
	if err := c.BodyParser(&in); err != nil {
		return errorJSON(c, fiber.StatusBadRequest, "validation_failed", "invalid json body")
	}
	v, err := h.Providers.CreateProvider(c.UserContext(), ssoActor(c), in)
	if err != nil {
		return h.ssoFail(c, err)
	}
	return c.Status(fiber.StatusCreated).JSON(v)
}

func (h *HTTP) provUpdate(c *fiber.Ctx) error {
	id, ok := idParam(c, "id")
	if !ok {
		return notFound(c)
	}
	if !h.trustStepUp(c) {
		return nil
	}
	var in sso.ProviderInput
	if err := c.BodyParser(&in); err != nil {
		return errorJSON(c, fiber.StatusBadRequest, "validation_failed", "invalid json body")
	}
	v, err := h.Providers.UpdateProvider(c.UserContext(), ssoActor(c), id, in)
	if err != nil {
		return h.ssoFail(c, err)
	}
	return c.JSON(v)
}

func (h *HTTP) provDelete(c *fiber.Ctx) error {
	id, ok := idParam(c, "id")
	if !ok {
		return notFound(c)
	}
	if !h.trustStepUp(c) {
		return nil
	}
	if err := h.Providers.DeleteProvider(c.UserContext(), ssoActor(c), id); err != nil {
		return h.ssoFail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// provTest — POST /admin/v1/providers/{id}/test: a dry run of the
// provider's public documents. Read-only, so it asks no step-up.
func (h *HTTP) provTest(c *fiber.Ctx) error {
	id, ok := idParam(c, "id")
	if !ok {
		return notFound(c)
	}
	out, err := h.Providers.TestProvider(c.UserContext(), ssoActor(c), id)
	if err != nil {
		var e *sso.Error
		if errors.As(err, &e) && e.Status == fiber.StatusTooManyRequests {
			c.Set(fiber.HeaderRetryAfter, strconv.Itoa(sso.ProviderTestRetryAfter))
		}
		return h.ssoFail(c, err)
	}
	return c.JSON(out)
}

func (h *HTTP) provMappings(c *fiber.Ctx) error {
	id, ok := idParam(c, "id")
	if !ok {
		return notFound(c)
	}
	ms, err := h.Providers.ListMappings(c.UserContext(), id)
	if err != nil {
		return h.ssoFail(c, err)
	}
	type m struct {
		ID      uuid.UUID `json:"id"`
		Claim   string    `json:"claim"`
		Value   string    `json:"value"`
		GroupID uuid.UUID `json:"group_id"`
		Created string    `json:"created_at"`
	}
	out := []m{}
	for _, x := range ms {
		out = append(out, m{x.ID, x.Claim, x.Value, x.GroupID, ts(x.CreatedAt)})
	}
	return c.JSON(fiber.Map{"items": out})
}

func (h *HTTP) provCreateMapping(c *fiber.Ctx) error {
	id, ok := idParam(c, "id")
	if !ok {
		return notFound(c)
	}
	if !h.trustStepUp(c) {
		return nil
	}
	var in sso.MappingInput
	if err := c.BodyParser(&in); err != nil {
		return errorJSON(c, fiber.StatusBadRequest, "validation_failed", "invalid json body")
	}
	m, err := h.Providers.CreateMapping(c.UserContext(), ssoActor(c), id, in)
	if err != nil {
		return h.ssoFail(c, err)
	}
	return c.Status(fiber.StatusCreated).JSON(fiber.Map{"id": m.ID, "claim": m.Claim, "value": m.Value, "group_id": m.GroupID, "created_at": ts(m.CreatedAt)})
}

func (h *HTTP) provDeleteMapping(c *fiber.Ctx) error {
	id, ok := idParam(c, "id")
	if !ok {
		return notFound(c)
	}
	mid, ok := idParam(c, "m")
	if !ok {
		return notFound(c)
	}
	if !h.trustStepUp(c) {
		return nil
	}
	if err := h.Providers.DeleteMapping(c.UserContext(), ssoActor(c), id, mid); err != nil {
		return h.ssoFail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *HTTP) polGet(c *fiber.Ctx) error {
	p, err := h.Providers.GetPolicies(c.UserContext())
	if err != nil {
		return h.ssoFail(c, err)
	}
	return c.JSON(p)
}

func (h *HTTP) polSet(c *fiber.Ctx) error {
	var body struct {
		Value string `json:"value"`
	}
	if err := c.BodyParser(&body); err != nil {
		return errorJSON(c, fiber.StatusBadRequest, "validation_failed", "invalid json body")
	}
	a := ssoActor(c)
	t := tokenOf(c)
	a.StepUp = !t.IsSession() || t.SteppedUp(h.Service.clock())
	p, err := h.Providers.SetPolicy(c.UserContext(), a, c.Params("key"), body.Value)
	if err != nil {
		return h.ssoFail(c, err)
	}
	return c.JSON(p)
}

func (h *HTTP) provPrelink(c *fiber.Ctx) error {
	user, ok := idParam(c, "id")
	if !ok {
		return notFound(c)
	}
	if !h.trustStepUp(c) {
		return nil
	}
	var body struct {
		ProviderID uuid.UUID `json:"provider_id"`
		Subject    string    `json:"subject"`
	}
	if err := c.BodyParser(&body); err != nil {
		return errorJSON(c, fiber.StatusBadRequest, "validation_failed", "invalid json body")
	}
	id, err := h.Providers.Prelink(c.UserContext(), ssoActor(c), user, body.ProviderID, body.Subject)
	if err != nil {
		return h.ssoFail(c, err)
	}
	return c.Status(fiber.StatusCreated).JSON(fiber.Map{"id": id, "pending": true})
}

func (h *HTTP) provAdminUnlink(c *fiber.Ctx) error {
	user, ok := idParam(c, "id")
	if !ok {
		return notFound(c)
	}
	iid, ok := idParam(c, "iid")
	if !ok {
		return notFound(c)
	}
	if !h.trustStepUp(c) {
		return nil
	}
	if err := h.Providers.AdminUnlink(c.UserContext(), ssoActor(c), user, iid); err != nil {
		return h.ssoFail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}
