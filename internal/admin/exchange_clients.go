package admin

// Exchange clients (docs/SPEC-ENTERPRISE.md §9.12.2, §15): server
// admins, step-up on every change, audited by the sso service, 404
// while LUMI_TOKEN_EXCHANGE is not on. Only public keys are shown.

import (
	"encoding/json"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/sso"
)

func (h *HTTP) exIDs(c *fiber.Ctx) (uuid.UUID, uuid.UUID, bool) {
	pid, ok := idParam(c, "id")
	if !ok {
		return uuid.Nil, uuid.Nil, false
	}
	if c.Params("cid") == "" {
		return pid, uuid.Nil, true
	}
	cid, ok := idParam(c, "cid")
	return pid, cid, ok
}

// exGate is the feature gate and, for changes, the panel step-up (an
// lpa_ token is minted on the CLI and counts as stepped up).
func (h *HTTP) exGate(c *fiber.Ctx, change bool) error {
	if !h.Providers.ExchangeEnabled() {
		return notFound(c)
	}
	if change {
		if t := tokenOf(c); t.IsSession() && !t.SteppedUp(h.Service.clock()) {
			return h.fail(c, domain.ErrStepUpRequired)
		}
	}
	return nil
}

func (h *HTTP) exList(c *fiber.Ctx) error {
	if err := h.exGate(c, false); err != nil || c.Response().StatusCode() >= 400 {
		return err
	}
	pid, _, ok := h.exIDs(c)
	if !ok {
		return notFound(c)
	}
	out, err := h.Providers.ListExchangeClients(c.UserContext(), pid)
	if err != nil {
		return h.ssoFail(c, err)
	}
	return c.JSON(fiber.Map{"items": out})
}

func (h *HTTP) exGet(c *fiber.Ctx) error {
	if err := h.exGate(c, false); err != nil || c.Response().StatusCode() >= 400 {
		return err
	}
	pid, cid, ok := h.exIDs(c)
	if !ok {
		return notFound(c)
	}
	v, err := h.Providers.GetExchangeClient(c.UserContext(), pid, cid)
	if err != nil {
		return h.ssoFail(c, err)
	}
	return c.JSON(v)
}

// The request body of a key is never logged: a refused private key must
// not reach a log line (§9.12.2).
func (h *HTTP) exBody(c *fiber.Ctx, v any) error {
	if err := json.Unmarshal(c.Body(), v); err != nil {
		return errorJSON(c, fiber.StatusBadRequest, "validation_failed", "invalid json body")
	}
	return nil
}

func (h *HTTP) exCreate(c *fiber.Ctx) error {
	if err := h.exGate(c, true); err != nil || c.Response().StatusCode() >= 400 {
		return err
	}
	pid, _, ok := h.exIDs(c)
	if !ok {
		return notFound(c)
	}
	var in sso.ExchangeClientInput
	if err := h.exBody(c, &in); err != nil || c.Response().StatusCode() >= 400 {
		return err
	}
	v, err := h.Providers.CreateExchangeClient(c.UserContext(), ssoActor(c), pid, in)
	if err != nil {
		return h.ssoFail(c, err)
	}
	return c.Status(fiber.StatusCreated).JSON(v)
}

func (h *HTTP) exUpdate(c *fiber.Ctx) error {
	if err := h.exGate(c, true); err != nil || c.Response().StatusCode() >= 400 {
		return err
	}
	pid, cid, ok := h.exIDs(c)
	if !ok {
		return notFound(c)
	}
	var in sso.ExchangeClientInput
	if err := h.exBody(c, &in); err != nil || c.Response().StatusCode() >= 400 {
		return err
	}
	v, err := h.Providers.UpdateExchangeClient(c.UserContext(), ssoActor(c), pid, cid, in)
	if err != nil {
		return h.ssoFail(c, err)
	}
	return c.JSON(v)
}

func (h *HTTP) exDelete(c *fiber.Ctx) error {
	if err := h.exGate(c, true); err != nil || c.Response().StatusCode() >= 400 {
		return err
	}
	pid, cid, ok := h.exIDs(c)
	if !ok {
		return notFound(c)
	}
	if err := h.Providers.DeleteExchangeClient(c.UserContext(), ssoActor(c), pid, cid); err != nil {
		return h.ssoFail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *HTTP) exKeyAdd(c *fiber.Ctx) error {
	if err := h.exGate(c, true); err != nil || c.Response().StatusCode() >= 400 {
		return err
	}
	pid, cid, ok := h.exIDs(c)
	if !ok {
		return notFound(c)
	}
	var key json.RawMessage
	if err := h.exBody(c, &key); err != nil || c.Response().StatusCode() >= 400 {
		return err
	}
	v, err := h.Providers.AddExchangeKey(c.UserContext(), ssoActor(c), pid, cid, key)
	if err != nil {
		return h.ssoFail(c, err)
	}
	return c.JSON(v)
}

func (h *HTTP) exKeyRemove(c *fiber.Ctx) error {
	if err := h.exGate(c, true); err != nil || c.Response().StatusCode() >= 400 {
		return err
	}
	pid, cid, ok := h.exIDs(c)
	if !ok {
		return notFound(c)
	}
	v, err := h.Providers.RemoveExchangeKey(c.UserContext(), ssoActor(c), pid, cid, c.Params("kid"))
	if err != nil {
		return h.ssoFail(c, err)
	}
	return c.JSON(v)
}
