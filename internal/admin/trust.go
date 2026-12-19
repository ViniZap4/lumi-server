package admin

import (
	"context"
	"encoding/json"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/federation"
)

// TrustAdmin is the federation v2 org-trust surface
// (docs/SPEC-ENTERPRISE.md §14.2, §14.6, §15.1; *federation.Service plus
// the organization check).
type TrustAdmin interface {
	ListTrusts(ctx context.Context) ([]federation.TrustView, error)
	GetTrust(ctx context.Context, id uuid.UUID) (federation.TrustView, error)
	ApproveTrust(ctx context.Context, a federation.TrustActor, in federation.TrustInput) (federation.TrustView, error)
	UpdateTrust(ctx context.Context, a federation.TrustActor, id uuid.UUID, in federation.TrustInput) (federation.TrustView, error)
	RevokeTrust(ctx context.Context, a federation.TrustActor, id uuid.UUID) error
	RepinTrust(ctx context.Context, a federation.TrustActor, id uuid.UUID, in federation.RepinInput) (federation.TrustView, error)
	SelfFingerprint() string
	Identity() (federation.Identity, error)
	// OrgExists: org trust is an organization feature (§0.1).
	OrgExists(ctx context.Context) (bool, error)
	// LinkHealth: per-link frames, last frame and denials by cause (§14.6).
	LinkHealth() []federation.LinkHealth
}

func (h *HTTP) registerTrust(v1 fiber.Router) {
	if h.Trust == nil {
		return
	}
	v1.Get("/trusted-servers", h.trustList)
	v1.Post("/trusted-servers", h.trustApprove)
	v1.Get("/trusted-servers/:id", h.trustGet)
	v1.Patch("/trusted-servers/:id", h.trustUpdate)
	v1.Delete("/trusted-servers/:id", h.trustRevoke)
	v1.Post("/trusted-servers/:id/repin", h.trustRepin)
	v1.Get("/federation/health", h.federationHealth)
}

// federationHealth lists per-link counters since the process started;
// ids and peer URLs only, never note content or paths.
func (h *HTTP) federationHealth(c *fiber.Ctx) error {
	rows := h.Trust.LinkHealth()
	if rows == nil {
		rows = []federation.LinkHealth{}
	}
	return c.JSON(fiber.Map{"items": rows})
}

func trustActor(c *fiber.Ctx) federation.TrustActor {
	a := actorOf(c)
	t := tokenOf(c)
	out := federation.TrustActor{AdminTokenID: a.TokenID, IP: a.IP}
	if t.IsSession() && t.UserID != nil {
		u := *t.UserID
		out.UserID = &u
	}
	return out
}

// trustStepUp enforces §15.2 (trust approve/revoke/repin need step-up):
// an lps_ panel session must have stepped up within StepUpTTL; an lpa_
// token is minted on the host and passes, like the other step-up routes.
func (h *HTTP) trustStepUp(c *fiber.Ctx) bool {
	if t := tokenOf(c); t.IsSession() && !t.SteppedUp(h.Service.clock()) {
		_ = h.fail(c, domain.ErrStepUpRequired)
		return false
	}
	return true
}

func (h *HTTP) trustList(c *fiber.Ctx) error {
	items, err := h.Trust.ListTrusts(c.UserContext())
	if err != nil {
		return h.fail(c, err)
	}
	self := fiber.Map{"fingerprint": h.Trust.SelfFingerprint()}
	if id, err := h.Trust.Identity(); err == nil {
		self["url"] = id.URL
	}
	return c.JSON(fiber.Map{"items": items, "self": self})
}

func (h *HTTP) trustGet(c *fiber.Ctx) error {
	id, ok := idParam(c, "id")
	if !ok {
		return notFound(c)
	}
	v, err := h.Trust.GetTrust(c.UserContext(), id)
	if err != nil {
		return h.fail(c, err)
	}
	return c.JSON(v)
}

// trustBody reads an approve/patch body. Absent keys stay unchanged; an
// explicit null clears ceiling, allowed_subjects and expires_at.
func trustBody(c *fiber.Ctx) (federation.TrustInput, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(c.Body(), &raw); err != nil {
		return federation.TrustInput{}, badRequest(c, "body", "invalid JSON")
	}
	var in federation.TrustInput
	bad := func(field string) (federation.TrustInput, error) {
		return federation.TrustInput{}, badRequest(c, field, "invalid value")
	}
	for k, v := range raw {
		isNull := string(v) == "null"
		switch k {
		case "url":
			if json.Unmarshal(v, &in.URL) != nil {
				return bad(k)
			}
		case "public_key":
			if json.Unmarshal(v, &in.PublicKey) != nil {
				return bad(k)
			}
		case "fingerprint":
			if json.Unmarshal(v, &in.Fingerprint) != nil {
				return bad(k)
			}
		case "org_name":
			var s string
			if json.Unmarshal(v, &s) != nil {
				return bad(k)
			}
			in.OrgName = &s
		case "trust_level":
			var s string
			if json.Unmarshal(v, &s) != nil {
				return bad(k)
			}
			in.TrustLevel = &s
		case "ceiling", "allowed_subjects":
			var list []string
			if !isNull && json.Unmarshal(v, &list) != nil {
				return bad(k)
			}
			if !isNull && list == nil {
				list = []string{}
			}
			if k == "ceiling" {
				in.Ceiling = &list
			} else {
				in.AllowedSubjects = &list
			}
		case "expires_at":
			var at *time.Time
			if !isNull {
				var t time.Time
				if json.Unmarshal(v, &t) != nil {
					return bad(k)
				}
				at = &t
			}
			in.ExpiresAt = &at
		case "file_quota_mb":
			var q *int
			if !isNull {
				var n int
				if json.Unmarshal(v, &n) != nil || n < 0 {
					return bad(k)
				}
				q = &n
			}
			in.FileQuotaMB = &q
		default:
			return federation.TrustInput{}, badRequest(c, k, "unknown field")
		}
	}
	return in, nil
}

func (h *HTTP) trustApprove(c *fiber.Ctx) error {
	if !h.trustStepUp(c) {
		return nil
	}
	ok, err := h.Trust.OrgExists(c.UserContext())
	if err != nil {
		return h.fail(c, err)
	}
	if !ok {
		return h.fail(c, domain.ErrOrgRequired)
	}
	in, err := trustBody(c)
	if err != nil {
		return err
	}
	v, err := h.Trust.ApproveTrust(c.UserContext(), trustActor(c), in)
	if err != nil {
		return h.fail(c, err)
	}
	return c.Status(fiber.StatusCreated).JSON(v)
}

func (h *HTTP) trustUpdate(c *fiber.Ctx) error {
	id, ok := idParam(c, "id")
	if !ok {
		return notFound(c)
	}
	in, err := trustBody(c)
	if err != nil {
		return err
	}
	if in.URL != "" || in.PublicKey != "" || in.Fingerprint != "" {
		return badRequest(c, "body", "url and key cannot change; revoke and approve, or repin")
	}
	// Widening a trust is an approval in all but name: a level, ceiling
	// or subject change needs step-up too (§15.2 reading).
	if (in.TrustLevel != nil || in.Ceiling != nil || in.AllowedSubjects != nil || in.ExpiresAt != nil) && !h.trustStepUp(c) {
		return nil
	}
	v, err := h.Trust.UpdateTrust(c.UserContext(), trustActor(c), id, in)
	if err != nil {
		return h.fail(c, err)
	}
	return c.JSON(v)
}

func (h *HTTP) trustRevoke(c *fiber.Ctx) error {
	id, ok := idParam(c, "id")
	if !ok {
		return notFound(c)
	}
	if !h.trustStepUp(c) {
		return nil
	}
	if err := h.Trust.RevokeTrust(c.UserContext(), trustActor(c), id); err != nil {
		return h.fail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *HTTP) trustRepin(c *fiber.Ctx) error {
	id, ok := idParam(c, "id")
	if !ok {
		return notFound(c)
	}
	if !h.trustStepUp(c) {
		return nil
	}
	var in federation.RepinInput
	if err := decode(c, &in); err != nil {
		return err
	}
	v, err := h.Trust.RepinTrust(c.UserContext(), trustActor(c), id, in)
	if err != nil {
		return h.fail(c, err)
	}
	return c.JSON(v)
}
