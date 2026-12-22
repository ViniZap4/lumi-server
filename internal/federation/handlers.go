package federation

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

type Handlers struct {
	svc      *Service
	resolver capguard.Resolver
	// rotateByIP / rotateByURL bound the anonymous rotation endpoint:
	// a peer rotates rarely; a flood only costs signature checks and
	// audit rows.
	rotateByIP  *auth.RateLimiter
	rotateByURL *auth.RateLimiter
	// rotatePre is charged on every rotation request before any work
	// (no parsing, no lookup). Generous: behind a proxy every caller is
	// one address, and the announcer retries a 429.
	rotatePre *auth.RateLimiter
	// acceptPre is the same for the accept, before any work.
	acceptPre *auth.RateLimiter
}

func NewHandlers(svc *Service, resolver capguard.Resolver) *Handlers {
	return &Handlers{svc: svc, resolver: resolver,
		rotateByIP:  auth.NewRateLimiter(10, time.Minute, 10*time.Minute),
		rotateByURL: auth.NewRateLimiter(20, time.Hour, 2*time.Hour),
		rotatePre:   auth.NewRateLimiter(60, time.Minute, 10*time.Minute),
		acceptPre:   auth.NewRateLimiter(60, time.Minute, 10*time.Minute)}
}

// RegisterPublic wires the unauthenticated server-to-server routes. It MUST
// be called before the authenticated /api group exists (Fiber group
// middleware is a prefix-scoped app.Use and would otherwise demand a user
// session from peer servers, which never have one).
func (h *Handlers) RegisterPublic(r fiber.Router) {
	r.Get("/api/federation/identity", h.identity)
	r.Post("/api/federation/accept", h.accept)
	r.Post("/api/federation/revoked", h.revoked)
	r.Post("/api/federation/rotate", h.rotate)
}

// RegisterAuthed wires the operator/admin routes on the authed group.
func (h *Handlers) RegisterAuthed(authed fiber.Router) {
	authed.Post("/federation/join", h.join)
	authed.Post("/vaults/:vault/federation-invites",
		capguard.RequireCapability(h.resolver, domain.CapVaultFederate), h.createInvite)
	authed.Get("/vaults/:vault/federation-invites",
		capguard.RequireCapability(h.resolver, domain.CapVaultFederate), h.listInvites)
	authed.Delete("/vaults/:vault/federation-invites/:token",
		capguard.RequireCapability(h.resolver, domain.CapVaultFederate), h.revokeInvite)
	authed.Get("/vaults/:vault/federations", h.listFederations)
	authed.Delete("/vaults/:vault/federations/:id",
		capguard.RequireCapability(h.resolver, domain.CapVaultFederate), h.revokeFederation)
	// Attachments switch (§14.8.9): a person's session only, never lpk_.
	authed.Patch("/vaults/:vault/federations/:id",
		capguard.RequireCapability(h.resolver, domain.CapVaultFederate), h.patchFederation)

	// F3: cross-server member grants (home side). member_key travels in
	// the body — it contains a URL, which has no business in a path.
	authed.Get("/vaults/:vault/federated-members", h.listFederatedMembers)
	authed.Post("/vaults/:vault/federated-members",
		capguard.RequireCapability(h.resolver, domain.CapMembersManage), h.addFederatedMember)
	authed.Patch("/vaults/:vault/federated-members",
		capguard.RequireCapability(h.resolver, domain.CapMembersManage), h.changeFederatedMember)
	authed.Delete("/vaults/:vault/federated-members",
		capguard.RequireCapability(h.resolver, domain.CapMembersManage), h.removeFederatedMember)
}

// ---- public --------------------------------------------------------------------

func (h *Handlers) identity(c *fiber.Ctx) error {
	ident, err := h.svc.Identity()
	if err != nil {
		return mapErr(c, err)
	}
	return c.JSON(ident)
}

func (h *Handlers) accept(c *fiber.Ctx) error {
	if !h.acceptPre.Allow(c.IP()) {
		return c.Status(http.StatusTooManyRequests).JSON(fiber.Map{"error": "rate_limited"})
	}
	var req AcceptRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	resp, err := h.svc.Accept(c.UserContext(), req)
	if err != nil {
		return mapErr(c, err)
	}
	return c.Status(http.StatusCreated).JSON(resp)
}

// revoked receives home's signed RevokeNotice (follower side). Public: the
// Ed25519 signature by the pinned home key is the authorisation.
func (h *Handlers) revoked(c *fiber.Ctx) error {
	var n RevokeNotice
	if err := c.BodyParser(&n); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	if err := h.svc.ApplyRevokeNotice(c.UserContext(), n); err != nil {
		return mapErr(c, err)
	}
	return c.SendStatus(http.StatusNoContent)
}

// maxRotateBody caps a rotation notice (the global limit is 4 MiB).
const maxRotateBody = 4 << 10

// rotate — POST /api/federation/rotate: a peer announces its new key,
// signed by the key this server pinned (docs/SPEC-ENTERPRISE.md §14.4).
func (h *Handlers) rotate(c *fiber.Ctx) error {
	if !h.rotatePre.Allow(c.IP()) {
		return c.Status(http.StatusTooManyRequests).JSON(fiber.Map{"error": "rate_limited"})
	}
	// A notice is a URL, two keys and two signatures: a few hundred bytes.
	if c.Request().Header.ContentLength() > maxRotateBody || len(c.Body()) > maxRotateBody {
		return c.Status(http.StatusRequestEntityTooLarge).JSON(fiber.Map{"error": "body_too_large"})
	}
	var n RotationNotice
	if err := c.BodyParser(&n); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	// The signature is checked first; only notices that do not verify
	// spend the per-caller and per-peer budgets (behind a proxy every
	// caller is one address): junk cannot keep a real rotation out.
	ip := c.IP()
	allow := func(url string) bool { return h.rotateByIP.Allow(ip) && h.rotateByURL.Allow(url) }
	if err := h.svc.ApplyRotationLimited(c.UserContext(), n, allow); err != nil {
		return mapErr(c, err)
	}
	return c.SendStatus(http.StatusNoContent)
}

// ---- authed --------------------------------------------------------------------

type joinReq struct {
	HomeURL      string `json:"home_url"`
	Token        string `json:"token"`
	Jurisdiction string `json:"jurisdiction,omitempty"`
	// Mode the operator expects: "replica" (default) or "mirror".
	Mode string `json:"mode,omitempty"`
}

func (h *Handlers) join(c *fiber.Ctx) error {
	actor, ok := capguard.UserIDFrom(c)
	if !ok {
		return c.Status(http.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}
	var req joinReq
	if err := c.BodyParser(&req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	replica, fed, err := h.svc.Join(c.UserContext(), JoinInput{
		HomeURL:      req.HomeURL,
		Token:        req.Token,
		Jurisdiction: req.Jurisdiction,
		Mode:         req.Mode,
		Actor:        actor,
		IP:           c.IP(),
		UserAgent:    string(c.Request().Header.UserAgent()),
	})
	if err != nil {
		return mapErr(c, err)
	}
	return c.Status(http.StatusCreated).JSON(fiber.Map{
		"vault":      fiber.Map{"id": replica.ID, "slug": replica.Slug, "name": replica.Name},
		"federation": toFederationDTO(fed, LinkStats{}),
	})
}

type createInviteReq struct {
	ServerURLHint string     `json:"server_url_hint,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	// Mode: "replica" (default) or "mirror" (one-way read-only copy).
	Mode string `json:"mode,omitempty"`
	// SeverPolicy (mirrors): "keep" (default) or "purge".
	SeverPolicy string `json:"sever_policy,omitempty"`
	// Publish makes a publish mirror (M3, §A15): {"allowed": true,
	// "scope": "flagged"|"all"|"folder:<prefix>", "index": false}. Needs
	// vault.manage on top of vault.federate.
	Publish *PublishPolicy `json:"publish,omitempty"`
}

func (h *Handlers) createInvite(c *fiber.Ctx) error {
	vid, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	actor, ok := capguard.UserIDFrom(c)
	if !ok {
		return c.Status(http.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}
	var req createInviteReq
	if err := c.BodyParser(&req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	if req.Publish != nil {
		// Publishing is an owner decision (LGPD consent): vault.manage
		// on top of vault.federate.
		if err := capguard.Require(c, h.resolver, vid, domain.CapVaultManage); err != nil {
			return nil
		}
	}
	in := CreateInviteInput{
		Publish:       req.Publish,
		VaultID:       vid,
		Actor:         actor,
		ServerURLHint: req.ServerURLHint,
		Mode:          req.Mode,
		SeverPolicy:   req.SeverPolicy,
		IP:            c.IP(),
		UserAgent:     string(c.Request().Header.UserAgent()),
	}
	if req.ExpiresAt != nil {
		in.ExpiresAt = *req.ExpiresAt
	}
	inv, err := h.svc.CreateInvite(c.UserContext(), in)
	if err != nil {
		return mapErr(c, err)
	}
	return c.Status(http.StatusCreated).JSON(toInviteDTO(inv))
}

func (h *Handlers) listInvites(c *fiber.Ctx) error {
	vid, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	invs, err := h.svc.ListInvites(c.UserContext(), vid)
	if err != nil {
		return mapErr(c, err)
	}
	out := make([]fiber.Map, 0, len(invs))
	for _, inv := range invs {
		out = append(out, toInviteDTO(inv))
	}
	return c.JSON(fiber.Map{"invites": out})
}

func (h *Handlers) revokeInvite(c *fiber.Ctx) error {
	vid, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	actor, _ := capguard.UserIDFrom(c)
	if err := h.svc.RevokeInvite(c.UserContext(), vid, c.Params("token"), actor, c.IP(), string(c.Request().Header.UserAgent())); err != nil {
		return mapErr(c, err)
	}
	return c.SendStatus(http.StatusNoContent)
}

func (h *Handlers) listFederations(c *fiber.Ctx) error {
	vid, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	// LGPD member notice: every member may see where the vault's data goes,
	// so membership (not a capability) is the gate.
	if err := capguard.RequireMembership(c, h.resolver, vid); err != nil {
		return nil
	}
	feds, err := h.svc.ListFederations(c.UserContext(), vid)
	if err != nil {
		return mapErr(c, err)
	}
	out := make([]fiber.Map, 0, len(feds))
	for _, f := range feds {
		out = append(out, toFederationDTO(f, h.svc.MirrorLinkStats(c.UserContext(), f)))
	}
	return c.JSON(fiber.Map{"federations": out})
}

func (h *Handlers) revokeFederation(c *fiber.Ctx) error {
	vid, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	fedID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_federation_id"})
	}
	actor, _ := capguard.UserIDFrom(c)
	if err := h.svc.RevokeFederation(c.UserContext(), vid, fedID, actor, c.IP(), string(c.Request().Header.UserAgent())); err != nil {
		return mapErr(c, err)
	}
	return c.SendStatus(http.StatusNoContent)
}

// patchFederation changes a link's `files` switch (the only field).
func (h *Handlers) patchFederation(c *fiber.Ctx) error {
	if capguard.RequireSession(c) != nil {
		return nil
	}
	vid, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	fedID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	}
	var body struct {
		Files *bool `json:"files"`
	}
	dec := json.NewDecoder(bytes.NewReader(c.Body()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || body.Files == nil || dec.More() {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	actor, _ := capguard.UserIDFrom(c)
	f, err := h.svc.SetLinkFiles(c.UserContext(), vid, fedID, *body.Files, actor, c.IP(), string(c.Request().Header.UserAgent()))
	if err != nil {
		return mapErr(c, err)
	}
	return c.JSON(toFederationDTO(f, h.svc.MirrorLinkStats(c.UserContext(), f)))
}

// ---- federated members (F3) -------------------------------------------------------

type federatedMemberReq struct {
	MemberKey string    `json:"member_key"`
	RoleID    uuid.UUID `json:"role_id"`
}

func (h *Handlers) listFederatedMembers(c *fiber.Ctx) error {
	vid, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	if err := capguard.RequireMembership(c, h.resolver, vid); err != nil {
		return nil
	}
	rows, err := h.svc.ListFederatedMembers(c.UserContext(), vid)
	if err != nil {
		return mapErr(c, err)
	}
	out := make([]fiber.Map, 0, len(rows))
	for _, m := range rows {
		out = append(out, fiber.Map{
			"member_key": m.MemberKey,
			"role_id":    m.RoleID,
			"role_name":  m.RoleName,
			"joined_at":  m.JoinedAt.UTC().Format(time.RFC3339),
		})
	}
	return c.JSON(fiber.Map{"federated_members": out})
}

func (h *Handlers) addFederatedMember(c *fiber.Ctx) error {
	vid, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	actor, _ := capguard.UserIDFrom(c)
	var req federatedMemberReq
	if err := c.BodyParser(&req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	if req.RoleID == uuid.Nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "role_id_required"})
	}
	if _, err := h.svc.mayGrantFederated(c.UserContext(), h.resolver, vid, actor, req.MemberKey, &req.RoleID); err != nil {
		return mapErr(c, err)
	}
	if err := h.svc.AddFederatedMember(c.UserContext(), vid, req.MemberKey, req.RoleID, actor, c.IP(), string(c.Request().Header.UserAgent())); err != nil {
		return mapErr(c, err)
	}
	return c.SendStatus(http.StatusCreated)
}

func (h *Handlers) changeFederatedMember(c *fiber.Ctx) error {
	vid, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	actor, _ := capguard.UserIDFrom(c)
	var req federatedMemberReq
	if err := c.BodyParser(&req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	if req.RoleID == uuid.Nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "role_id_required"})
	}
	was, err := h.svc.mayGrantFederated(c.UserContext(), h.resolver, vid, actor, req.MemberKey, &req.RoleID)
	if err != nil {
		return mapErr(c, err)
	}
	if err := h.svc.ChangeFederatedMemberRole(c.UserContext(), vid, req.MemberKey, req.RoleID, was, actor, c.IP(), string(c.Request().Header.UserAgent())); err != nil {
		return mapErr(c, err)
	}
	return c.SendStatus(http.StatusNoContent)
}

func (h *Handlers) removeFederatedMember(c *fiber.Ctx) error {
	vid, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	actor, _ := capguard.UserIDFrom(c)
	var req federatedMemberReq
	if err := c.BodyParser(&req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	was, err := h.svc.mayGrantFederated(c.UserContext(), h.resolver, vid, actor, req.MemberKey, nil)
	if err != nil {
		return mapErr(c, err)
	}
	if err := h.svc.RemoveFederatedMember(c.UserContext(), vid, req.MemberKey, was, actor, c.IP(), string(c.Request().Header.UserAgent())); err != nil {
		return mapErr(c, err)
	}
	return c.SendStatus(http.StatusNoContent)
}

// ---- DTOs ----------------------------------------------------------------------

func toInviteDTO(inv domain.FederationInvite) fiber.Map {
	return fiber.Map{
		"token":           inv.Token,
		"vault_id":        inv.VaultID,
		"server_url_hint": inv.ServerURLHint,
		"expires_at":      inv.ExpiresAt.UTC().Format(time.RFC3339),
		"created_at":      inv.CreatedAt.UTC().Format(time.RFC3339),
		"used":            inv.UsedAt != nil,
		"revoked":         inv.RevokedAt != nil,
		"mode":            orDefault(inv.Mode, ModeReplica),
		"sever_policy":    orDefault(inv.SeverPolicy, SeverKeep),
		"publish":         UnmarshalPublish(inv.Publish),
	}
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func toFederationDTO(f domain.Federation, st LinkStats) fiber.Map {
	out := fiber.Map{
		"id":             f.ID,
		"vault_id":       f.VaultID,
		"role":           f.Role,
		"peer_url":       f.PeerURL,
		"status":         f.Status,
		"last_acked_seq": f.LastAckedSeq,
		"created_at":     f.CreatedAt.UTC().Format(time.RFC3339),
		"mode":           orDefault(f.Mode, ModeReplica),
		"sever_policy":   orDefault(f.SeverPolicy, SeverKeep),
		"publish":        UnmarshalPublish(f.Publish),
		"paused":         f.PausedAt != nil,
		"files":          f.Files,
	}
	if f.Mode == ModeMirror {
		if f.Role == "home" {
			out["mirror_acked_seq"] = f.MirrorAckedSeq
			out["head_seq"] = st.HeadSeq
			out["lag_seq"] = st.LagSeq
			out["pending_deletes"] = st.PendingDeletes
			out["oldest_pending_delete_at"] = nil
			if st.OldestPendingDeleteAt != nil {
				out["oldest_pending_delete_at"] = st.OldestPendingDeleteAt.UTC().Format(time.RFC3339)
			}
			out["erasure_lagging"] = st.ErasureLagging
		} else {
			out["home_seq"] = f.HomeSeq
			out["promoted"] = f.PromotedAt != nil
			out["last_integrity_at"] = nil
			if f.LastIntegrityAt != nil {
				out["last_integrity_at"] = f.LastIntegrityAt.UTC().Format(time.RFC3339)
			}
		}
	}
	out["last_contact_at"] = nil
	if f.LastContactAt != nil {
		out["last_contact_at"] = f.LastContactAt.UTC().Format(time.RFC3339)
	}
	if f.Jurisdiction != nil {
		out["jurisdiction"] = *f.Jurisdiction
	}
	if f.RevokedAt != nil {
		out["revoked_at"] = f.RevokedAt.UTC().Format(time.RFC3339)
	}
	return out
}

func mapErr(c *fiber.Ctx, err error) error {
	var coded *domain.CodedError
	if errors.As(err, &coded) {
		return c.Status(coded.Status).JSON(fiber.Map{"error": coded.Code})
	}
	switch {
	case errors.Is(err, domain.ErrMirrorUnsupported):
		return c.Status(http.StatusConflict).JSON(fiber.Map{"error": "mirror_unsupported"})
	case errors.Is(err, domain.ErrMirrorReadOnly):
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "mirror_read_only"})
	case errors.Is(err, domain.ErrNotFound):
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	case errors.Is(err, domain.ErrValidation):
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "validation", "message": err.Error()})
	case errors.Is(err, domain.ErrConflict):
		return c.Status(http.StatusConflict).JSON(fiber.Map{"error": "conflict"})
	case errors.Is(err, domain.ErrForbidden):
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	case errors.Is(err, domain.ErrUnauthorized):
		return c.Status(http.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	default:
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
	}
}
