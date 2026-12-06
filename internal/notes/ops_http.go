package notes

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

func itoaSeconds(d time.Duration) string {
	return strconv.Itoa(int(max(d/time.Second, 1)))
}

// OpsOrigin derives a request's op origin from its credential, never from
// the body (SPEC-OPS §10.5): a session is op:<client kind it was issued
// to>; an `lpk_` agent token is ai:<runtime it was minted for>
// (docs/SPEC-AI.md §7). A session can never yield ai:*, a token never op:*.
func OpsOrigin(c *fiber.Ctx) string {
	if a := capguard.AgentFrom(c); a != nil {
		return a.Token.Origin()
	}
	client := domain.DefaultClient
	if sess := auth.SessionFromCtx(c); sess != nil {
		client = sess.ClientOf()
	}
	return wsync.OriginOpPrefix + client
}

func opsCaller(c *fiber.Ctx) OpsCaller {
	uid, _ := capguard.UserIDFrom(c)
	name := ""
	if u := auth.UserFromCtx(c); u != nil {
		name = u.Username
	}
	return OpsCaller{UserID: uid, Username: name, Origin: OpsOrigin(c), IP: c.IP(), UA: string(c.Request().Header.UserAgent()), Agent: capguard.AgentFrom(c)}
}

func sendOps(c *fiber.Ctx, status int, resp OpsResponse, header map[string]string) error {
	for k, v := range header {
		c.Set(k, v)
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.Status(status).JSON(resp)
}

// RegisterOps mounts the executor routes (SPEC-OPS §10, §12) on the
// authenticated /api group.
func (h *Handlers) RegisterOps(r fiber.Router) {
	resolver := h.svc.resolver
	// The route needs note.read; each op's own caps are checked inside.
	r.Post("/vaults/:vault/ops", capguard.RequireCapability(resolver, domain.CapNoteRead), h.execOps)
	r.Post("/changesets/:id/revert", h.revertChangeset)
	r.Get("/vaults/:vault/notes/:id/outline", capguard.RequireCapability(resolver, domain.CapNoteRead), h.outline)
	r.Get("/vaults/:vault/notes/:id/structure", capguard.RequireCapability(resolver, domain.CapNoteRead), h.structure)
}

// execOps — POST /api/vaults/:vault/ops
func (h *Handlers) execOps(c *fiber.Ctx) error {
	vaultID, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	body := c.Body()
	if len(body) > maxOpsRequestBody {
		status, resp := failRequest(ops.ErrInvalidArgs, map[string]any{"reason": "the request body is larger than 1 MiB"})
		return sendOps(c, status, resp, nil)
	}
	var req OpsRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() {
		// A mirror refuses whatever it cannot tell is a read.
		if h.svc.mirrorFor(c.UserContext(), vaultID, opsCaller(c).UserID) {
			status, resp := failRequest(codeMirrorReadOnly, nil)
			return sendOps(c, status, resp, nil)
		}
		status, resp := failRequest(ops.ErrInvalidArgs, map[string]any{"reason": "invalid JSON body"})
		return sendOps(c, status, resp, nil)
	}
	header := map[string]string{}
	status, resp := h.svc.ExecOps(c.UserContext(), vaultID, opsCaller(c), req, header)
	return sendOps(c, status, resp, header)
}

// revertChangeset — POST /api/changesets/:id/revert
func (h *Handlers) revertChangeset(c *fiber.Ctx) error {
	id := strings.TrimSpace(c.Params("id"))
	if !strings.HasPrefix(id, "cs_") || len(id) != 29 {
		status, resp := failRequest(ops.ErrNotFound, nil)
		return sendOps(c, status, resp, nil)
	}
	header := map[string]string{}
	status, resp := h.svc.RevertChangeset(c.UserContext(), id, opsCaller(c), header)
	return sendOps(c, status, resp, header)
}

// ReadOp runs a read op on one note without Yjs state (SPEC-OPS §10.8)
// and returns its result plus an ETag of the note's state (epoch + state
// vector).
func (s *Service) ReadOp(ctx context.Context, vaultID uuid.UUID, noteID string, pick func(kind string) (string, bool)) (any, string, *OpError) {
	n, err := s.notes.Get(ctx, vaultID, noteID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, "", newOpError(ops.ErrNotFound, nil)
		}
		return nil, "", newOpError(codeInternal, nil)
	}
	if s.docs == nil {
		return nil, "", newOpError(codeCRDTUnavailable, nil)
	}
	front, err := s.noteFront(ctx, vaultID, n)
	if err != nil {
		return nil, "", newOpError(codeInternal, nil)
	}
	kind := opKind(n.Path, front)
	name, ok := pick(kind)
	if !ok {
		return nil, "", newOpError(ops.ErrWrongKind, map[string]any{"kind": kind})
	}
	text, sv, cur, err := s.readText(ctx, vaultID, n.ID)
	if err != nil {
		return nil, "", newOpError(codeInternal, nil)
	}
	today := time.Now()
	if s.ops != nil {
		today = s.now().In(s.ops.tz)
	}
	out, oe := runPlanner(name, text, nil, ops.Ctx{Kind: kind, Frontmatter: ops.FrontmatterExternal, Meta: jsonMeta(front), Today: today.Format("2006-01-02"), Path: n.Path})
	if oe != nil {
		return nil, "", fromPlanError(oe)
	}
	sum := sha256.Sum256(append([]byte(cur.CRDTEpoch+"\n"+name+"\n"), sv...))
	return out.Result, `"` + hex.EncodeToString(sum[:16]) + `"`, nil
}

// mirrorFor reports whether vaultID is a read-only mirror for user.
func (s *Service) mirrorFor(ctx context.Context, vaultID, user uuid.UUID) bool {
	if s.isMirror(ctx, vaultID) {
		return true
	}
	role, err := s.resolver.RoleForUser(ctx, vaultID, user)
	return err == nil && role.MirrorReadOnly
}

func (h *Handlers) readOp(c *fiber.Ctx, pick func(kind string) (string, bool)) error {
	vaultID, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	id, err := noteIDParam(c)
	if err != nil {
		return nil
	}
	result, etag, oe := h.svc.ReadOp(c.UserContext(), vaultID, id, pick)
	if oe != nil {
		return c.Status(opStatus(oe.Code)).JSON(fiber.Map{"error": oe.Code, "message_pt": oe.MessagePT, "details": oe.Details})
	}
	c.Set(fiber.HeaderETag, etag)
	c.Set(fiber.HeaderCacheControl, "private, no-cache")
	if inm := c.Get(fiber.HeaderIfNoneMatch); inm != "" && inm == etag {
		return c.SendStatus(http.StatusNotModified)
	}
	return c.JSON(result)
}

// outline — GET /api/vaults/:vault/notes/:id/outline (= note.outline)
func (h *Handlers) outline(c *fiber.Ctx) error {
	return h.readOp(c, func(kind string) (string, bool) {
		o, ok := specops.MustDefault().Op("note.outline")
		return "note.outline", ok && o.AppliesTo(kind)
	})
}

// structure — GET /api/vaults/:vault/notes/:id/structure (= board.read
// for a board, canvas.read for a canvas)
func (h *Handlers) structure(c *fiber.Ctx) error {
	return h.readOp(c, func(kind string) (string, bool) {
		switch kind {
		case "board":
			return "board.read", true
		case "canvas":
			return "canvas.read", true
		}
		return "", false
	})
}
