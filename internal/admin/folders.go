package admin

import (
	"context"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// FolderRuleAdmin writes a book's restricted-folder rules for the admin
// API (docs/SPEC-ENTERPRISE.md §8.2, §8.9, §15.1): the public routes'
// checks, store, audit and notifications (*folders.Handlers).
type FolderRuleAdmin interface {
	AdminSaveRule(ctx context.Context, vaultID uuid.UUID, a folders.AdminActor, in folders.AdminRuleInput) (folders.AdminSaved, error)
	AdminDeleteRule(ctx context.Context, vaultID, ruleID uuid.UUID, a folders.AdminActor) error
	AdminAddManager(ctx context.Context, vaultID, ruleID uuid.UUID, a folders.AdminActor, kind string, subject uuid.UUID) error
}

// AdminFolders reads a book's restricted folders for the admin API
// (docs/SPEC-ENTERPRISE.md §8.9): prefixes, subjects and counts, never a
// note path below a prefix.
type AdminFolders interface {
	LoadRules(ctx context.Context, vaultID uuid.UUID) ([]*folders.Rule, error)
	CountUnder(ctx context.Context, vaultID uuid.UUID, rules []*folders.Rule) ([]int, error)
}

type folderACLJSON struct {
	SubjectKind string     `json:"subject_kind"`
	SubjectID   *uuid.UUID `json:"subject_id,omitempty"`
	SubjectRef  string     `json:"subject_ref,omitempty"`
	Level       string     `json:"level"`
}

type folderRuleJSON struct {
	ID     uuid.UUID       `json:"id"`
	Prefix string          `json:"prefix"`
	Notes  int             `json:"notes"`
	ACL    []folderACLJSON `json:"acl"`
}

func (h *HTTP) registerFolders(v1 fiber.Router) {
	if h.Folders == nil {
		return
	}
	v1.Get("/vaults/:id/folders", h.vaultFolders)
	if h.FolderRules == nil {
		return
	}
	v1.Put("/vaults/:id/folders", h.putFolderRule)
	v1.Delete("/vaults/:id/folders/:rule", h.deleteFolderRule)
	v1.Post("/vaults/:id/folders/:rule/managers", h.addFolderManager)
}

func folderActor(c *fiber.Ctx) folders.AdminActor {
	a := actorOf(c)
	t := tokenOf(c)
	out := folders.AdminActor{TokenID: a.TokenID, IP: a.IP, UA: string(c.Request().Header.UserAgent())}
	if t.IsSession() && t.UserID != nil {
		u := *t.UserID
		out.UserID = &u
	}
	return out
}

// folderBook gates a rule write by book kind, person and step-up. An
// admin manages rules on group and org books only, like grants (§7.3,
// §8.2): a personal book is metadata only (404, as on GET, §7.1); a
// standard book belongs to its owner (409 book_kind). person: the write
// can give someone access (a manager, or a delete that declassifies the
// folder), so it needs an lps_ panel session, never an lpa_ token (403
// session_required, §15.1, like grants and self-add): a person is
// attributed and audited. Every write needs a fresh step-up from an lps_
// session (§15.2; an lpa_ token is minted on the host and passes a
// create). Returns false when the answer is written.
func (h *HTTP) folderBook(c *fiber.Ctx, person bool) (uuid.UUID, bool) {
	id, ok := pathUUID(c)
	if !ok {
		_ = notFound(c)
		return uuid.Nil, false
	}
	v, err := h.Service.GetVault(c.UserContext(), id)
	if err != nil {
		_ = h.fail(c, err)
		return uuid.Nil, false
	}
	switch v.Kind {
	case domain.KindPersonal:
		_ = notFound(c)
		return uuid.Nil, false
	case domain.KindGroup, domain.KindOrg:
	default:
		_ = h.fail(c, domain.ErrBookKind.WithDetail("an admin manages folder rules on group and org books"))
		return uuid.Nil, false
	}
	t := tokenOf(c)
	if person && (!t.IsSession() || t.UserID == nil) {
		_ = errorJSON(c, fiber.StatusForbidden, "session_required", "deleting a folder rule or adding a manager needs an admin panel session (lps_)")
		return uuid.Nil, false
	}
	if t.IsSession() && !t.SteppedUp(h.Service.clock()) {
		_ = h.fail(c, domain.ErrStepUpRequired)
		return uuid.Nil, false
	}
	return id, true
}

// putFolderRule — PUT /admin/v1/vaults/{id}/folders {prefix, acl}: the
// public body (§8.9), create only (an id answers 409
// rule_update_refused). 201 {id, prefix, rekeyed}.
func (h *HTTP) putFolderRule(c *fiber.Ctx) error {
	var req folders.AdminRuleInput
	if err := decode(c, &req); err != nil {
		return err
	}
	id, ok := h.folderBook(c, false)
	if !ok {
		return nil
	}
	saved, err := h.FolderRules.AdminSaveRule(c.UserContext(), id, folderActor(c), req)
	if err != nil {
		return h.fail(c, err)
	}
	return c.Status(fiber.StatusCreated).JSON(fiber.Map{"id": saved.ID, "prefix": saved.Prefix, "rekeyed": saved.Rekeyed})
}

// deleteFolderRule — DELETE /admin/v1/vaults/{id}/folders/{rule}: 204.
func (h *HTTP) deleteFolderRule(c *fiber.Ctx) error {
	rule, ok := idParam(c, "rule")
	if !ok {
		return notFound(c)
	}
	id, ok := h.folderBook(c, true)
	if !ok {
		return nil
	}
	if err := h.FolderRules.AdminDeleteRule(c.UserContext(), id, rule, folderActor(c)); err != nil {
		return h.fail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

type folderManagerReq struct {
	SubjectKind string    `json:"subject_kind"`
	SubjectID   uuid.UUID `json:"subject_id"`
}

// addFolderManager — POST /admin/v1/vaults/{id}/folders/{rule}/managers
// {subject_kind: user|group, subject_id}: 204. Only for a rule whose
// managers all left (409 rule_has_managers otherwise; §8.2).
func (h *HTTP) addFolderManager(c *fiber.Ctx) error {
	rule, ok := idParam(c, "rule")
	if !ok {
		return notFound(c)
	}
	var req folderManagerReq
	if err := decode(c, &req); err != nil {
		return err
	}
	id, ok := h.folderBook(c, true)
	if !ok {
		return nil
	}
	if err := h.FolderRules.AdminAddManager(c.UserContext(), id, rule, folderActor(c), req.SubjectKind, req.SubjectID); err != nil {
		return h.fail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// vaultFolders — GET /admin/v1/vaults/{id}/folders. A personal book is
// metadata only for admins (§7.1): its rules are not listed.
func (h *HTTP) vaultFolders(c *fiber.Ctx) error {
	id, ok := pathUUID(c)
	if !ok {
		return notFound(c)
	}
	v, err := h.Service.GetVault(c.UserContext(), id)
	if err != nil {
		return h.fail(c, err)
	}
	if v.Kind == "personal" {
		return notFound(c)
	}
	rules, err := h.Folders.LoadRules(c.UserContext(), id)
	if err != nil {
		return h.fail(c, err)
	}
	counts, err := h.Folders.CountUnder(c.UserContext(), id, rules)
	if err != nil {
		return h.fail(c, err)
	}
	out := make([]folderRuleJSON, 0, len(rules))
	for i, r := range rules {
		j := folderRuleJSON{ID: r.ID, Prefix: r.Prefix, Notes: counts[i], ACL: []folderACLJSON{}}
		for _, a := range r.ACL {
			j.ACL = append(j.ACL, folderACLJSON{SubjectKind: a.SubjectKind, SubjectID: a.SubjectID, SubjectRef: a.SubjectRef, Level: a.Level.String()})
		}
		out = append(out, j)
	}
	return c.JSON(fiber.Map{"rules": out})
}
