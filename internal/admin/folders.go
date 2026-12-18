package admin

import (
	"context"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/folders"
)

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
