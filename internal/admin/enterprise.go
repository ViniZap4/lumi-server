package admin

import (
	"context"
	"encoding/json"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/access"
	"github.com/ViniZap4/lumi-server/internal/groups"
	"github.com/ViniZap4/lumi-server/internal/orgs"
	"github.com/ViniZap4/lumi-server/internal/vaults"
)

// Enterprise wires the organization routes of docs/SPEC-ENTERPRISE.md
// §15.1 (wave E1). A server admin can do everything an org owner can
// (§3.2) but never reaches a personal book (§7.2). Step-up for these
// routes arrives with the panel confirmations (SPEC-ADMIN A3, E3); until
// then the admin token or session is the gate.
type Enterprise struct {
	Orgs   *orgs.Service
	Groups *groups.Service
	Store  EnterpriseStore
}

// EnterpriseStore is what the admin routes read directly
// (*pg.EnterpriseStore).
type EnterpriseStore interface {
	GroupGrantBooks(ctx context.Context, group uuid.UUID, ancestors []uuid.UUID) ([]uuid.UUID, error)
}

func (h *HTTP) registerEnterprise(v1 fiber.Router) {
	if h.Enterprise == nil {
		return
	}
	v1.Get("/org", h.entGetOrg)
	v1.Post("/org", h.entCreateOrg)
	v1.Patch("/org", h.entUpdateOrg)
	v1.Delete("/org", h.entDeleteOrg)
	v1.Get("/org/members", h.entOrgMembers)
	v1.Patch("/org/members/:id", h.entOrgMemberRole)
	v1.Get("/groups", h.entListGroups)
	v1.Post("/groups", h.entCreateGroup)
	v1.Get("/groups/tree", h.entGroupTree)
	v1.Get("/groups/:id", h.entGetGroup)
	v1.Patch("/groups/:id", h.entUpdateGroup)
	v1.Delete("/groups/:id", h.entDeleteGroup)
	v1.Get("/groups/:id/members", h.entGroupMembers)
	v1.Put("/groups/:id/members/:user", h.entSetGroupMember)
	v1.Delete("/groups/:id/members/:user", h.entRemoveGroupMember)
	v1.Post("/groups/:id/parent", h.entReparent)
	v1.Get("/users/:id/groups", h.entUserGroups)
	v1.Get("/vaults/:id/grants", h.entListGrants)
	v1.Put("/vaults/:id/grants", h.entPutGrant)
	v1.Delete("/vaults/:id/grants/:grant", h.entDeleteGrant)
	v1.Post("/vaults/:id/self-add", h.entSelfAdd)
	v1.Patch("/vaults/:id", h.entPatchVault)
	v1.Get("/access/matrix", h.entMatrix)
}

// entActor is the admin acting as an org owner. Self-add needs a user,
// so only an lps_ session can self-add.
func entActor(c *fiber.Ctx) orgs.Actor {
	a := actorOf(c)
	t := tokenOf(c)
	out := orgs.Actor{ServerAdmin: true, StepUp: true, IP: a.IP, AdminToken: a.TokenID}
	if t.IsSession() && t.UserID != nil {
		out.UserID = *t.UserID
	}
	return out
}

// entPerson is entActor for changes that can bring the actor access
// (group membership, grants): they need a person (an lps_ session), so a
// self-join or a grant to one's own group is seen, audited and announced
// (§4.3, T5). An lpa_ token has no account to compare with.
func entPerson(c *fiber.Ctx) (orgs.Actor, bool) {
	a := entActor(c)
	if a.UserID == uuid.Nil {
		_ = errorJSON(c, fiber.StatusForbidden, "session_required", "group membership and grants need an admin user session")
		return a, false
	}
	return a, true
}

// entFail renders the enterprise refusals, then the admin errors.
func (h *HTTP) entFail(c *fiber.Ctx, err error) error {
	return h.fail(c, err)
}

func idParam(c *fiber.Ctx, name string) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Params(name))
	return id, err == nil
}

func notFound(c *fiber.Ctx) error { return errorJSON(c, fiber.StatusNotFound, "not_found", "") }

// ---- org -------------------------------------------------------------------------------

type orgJSON struct {
	ID                 uuid.UUID `json:"id"`
	Name               string    `json:"name"`
	Slug               string    `json:"slug"`
	DefaultRole        string    `json:"default_role"`
	AuditRetentionDays int       `json:"audit_retention_days"`
	CreatedAt          string    `json:"created_at"`
}

func toOrgJSON(o access.Org) orgJSON {
	return orgJSON{ID: o.ID, Name: o.Name, Slug: o.Slug, DefaultRole: o.DefaultRole,
		AuditRetentionDays: o.AuditRetentionDays, CreatedAt: ts(o.CreatedAt)}
}

func (h *HTTP) entGetOrg(c *fiber.Ctx) error {
	o, err := h.Enterprise.Orgs.GetOrg(c.UserContext())
	if err != nil {
		return h.entFail(c, err)
	}
	return c.JSON(toOrgJSON(o))
}

type createOrgReq struct {
	Name               string   `json:"name"`
	Slug               string   `json:"slug"`
	DefaultRole        string   `json:"default_role"`
	AuditRetentionDays int      `json:"audit_retention_days"`
	Owners             []string `json:"owners"`
}

func (h *HTTP) entCreateOrg(c *fiber.Ctx) error {
	var req createOrgReq
	if err := decode(c, &req); err != nil {
		return err
	}
	ctx := c.UserContext()
	owners := make([]uuid.UUID, 0, len(req.Owners))
	for _, o := range req.Owners {
		if id, err := uuid.Parse(o); err == nil {
			owners = append(owners, id)
			continue
		}
		u, err := h.Service.Store.GetUserByUsername(ctx, o)
		if err != nil {
			return badRequest(c, "owners", "unknown user "+o)
		}
		owners = append(owners, u.ID)
	}
	org, err := h.Enterprise.Orgs.CreateOrg(ctx, entActor(c), orgs.CreateOrgInput{
		Name: req.Name, Slug: req.Slug, DefaultRole: req.DefaultRole,
		AuditRetentionDays: req.AuditRetentionDays, Owners: owners,
	})
	if err != nil {
		return h.entFail(c, err)
	}
	return c.Status(fiber.StatusCreated).JSON(toOrgJSON(org))
}

type updateOrgReq struct {
	Name        *string `json:"name"`
	DefaultRole *string `json:"default_role"`
}

func (h *HTTP) entUpdateOrg(c *fiber.Ctx) error {
	var req updateOrgReq
	if err := decode(c, &req); err != nil {
		return err
	}
	org, err := h.Enterprise.Orgs.UpdateOrg(c.UserContext(), entActor(c), req.Name, req.DefaultRole)
	if err != nil {
		return h.entFail(c, err)
	}
	return c.JSON(toOrgJSON(org))
}

func (h *HTTP) entDeleteOrg(c *fiber.Ctx) error {
	if err := h.Enterprise.Orgs.DeleteOrg(c.UserContext(), entActor(c)); err != nil {
		return h.entFail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *HTTP) entOrgMembers(c *fiber.Ctx) error {
	limit, err := queryLimit(c, maxListLimit, maxListLimit)
	if err != nil {
		return err
	}
	after, err := decodeKey(c)
	if err != nil {
		return err
	}
	q, err := querySearch(c)
	if err != nil {
		return err
	}
	rows, more, err := h.Enterprise.Orgs.ListMembers(c.UserContext(), entActor(c), q, after, limit)
	if err != nil {
		return h.entFail(c, err)
	}
	return c.JSON(newPage(rows, more, orgs.MemberJSON, func(m access.OrgMemberRow) string { return encodeKey(m.Username) }))
}

type roleBody struct {
	Role string `json:"role"`
}

func (h *HTTP) entOrgMemberRole(c *fiber.Ctx) error {
	id, ok := pathUUID(c)
	if !ok {
		return notFound(c)
	}
	var req roleBody
	if err := decode(c, &req); err != nil {
		return err
	}
	if err := h.Enterprise.Orgs.SetMemberRole(c.UserContext(), entActor(c), id, req.Role); err != nil {
		return h.entFail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// ---- groups ------------------------------------------------------------------------------

func (h *HTTP) entListGroups(c *fiber.Ctx) error {
	gs, err := h.Enterprise.Groups.List(c.UserContext(), entActor(c))
	if err != nil {
		return h.entFail(c, err)
	}
	out := make([]fiber.Map, 0, len(gs))
	for _, g := range gs {
		out = append(out, groups.GroupJSON(g))
	}
	return c.JSON(fiber.Map{"items": out})
}

type treeNode struct {
	ID       uuid.UUID   `json:"id"`
	Slug     string      `json:"slug"`
	Name     string      `json:"name"`
	Depth    int         `json:"depth"`
	Members  int         `json:"members"`
	Children []*treeNode `json:"children"`
}

func (h *HTTP) entGroupTree(c *fiber.Ctx) error {
	gs, err := h.Enterprise.Groups.List(c.UserContext(), entActor(c))
	if err != nil {
		return h.entFail(c, err)
	}
	nodes := map[uuid.UUID]*treeNode{}
	for _, g := range gs {
		nodes[g.ID] = &treeNode{ID: g.ID, Slug: g.Slug, Name: g.Name, Depth: g.Depth, Members: g.Members, Children: []*treeNode{}}
	}
	roots := []*treeNode{}
	// gs is ordered by depth then slug, so parents exist before children.
	for _, g := range gs {
		n := nodes[g.ID]
		if g.ParentID != nil && nodes[*g.ParentID] != nil {
			p := nodes[*g.ParentID]
			p.Children = append(p.Children, n)
			continue
		}
		roots = append(roots, n)
	}
	return c.JSON(fiber.Map{"roots": roots})
}

func (h *HTTP) entCreateGroup(c *fiber.Ctx) error {
	var req groups.CreateReq
	if err := decode(c, &req); err != nil {
		return err
	}
	g, err := h.Enterprise.Groups.Create(c.UserContext(), entActor(c), groups.CreateInput(req))
	if err != nil {
		return h.entFail(c, err)
	}
	return c.Status(fiber.StatusCreated).JSON(groups.GroupJSON(g))
}

func (h *HTTP) entGetGroup(c *fiber.Ctx) error {
	id, ok := pathUUID(c)
	if !ok {
		return notFound(c)
	}
	g, err := h.Enterprise.Groups.Get(c.UserContext(), entActor(c), id)
	if err != nil {
		return h.entFail(c, err)
	}
	return c.JSON(groups.GroupJSON(g))
}

func (h *HTTP) entUpdateGroup(c *fiber.Ctx) error {
	id, ok := pathUUID(c)
	if !ok {
		return notFound(c)
	}
	var req groups.UpdateReq
	if err := decode(c, &req); err != nil {
		return err
	}
	g, err := h.Enterprise.Groups.Update(c.UserContext(), entActor(c), id, req.Name, req.Description)
	if err != nil {
		return h.entFail(c, err)
	}
	return c.JSON(groups.GroupJSON(g))
}

func (h *HTTP) entDeleteGroup(c *fiber.Ctx) error {
	id, ok := pathUUID(c)
	if !ok {
		return notFound(c)
	}
	if err := h.Enterprise.Groups.Delete(c.UserContext(), entActor(c), id); err != nil {
		return h.entFail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *HTTP) entGroupMembers(c *fiber.Ctx) error {
	id, ok := pathUUID(c)
	if !ok {
		return notFound(c)
	}
	ms, err := h.Enterprise.Groups.Members(c.UserContext(), entActor(c), id)
	if err != nil {
		return h.entFail(c, err)
	}
	out := make([]fiber.Map, 0, len(ms))
	for _, m := range ms {
		out = append(out, groups.MemberJSON(m))
	}
	return c.JSON(fiber.Map{"items": out})
}

func (h *HTTP) entSetGroupMember(c *fiber.Ctx) error {
	id, ok := pathUUID(c)
	user, ok2 := idParam(c, "user")
	if !ok || !ok2 {
		return notFound(c)
	}
	var req roleBody
	if err := decode(c, &req); err != nil {
		return err
	}
	pa, ok := entPerson(c)
	if !ok {
		return nil
	}
	if err := h.Enterprise.Groups.SetMember(c.UserContext(), pa, id, user, req.Role); err != nil {
		return h.entFail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *HTTP) entRemoveGroupMember(c *fiber.Ctx) error {
	id, ok := pathUUID(c)
	user, ok2 := idParam(c, "user")
	if !ok || !ok2 {
		return notFound(c)
	}
	pa, ok := entPerson(c)
	if !ok {
		return nil
	}
	if err := h.Enterprise.Groups.RemoveMember(c.UserContext(), pa, id, user); err != nil {
		return h.entFail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *HTTP) entReparent(c *fiber.Ctx) error {
	id, ok := pathUUID(c)
	if !ok {
		return notFound(c)
	}
	var req groups.ParentReq
	if err := decode(c, &req); err != nil {
		return err
	}
	if err := h.Enterprise.Groups.Reparent(c.UserContext(), entActor(c), id, req.ParentID); err != nil {
		return h.entFail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *HTTP) entUserGroups(c *fiber.Ctx) error {
	id, ok := pathUUID(c)
	if !ok {
		return notFound(c)
	}
	if _, err := h.Service.GetUser(c.UserContext(), id); err != nil {
		return h.entFail(c, err)
	}
	gs, err := h.Enterprise.Groups.UserGroups(c.UserContext(), id)
	if err != nil {
		return h.entFail(c, err)
	}
	out := make([]fiber.Map, 0, len(gs))
	for _, g := range gs {
		out = append(out, groups.UserGroupJSON(g))
	}
	return c.JSON(fiber.Map{"items": out})
}

// ---- books -------------------------------------------------------------------------------

func (h *HTTP) entListGrants(c *fiber.Ctx) error {
	id, ok := pathUUID(c)
	if !ok {
		return notFound(c)
	}
	rows, err := h.Enterprise.Orgs.ListGrants(c.UserContext(), entActor(c), id)
	if err != nil {
		return h.entFail(c, err)
	}
	out := make([]fiber.Map, 0, len(rows))
	for _, g := range rows {
		out = append(out, orgs.GrantJSON(g))
	}
	return c.JSON(fiber.Map{"items": out})
}

func (h *HTTP) entPutGrant(c *fiber.Ctx) error {
	id, ok := pathUUID(c)
	if !ok {
		return notFound(c)
	}
	var req orgs.GrantReq
	if err := decode(c, &req); err != nil {
		return err
	}
	pa, ok := entPerson(c)
	if !ok {
		return nil
	}
	g, created, err := h.Enterprise.Orgs.PutGrant(c.UserContext(), pa, id, orgs.GrantInput(req))
	if err != nil {
		return h.entFail(c, err)
	}
	status := fiber.StatusOK
	if created {
		status = fiber.StatusCreated
	}
	return c.Status(status).JSON(orgs.GrantJSON(g))
}

func (h *HTTP) entDeleteGrant(c *fiber.Ctx) error {
	id, ok := pathUUID(c)
	grant, ok2 := idParam(c, "grant")
	if !ok || !ok2 {
		return notFound(c)
	}
	if err := h.Enterprise.Orgs.DeleteGrant(c.UserContext(), entActor(c), id, grant); err != nil {
		return h.entFail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *HTTP) entSelfAdd(c *fiber.Ctx) error {
	id, ok := pathUUID(c)
	if !ok {
		return notFound(c)
	}
	a := entActor(c)
	if a.UserID == uuid.Nil {
		return errorJSON(c, fiber.StatusForbidden, "session_required", "self-add needs an admin panel session (lps_)")
	}
	var req orgs.SelfAddReq
	if err := decode(c, &req); err != nil {
		return err
	}
	if err := h.Enterprise.Orgs.SelfAdd(c.UserContext(), a, id, req.RoleID, req.Role); err != nil {
		return h.entFail(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

type patchVaultReq struct {
	Kind      *string    `json:"kind"`
	GroupID   *uuid.UUID `json:"group_id"`
	ReadOnly  *bool      `json:"read_only"`
	GrantRole string     `json:"grant_role"`
}

func (h *HTTP) entPatchVault(c *fiber.Ctx) error {
	id, ok := pathUUID(c)
	if !ok {
		return notFound(c)
	}
	var req patchVaultReq
	if err := decode(c, &req); err != nil {
		return err
	}
	p := vaults.EnterprisePatch{Kind: req.Kind, GroupID: req.GroupID, ReadOnly: req.ReadOnly, GrantRole: req.GrantRole}
	if p.Empty() {
		return badRequest(c, "body", "kind, group_id or read_only")
	}
	if _, err := h.Enterprise.Orgs.ChangeKindAdmin(c.UserContext(), entActor(c), id, p); err != nil {
		return h.entFail(c, err)
	}
	v, err := h.Service.GetVault(c.UserContext(), id)
	if err != nil {
		return h.entFail(c, err)
	}
	return c.JSON(ToVaultJSON(v))
}

// ---- access matrix -----------------------------------------------------------------------

type matrixRowJSON struct {
	User     uuid.UUID `json:"user"`
	Vault    uuid.UUID `json:"vault"`
	Level    string    `json:"level"`
	Via      []string  `json:"via"`
	Ceilings []string  `json:"ceilings"`
}

func (h *HTTP) entMatrix(c *fiber.Ctx) error {
	user, err := queryUUID(c, "user")
	if err != nil {
		return err
	}
	group, err := queryUUID(c, "group")
	if err != nil {
		return err
	}
	vault, err := queryUUID(c, "vault")
	if err != nil {
		return err
	}
	n := 0
	for _, p := range []*uuid.UUID{user, group, vault} {
		if p != nil {
			n++
		}
	}
	if n != 1 {
		return badRequest(c, "query", "exactly one of user, group or vault")
	}
	ctx := c.UserContext()
	r := h.Enterprise.Orgs.Resolver()
	start := time.Now()
	var rows []access.MatrixRow
	switch {
	case user != nil:
		if _, err := h.Service.GetUser(ctx, *user); err != nil {
			return h.entFail(c, err)
		}
		rows, err = r.MatrixForUser(ctx, *user)
	case vault != nil:
		rows, err = r.MatrixForVault(ctx, *vault)
	default:
		snap, serr := r.Snapshot(ctx)
		if serr != nil {
			return h.entFail(c, serr)
		}
		if snap.Groups[*group] == nil {
			return notFound(c)
		}
		books, berr := h.Enterprise.Store.GroupGrantBooks(ctx, *group, snap.Ancestors(*group))
		if berr != nil {
			return h.entFail(c, berr)
		}
		rows, err = r.MatrixForGroup(ctx, *group, books)
	}
	if err != nil {
		return h.entFail(c, err)
	}
	out := make([]matrixRowJSON, 0, len(rows))
	for _, m := range rows {
		via, ceil := m.Via, m.Ceilings
		if via == nil {
			via = []string{}
		}
		if ceil == nil {
			ceil = []string{}
		}
		out = append(out, matrixRowJSON{User: m.UserID, Vault: m.VaultID, Level: m.Level, Via: via, Ceilings: ceil})
	}
	h.Log.Debug().Dur("took", time.Since(start)).Int("rows", len(out)).Msg("access matrix")
	return c.JSON(fiber.Map{"items": out})
}

// ---- admin visibility (§7.1) -----------------------------------------------------------

// noteKeys are the payload keys that can name a note; every admin audit
// response drops them, for every book (§7.1, TestAdmin_AuditPayloadHasNoPaths).
var noteKeys = map[string]bool{
	"path": true, "paths": true, "old_path": true, "new_path": true, "from_path": true, "to_path": true,
	"title": true, "titles": true, "old_title": true, "new_title": true,
	"note_id": true, "note_ids": true, "notes": true, "note": true, "old_note_id": true, "new_note_id": true,
	"heading": true, "block": true, "anchor": true, "snippet": true, "file": true, "files": true,
}

// StripNoteRefs removes every key that can name a note from a payload,
// at any depth. Invalid JSON yields null.
func StripNoteRefs(payload []byte) json.RawMessage {
	if len(payload) == 0 {
		return json.RawMessage("null")
	}
	var v any
	if err := json.Unmarshal(payload, &v); err != nil {
		return json.RawMessage("null")
	}
	out, err := json.Marshal(stripValue(v))
	if err != nil {
		return json.RawMessage("null")
	}
	return out
}

func stripValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if noteKeys[k] {
				delete(t, k)
				continue
			}
			t[k] = stripValue(x)
		}
		return t
	case []any:
		for i := range t {
			t[i] = stripValue(t[i])
		}
		return t
	}
	return v
}
