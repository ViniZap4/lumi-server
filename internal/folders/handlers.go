package folders

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/access"
	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Audit actions of the rule routes (§8.9, §16.1).
const (
	ActionRuleCreate = "folder.rule.create"
	ActionRuleUpdate = "folder.rule.update"
	ActionRuleDelete = "folder.rule.delete"
)

// MaxACLRows bounds one rule's allow-list.
const MaxACLRows = 200

// ErrRuleExists is a create over an existing prefix.
var ErrRuleExists = errors.New("folders: rule_exists")

// RuleWrite is one create (ID zero) or replace of a rule.
type RuleWrite struct {
	ID      uuid.UUID
	VaultID uuid.UUID
	Prefix  string
	ACL     []ACL
	Actor   uuid.UUID
	Audit   domain.AuditEntry
	// Rekey re-keys the notes under the prefix in the same transaction
	// (a new rule, or one moved over other notes, §8.7).
	Rekey bool
	// Rebuild, on a replace, runs inside the transaction after the rule
	// row is locked (SELECT … FOR UPDATE): it gets the rule's current
	// allow-list and returns the one to store, or an error that aborts
	// the write. Concurrent writers of one rule serialise on the lock and
	// each sees the list the previous one committed (admin managers,
	// §8.2).
	// It asks the database only through active, on the write's own
	// connection, never through the pool.
	Rebuild func(ctx context.Context, active ActiveUsers, current []ACL) ([]ACL, error)
	// Check runs inside the transaction under the book's rule lock,
	// before anything is written: it gets the book's rules as committed
	// (id, prefix, fold; no allow-lists) and an error aborts the write.
	// Rule creates and renames of one book serialise on that lock, so
	// what Check saw still holds at commit (the admin's nesting check,
	// LUMI-356).
	Check func(ctx context.Context, rules []*Rule) error
}

// ActiveUsers filters user ids to those that exist and are not disabled.
type ActiveUsers func(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]bool, error)

// RuleMove is a rule's new prefix (folder rename).
type RuleMove struct {
	ID     uuid.UUID
	Prefix string
}

// NoteMove is one note of a folder move; NewID re-keys it (it enters a
// rule it was not under).
type NoteMove struct {
	ID, From, To, Title, NewID string
}

// Rekeyed is one note re-keyed to an opaque id.
type Rekeyed struct {
	OldID, NewID, Path string
	Seq                int64
}

// RuleStore persists rules (*pg.FolderStore through an adapter).
type RuleStore interface {
	SaveRule(ctx context.Context, w RuleWrite) (uuid.UUID, []Rekeyed, error)
	DeleteRule(ctx context.Context, vaultID, ruleID, actor uuid.UUID, audit domain.AuditEntry) error
	ActiveUsers(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]bool, error)
}

// Rekeyer finishes re-keys committed with a rule (sockets, frontmatter,
// feeds, federation) and renames folders (*notes.Service).
type Rekeyer interface {
	AfterRekey(ctx context.Context, vaultID uuid.UUID, done []Rekeyed)
	RenameFolder(ctx context.Context, vaultID uuid.UUID, in RenameInput) (RenameResult, error)
}

// RenameInput is POST /api/vaults/:vault/folders/rename.
type RenameInput struct {
	From, To string
	Actor    uuid.UUID
	IP, UA   string
}

// RenameResult counts what moved (never what stayed hidden).
type RenameResult struct {
	Notes   int `json:"notes"`
	Rules   int `json:"rules"`
	Rekeyed int `json:"rekeyed"`
}

// Notifier tells members that rules changed (*feed.Broker:
// vault.updated{fields:["folders"]}).
type Notifier interface {
	VaultUpdated(vaultID uuid.UUID, fields ...string)
}

// Handlers serve the rule routes (§8.9).
type Handlers struct {
	svc      *Service
	store    RuleStore
	resolver capguard.Resolver
	rekey    Rekeyer
	notify   Notifier
	// Enabled gates rule writes: false answers 404 on PUT/DELETE (the
	// feature off), so no rule can exist before every surface filters.
	Enabled bool
	// Log receives internal errors (never request bodies).
	Log func(where string, err error)
	// RemoteCheck vets a remote_user / remote_group row (E6, §14.3):
	// kind "user" or "group", ref "<name>@<peer url>". nil refuses
	// remote rows (no org trust wired).
	// It returns the canonical ref to store.
	RemoteCheck func(ctx context.Context, kind, ref string) (string, error)
	// MirrorCheck reports a one-way mirror book (no rule writes from the
	// admin API; the public routes are already gated by capabilities).
	MirrorCheck func(ctx context.Context, vaultID uuid.UUID) bool
	// RemoteManager reports whether a remote write row (kind "user" or
	// "group", ref "<name>@<peer url>") still manages a rule of the book:
	// a live trust in its server and an active link of the book with it
	// (§8.2, LUMI-356). nil: no remote row counts (no federation wired).
	RemoteManager func(ctx context.Context, vaultID uuid.UUID, kind, ref string) (bool, error)
	// ManagerNotice tells the allow-list and the book Admins that an
	// admin added a manager (§8.2). nil sends nothing.
	ManagerNotice ManagerNotifier
}

func (h *Handlers) internal(c *fiber.Ctx, where string, err error) error {
	if h.Log != nil && err != nil {
		h.Log(where, err)
	}
	return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
}

// NewHandlers wires the rule routes.
func NewHandlers(svc *Service, store RuleStore, resolver capguard.Resolver, rekey Rekeyer, notify Notifier) *Handlers {
	return &Handlers{svc: svc, store: store, resolver: resolver, rekey: rekey, notify: notify, Enabled: true}
}

// Register mounts the routes on the authed /api group. Session only:
// agents never manage rules.
func (h *Handlers) Register(r fiber.Router) {
	r.Get("/vaults/:vault/folders", h.list)
	r.Put("/vaults/:vault/folders", h.put)
	r.Delete("/vaults/:vault/folders/:id", h.delete)
	r.Post("/vaults/:vault/folders/rename", h.rename)
}

// rename — POST /api/vaults/:vault/folders/rename {from, to}: moves a
// folder's notes and the rules on or under it in one transaction (§8.8).
// Needs note.move; rules on or under from need folder.manage and write
// level on them; leaving a rule that stays needs the same.
func (h *Handlers) rename(c *fiber.Ctx) error {
	vaultID, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	if capguard.RequireSession(c) != nil || capguard.Require(c, h.resolver, vaultID, domain.CapNoteMove) != nil {
		return nil
	}
	if h.rekey == nil {
		return notFound(c)
	}
	var req struct {
		From string `json:"from"`
		To   string `json:"to"`
	}
	if err := json.Unmarshal(c.Body(), &req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	uid, _ := capguard.UserIDFrom(c)
	res, err := h.rekey.RenameFolder(c.UserContext(), vaultID, RenameInput{
		From: req.From, To: req.To, Actor: uid, IP: c.IP(), UA: string(c.Request().Header.UserAgent()),
	})
	switch {
	case err == nil:
	case errors.Is(err, ErrFolderDeclassify):
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "folder_declassify"})
	case errors.Is(err, ErrFolderDenied):
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "folder_denied"})
	case errors.Is(err, ErrFolderHasFiles):
		return c.Status(http.StatusConflict).JSON(fiber.Map{"error": "folder_has_files"})
	case errors.Is(err, ErrRuleExists):
		return c.Status(http.StatusConflict).JSON(fiber.Map{"error": "rule_exists"})
	case errors.Is(err, domain.ErrConflict):
		return c.Status(http.StatusConflict).JSON(fiber.Map{"error": "conflict"})
	case errors.Is(err, domain.ErrNotFound):
		return notFound(c)
	case errors.Is(err, domain.ErrValidation), errors.Is(err, domain.ErrPathEscape):
		return c.Status(http.StatusUnprocessableEntity).JSON(fiber.Map{"error": "invalid_folder"})
	default:
		return h.internal(c, "rename folder", err)
	}
	if res.Rules > 0 {
		h.svc.Invalidate(&vaultID)
		if h.notify != nil {
			h.notify.VaultUpdated(vaultID, "folders")
		}
	}
	return c.JSON(res)
}

type ACLRow struct {
	SubjectKind string `json:"subject_kind"`
	SubjectID   string `json:"subject_id,omitempty"`
	SubjectRef  string `json:"subject_ref,omitempty"`
	Level       string `json:"level"`
}

type ruleDTO struct {
	ID        string   `json:"id"`
	Prefix    string   `json:"prefix"`
	Level     string   `json:"level"` // the caller's folder level
	CreatedAt string   `json:"created_at"`
	ACL       []ACLRow `json:"acl,omitempty"`
}

func notFound(c *fiber.Ctx) error {
	return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
}

// list — GET /api/vaults/:vault/folders: the rules whose folder the
// caller can see; ACL rows only with folder.manage.
func (h *Handlers) list(c *fiber.Ctx) error {
	vaultID, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	if capguard.RequireSession(c) != nil || capguard.RequireMembership(c, h.resolver, vaultID) != nil {
		return nil
	}
	uid, _ := capguard.UserIDFrom(c)
	role, err := h.resolver.RoleForUser(c.UserContext(), vaultID, uid)
	if err != nil {
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
	}
	v := ForVault(c.UserContext(), vaultID)
	manage := role.Capabilities.Has(domain.CapFolderManage)
	out := []ruleDTO{}
	for _, r := range v.Rules() {
		l := v.FolderLevel(r.Prefix)
		if l == None {
			continue
		}
		d := ruleDTO{ID: r.ID.String(), Prefix: r.Prefix, Level: l.String(), CreatedAt: r.CreatedAt.UTC().Format(time.RFC3339)}
		if manage {
			d.ACL = make([]ACLRow, 0, len(r.ACL))
			for _, a := range r.ACL {
				row := ACLRow{SubjectKind: a.SubjectKind, SubjectRef: a.SubjectRef, Level: a.Level.String()}
				if a.SubjectID != nil {
					row.SubjectID = a.SubjectID.String()
				}
				d.ACL = append(d.ACL, row)
			}
		}
		out = append(out, d)
	}
	return c.JSON(fiber.Map{"folders": out})
}

type putReq struct {
	ID     string   `json:"id,omitempty"`
	Prefix string   `json:"prefix"`
	ACL    []ACLRow `json:"acl"`
}

// gate runs the write preconditions: session, folder.manage (which
// attaches the caller's view). false = response written.
func (h *Handlers) gate(c *fiber.Ctx) (uuid.UUID, uuid.UUID, *View, bool) {
	vaultID, err := capguard.WithVaultID(c)
	if err != nil {
		return uuid.Nil, uuid.Nil, nil, false
	}
	if !h.Enabled {
		_ = notFound(c)
		return uuid.Nil, uuid.Nil, nil, false
	}
	if capguard.RequireSession(c) != nil || capguard.Require(c, h.resolver, vaultID, domain.CapFolderManage) != nil {
		return uuid.Nil, uuid.Nil, nil, false
	}
	uid, _ := capguard.UserIDFrom(c)
	v := ForVault(c.UserContext(), vaultID)
	if v == nil {
		_ = c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
		return uuid.Nil, uuid.Nil, nil, false
	}
	return vaultID, uid, v, true
}

// put — PUT /api/vaults/:vault/folders {id?, prefix, acl}: create a rule
// or replace one (§8.9).
func (h *Handlers) put(c *fiber.Ctx) error {
	vaultID, uid, v, ok := h.gate(c)
	if !ok {
		return nil
	}
	var req putReq
	if err := json.Unmarshal(c.Body(), &req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	prefix, okp := NormalizePrefix(req.Prefix)
	if !okp {
		return c.Status(http.StatusUnprocessableEntity).JSON(fiber.Map{"error": "invalid_prefix"})
	}
	ctx := c.UserContext()
	var existing *Rule
	if req.ID != "" {
		id, err := uuid.Parse(req.ID)
		if err != nil {
			return notFound(c)
		}
		for _, r := range v.Rules() {
			if r.ID == id {
				existing = r
			}
		}
		// A rule the caller cannot see answers like a missing one.
		if existing == nil || v.FolderLevel(existing.Prefix) == None {
			return notFound(c)
		}
		if !v.CanWrite(existing.Prefix) {
			return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "folder_denied"})
		}
	}
	if !v.CanWrite(prefix) {
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "folder_denied"})
	}
	acl, code, err := h.parseACL(ctx, vaultID, req.ACL)
	if err != nil {
		// A failed snapshot or user lookup is the server's fault, never
		// a 422 (LUMI-346).
		return h.internal(c, "folders.put.acl", err)
	}
	if code != "" {
		status := http.StatusUnprocessableEntity
		if code == "rule_lockout" {
			status = http.StatusConflict
		}
		return c.Status(status).JSON(fiber.Map{"error": code})
	}
	action := ActionRuleCreate
	w := RuleWrite{VaultID: vaultID, Prefix: prefix, ACL: acl, Actor: uid,
		Rekey: existing == nil || Fold(existing.Prefix) != Fold(prefix)}
	if existing != nil {
		action, w.ID = ActionRuleUpdate, existing.ID
	}
	payload, _ := json.Marshal(map[string]any{"prefix": prefix, "acl_rows": len(acl)})
	ip, ua := c.IP(), string(c.Request().Header.UserAgent())
	w.Audit = domain.AuditEntry{UserID: &uid, Action: action, Payload: payload, IP: &ip, UserAgent: &ua}
	id, done, err := h.store.SaveRule(ctx, w)
	switch {
	case errors.Is(err, ErrRuleExists):
		return c.Status(http.StatusConflict).JSON(fiber.Map{"error": "rule_exists"})
	case errors.Is(err, domain.ErrNotFound):
		return notFound(c)
	case err != nil:
		return h.internal(c, "save rule", err)
	}
	h.svc.Invalidate(&vaultID)
	// The re-keys committed with the rule; finish them outside the
	// transaction (sockets, frontmatter ids, feeds).
	if h.rekey != nil && len(done) > 0 {
		h.rekey.AfterRekey(context.WithoutCancel(ctx), vaultID, done)
	}
	rekeyed := len(done)
	if h.notify != nil {
		h.notify.VaultUpdated(vaultID, "folders")
	}
	status := http.StatusOK
	if existing == nil {
		status = http.StatusCreated
	}
	return c.Status(status).JSON(fiber.Map{"id": id.String(), "prefix": prefix, "rekeyed": rekeyed})
}

// parseACL validates the allow-list and the anti lock-out (§8.2). A
// refusal is a wire code; err is an internal failure (500).
func (h *Handlers) parseACL(ctx context.Context, vaultID uuid.UUID, rows []ACLRow) ([]ACL, string, error) {
	if len(rows) == 0 || len(rows) > MaxACLRows {
		return nil, "invalid_acl", nil
	}
	snap, err := h.svc.acc.Snapshot(ctx)
	if err != nil {
		return nil, "", err
	}
	var out []ACL
	for _, r := range rows {
		l, ok := ParseLevel(r.Level)
		if !ok {
			return nil, "invalid_acl", nil
		}
		a := ACL{SubjectKind: r.SubjectKind, Level: l}
		switch r.SubjectKind {
		case SubjectUser, SubjectGroup:
			id, err := uuid.Parse(r.SubjectID)
			if err != nil {
				return nil, "invalid_acl", nil
			}
			a.SubjectID = &id
			if r.SubjectKind == SubjectGroup && (snap == nil || !snap.Exists || snap.Groups[id] == nil) {
				return nil, "group_not_found", nil
			}
		case SubjectOrg:
			if snap == nil || !snap.Exists {
				return nil, "org_required", nil
			}
		case SubjectRemoteUser, SubjectRemoteGroup:
			// A remote subject needs a live org trust in its server
			// (link_groups for groups) and its allowed_subjects (§14.3).
			// It never counts against the lock-out: it is not a local user.
			if h.RemoteCheck == nil || r.SubjectID != "" {
				return nil, "invalid_acl", nil
			}
			kind := "user"
			if r.SubjectKind == SubjectRemoteGroup {
				kind = "group"
			}
			ref, err := h.RemoteCheck(ctx, kind, strings.TrimSpace(r.SubjectRef))
			if err != nil {
				var coded *domain.CodedError
				if errors.As(err, &coded) {
					return nil, coded.Code, nil
				}
				return nil, "invalid_acl", nil
			}
			a.SubjectRef = ref
		default:
			return nil, "invalid_acl", nil
		}
		out = append(out, a)
	}
	active, err := h.activeUsers(ctx, snap, out, Write)
	if err != nil {
		return nil, "", err
	}
	if len(active) == 0 {
		return nil, "rule_lockout", nil
	}
	return out, "", nil
}

// activeUsers resolves an allow-list's local subjects at level min or
// above to the active users they name (the anti lock-out of §8.2 at
// Write). Remote subjects are not local users and never count.
func (h *Handlers) activeUsers(ctx context.Context, snap *access.Snapshot, acl []ACL, min Level) (map[uuid.UUID]bool, error) {
	return h.activeUsersWith(ctx, h.store.ActiveUsers, snap, acl, min)
}

// activeUsersWith is activeUsers for a write that asks its own transaction.
func (h *Handlers) activeUsersWith(ctx context.Context, active ActiveUsers, snap *access.Snapshot, acl []ACL, min Level) (map[uuid.UUID]bool, error) {
	users := map[uuid.UUID]bool{}
	for _, a := range acl {
		if a.Level < min {
			continue
		}
		switch a.SubjectKind {
		case SubjectUser:
			if a.SubjectID != nil {
				users[*a.SubjectID] = true
			}
		case SubjectGroup:
			if a.SubjectID != nil && snap != nil && snap.Exists {
				for u := range snap.UsersInSubtree(*a.SubjectID) {
					users[u] = true
				}
			}
		case SubjectOrg:
			if snap != nil && snap.Exists {
				for u := range snap.OrgRoles {
					if snap.ReceivesOrgGrants(u) {
						users[u] = true
					}
				}
			}
		}
	}
	ids := make([]uuid.UUID, 0, len(users))
	for u := range users {
		ids = append(ids, u)
	}
	return active(ctx, ids)
}

// delete — DELETE /api/vaults/:vault/folders/:id. A rule the caller
// cannot see answers 404 like a missing one, whatever their book role
// (TestFolderACL_AdminCannotDeleteHiddenRule).
func (h *Handlers) delete(c *fiber.Ctx) error {
	vaultID, uid, v, ok := h.gate(c)
	if !ok {
		return nil
	}
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return notFound(c)
	}
	var rule *Rule
	for _, r := range v.Rules() {
		if r.ID == id {
			rule = r
		}
	}
	if rule == nil || v.FolderLevel(rule.Prefix) == None {
		return notFound(c)
	}
	if !v.CanWrite(rule.Prefix) {
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "folder_denied"})
	}
	payload, _ := json.Marshal(map[string]any{"prefix": rule.Prefix})
	ip, ua := c.IP(), string(c.Request().Header.UserAgent())
	err = h.store.DeleteRule(c.UserContext(), vaultID, id, uid, domain.AuditEntry{UserID: &uid, Action: ActionRuleDelete, Payload: payload, IP: &ip, UserAgent: &ua})
	if errors.Is(err, domain.ErrNotFound) {
		return notFound(c)
	}
	if err != nil {
		return h.internal(c, "delete rule", err)
	}
	h.svc.Invalidate(&vaultID)
	if h.notify != nil {
		h.notify.VaultUpdated(vaultID, "folders")
	}
	return c.SendStatus(http.StatusNoContent)
}
