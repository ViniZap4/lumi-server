// Package vaults owns vault lifecycle: CRUD on the vaults row, slug
// allocation, seeding of the four built-in roles, the creator-as-Admin
// membership bootstrap, and the on-disk <root>/<slug>/.lumi/vault.yaml
// provisioning.
package vaults

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/audit"
	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/storage/fs"
)

// VaultRepo persists vault rows.
type VaultRepo interface {
	Create(ctx context.Context, v domain.Vault) (domain.Vault, error)
	GetByID(ctx context.Context, id uuid.UUID) (domain.Vault, error)
	GetBySlug(ctx context.Context, slug string) (domain.Vault, error)
	ListForUser(ctx context.Context, userID uuid.UUID) ([]domain.Vault, error)
	UpdateName(ctx context.Context, id uuid.UUID, name string) error
	SetCopiedFrom(ctx context.Context, id uuid.UUID, provenance []byte) error
	Delete(ctx context.Context, id uuid.UUID) error
}

// RoleSeeder seeds the canonical roles for a new vault.
type RoleSeeder interface {
	SeedForVault(ctx context.Context, vaultID uuid.UUID) ([]domain.Role, error)
	GetByName(ctx context.Context, vaultID uuid.UUID, name string) (domain.Role, error)
}

// MemberAdder adds the creator as Admin.
type MemberAdder interface {
	Add(ctx context.Context, m domain.Member) error
}

// VaultWatcher is notified after a new vault directory is provisioned
// so the FS watcher can attach inotify/kqueue handles. nil-safe — when
// the watcher is not wired (e.g. dev runs with FS-CRDT bridge
// disabled) Create still succeeds.
type VaultWatcher interface {
	WatchVault(slug string) error
}

// Service orchestrates vault lifecycle.
type Service struct {
	repo     VaultRepo
	roles    RoleSeeder
	members  MemberAdder
	fs       *fs.Manager
	audit    audit.Recorder
	resolver capguard.Resolver
	watcher  VaultWatcher
	now      func() time.Time

	// Ownership + share-a-copy collaborators (v3 Phase O); wired via
	// SetOwnershipDeps after all services exist.
	memberDir MemberDirectory
	users     UserDirectory
	copier    NoteCopier

	// F3 control plane; nil disables.
	controlNotify ControlPlaneNotifier
	// beforeDelete runs before a book is deleted (the federation relay
	// erases its attachments on peers, docs/SPEC-ENTERPRISE.md §14.8.6);
	// the func it returns runs once the delete succeeded (the revoke
	// notices to followers).
	beforeDelete func(ctx context.Context, vaultID uuid.UUID) (after func(deleted bool))

	// Account feed (SetFeedDeps); all nil-safe.
	heads   HeadReader
	feds    FederationLister
	baseURL string
	feed    FeedNotifier

	// Organization layer (docs/SPEC-ENTERPRISE.md); nil = pre-E1.
	ent Enterprise
}

func NewService(
	repo VaultRepo,
	roles RoleSeeder,
	members MemberAdder,
	fsMgr *fs.Manager,
	a audit.Recorder,
	resolver capguard.Resolver,
) *Service {
	if repo == nil || roles == nil || members == nil || fsMgr == nil || resolver == nil {
		panic("vaults.NewService: missing dependency")
	}
	if a == nil {
		a = audit.Noop{}
	}
	return &Service{
		repo:     repo,
		roles:    roles,
		members:  members,
		fs:       fsMgr,
		audit:    a,
		resolver: resolver,
		now:      time.Now,
	}
}

// SetWatcher installs a runtime hook for vault provisioning. Pass nil
// to disable. Called by the composition root once both the vaults
// service and the fswatch manager exist.
func (s *Service) SetWatcher(w VaultWatcher) { s.watcher = w }

// ControlPlaneNotifier hears about vault renames so the federation control
// plane can re-push signed state to followers (v3 F3).
type ControlPlaneNotifier interface {
	ControlChanged(vaultID uuid.UUID)
}

// SetControlNotifier wires the federation control plane; nil disables.
func (s *Service) SetControlNotifier(n ControlPlaneNotifier) { s.controlNotify = n }

// SetBeforeDelete wires the pre-delete hook; nil disables.
func (s *Service) SetBeforeDelete(fn func(ctx context.Context, vaultID uuid.UUID) (after func(deleted bool))) {
	s.beforeDelete = fn
}

// ---- Slug ------------------------------------------------------------------

var slugRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

const maxSlugLen = 63

func ValidateSlug(s string) error {
	if s == "" {
		return fmt.Errorf("%w: slug is required", domain.ErrValidation)
	}
	if len(s) > maxSlugLen {
		return fmt.Errorf("%w: slug exceeds %d characters", domain.ErrValidation, maxSlugLen)
	}
	if !slugRE.MatchString(s) {
		return fmt.Errorf("%w: slug must match %s", domain.ErrValidation, slugRE.String())
	}
	if s == "." || s == ".." || strings.Contains(s, "/") || strings.Contains(s, "\\") {
		return fmt.Errorf("%w: slug must not contain path separators", domain.ErrValidation)
	}
	return nil
}

// SuggestSlug normalises an arbitrary string into a candidate slug.
func SuggestSlug(base string) string {
	lowered := strings.ToLower(strings.TrimSpace(base))
	var b strings.Builder
	b.Grow(len(lowered))
	prevHyphen := true
	for _, r := range lowered {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevHyphen = false
		default:
			folded := foldRune(r)
			if folded != 0 {
				b.WriteRune(folded)
				prevHyphen = false
				continue
			}
			if !prevHyphen {
				b.WriteByte('-')
				prevHyphen = true
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > maxSlugLen {
		out = strings.TrimRight(out[:maxSlugLen], "-")
	}
	if out == "" {
		return "vault"
	}
	return out
}

func foldRune(r rune) rune {
	switch r {
	case 'á', 'à', 'â', 'ã', 'ä', 'å':
		return 'a'
	case 'ç':
		return 'c'
	case 'é', 'è', 'ê', 'ë':
		return 'e'
	case 'í', 'ì', 'î', 'ï':
		return 'i'
	case 'ñ':
		return 'n'
	case 'ó', 'ò', 'ô', 'õ', 'ö':
		return 'o'
	case 'ú', 'ù', 'û', 'ü':
		return 'u'
	case 'ý', 'ÿ':
		return 'y'
	}
	return 0
}

func SuggestAlternatives(base string) []string {
	root := SuggestSlug(base)
	out := make([]string, 0, 5)
	for i := 2; i <= 6; i++ {
		suffix := fmt.Sprintf("-%d", i)
		head := root
		if len(head)+len(suffix) > maxSlugLen {
			head = strings.TrimRight(head[:maxSlugLen-len(suffix)], "-")
			if head == "" {
				head = "vault"
			}
		}
		out = append(out, head+suffix)
	}
	return out
}

// ---- Service methods -------------------------------------------------------

type CreateInput struct {
	// ID pins the vault UUID; zero means mint a new one. Federation uses
	// this so a follower replica shares the home server's vault id.
	ID        uuid.UUID
	Name      string
	Slug      string
	CreatedBy uuid.UUID
	IP        string
	UserAgent string
	// Kind, GroupID and GrantRole: docs/SPEC-ENTERPRISE.md §5.2.
	Kind      string
	GroupID   *uuid.UUID
	GrantRole string
}

// SlugTakenError is returned when the requested slug collides.
type SlugTakenError struct {
	Slug        string
	Suggestions []string
}

func (e *SlugTakenError) Error() string { return fmt.Sprintf("slug %q taken", e.Slug) }
func (e *SlugTakenError) Unwrap() error { return domain.ErrConflict }

// Create runs the vault bootstrap: validate slug, insert vault, seed roles,
// add creator as Admin, provision the FS dir, audit-log.
//
// Phase 1 trade-off: not transactional (the storage layer doesn't expose a
// cross-table tx yet). On partial failure the service rolls back via
// VaultRepo.Delete which cascades the FK chain. Documented in SPEC.md as
// acceptable for v2.0; tightened in Phase 2.
func (s *Service) Create(ctx context.Context, in CreateInput) (domain.Vault, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return domain.Vault{}, fmt.Errorf("%w: name is required", domain.ErrValidation)
	}
	kind := domain.KindStandard
	if s.ent != nil {
		k, err := s.ent.AuthorizeCreate(ctx, in.CreatedBy, in.Kind, in.GroupID)
		if err != nil {
			return domain.Vault{}, err
		}
		kind = k
	} else if in.Kind != "" && in.Kind != domain.KindStandard {
		return domain.Vault{}, domain.ErrOrgRequired
	}
	slug := strings.TrimSpace(in.Slug)
	if slug == "" {
		slug = SuggestSlug(name)
	}
	if err := ValidateSlug(slug); err != nil {
		return domain.Vault{}, err
	}

	id := in.ID
	if id == uuid.Nil {
		id = uuid.New()
	}
	row := domain.Vault{
		ID:          id,
		Slug:        slug,
		Name:        name,
		CreatedBy:   in.CreatedBy,
		OwnerUserID: in.CreatedBy,
		CreatedAt:   s.now().UTC(),
		Kind:        kind,
	}
	if kind == domain.KindGroup {
		row.OwnerGroupID = in.GroupID
	}
	created, err := s.repo.Create(ctx, row)
	if err != nil {
		if errors.Is(err, domain.ErrConflict) {
			return domain.Vault{}, &SlugTakenError{Slug: slug, Suggestions: SuggestAlternatives(slug)}
		}
		return domain.Vault{}, err
	}

	if _, err := s.roles.SeedForVault(ctx, created.ID); err != nil {
		_ = s.repo.Delete(ctx, created.ID)
		return domain.Vault{}, fmt.Errorf("seed roles: %w", err)
	}
	adminRole, err := s.roles.GetByName(ctx, created.ID, "Admin")
	if err != nil {
		_ = s.repo.Delete(ctx, created.ID)
		return domain.Vault{}, fmt.Errorf("lookup admin role: %w", err)
	}
	if err := s.members.Add(ctx, domain.Member{
		VaultID:  created.ID,
		UserID:   in.CreatedBy,
		RoleID:   adminRole.ID,
		JoinedAt: s.now().UTC(),
	}); err != nil {
		_ = s.repo.Delete(ctx, created.ID)
		return domain.Vault{}, fmt.Errorf("add creator as admin: %w", err)
	}
	if s.ent != nil && kind == domain.KindGroup {
		if err := s.ent.AfterCreate(ctx, created, in.CreatedBy, in.GrantRole); err != nil {
			_ = s.repo.Delete(ctx, created.ID)
			return domain.Vault{}, fmt.Errorf("book kind: %w", err)
		}
	}

	if _, err := s.fs.EnsureVaultDir(created.Slug); err != nil {
		_ = s.repo.Delete(ctx, created.ID)
		return domain.Vault{}, fmt.Errorf("provision vault dir: %w", err)
	}
	if err := s.fs.WriteVaultYAML(created.Slug, fs.VaultMetadata{
		ID:        created.ID,
		Name:      created.Name,
		Slug:      created.Slug,
		CreatedAt: created.CreatedAt,
	}); err != nil {
		// Non-fatal: dir is provisioned, vault is valid in DB. Log via audit.
	}
	// Hook the watcher up so external edits to this brand-new vault
	// reach the CRDT layer without a server restart. Failure to attach
	// is non-fatal — the next restart's WatchExistingVaults sweep will
	// pick it up.
	if s.watcher != nil {
		_ = s.watcher.WatchVault(created.Slug)
	}

	s.recordAudit(ctx, in.CreatedBy, created.ID, domain.ActionVaultCreate, in.IP, in.UserAgent, map[string]any{
		"vault_id": created.ID,
		"slug":     created.Slug,
		"name":     created.Name,
	})
	// The creator's other devices learn about the new vault.
	s.feedAccess(created.ID, in.CreatedBy)
	return created, nil
}

func (s *Service) Delete(ctx context.Context, vaultID, actor uuid.UUID, ip, ua string) error {
	v, err := s.repo.GetByID(ctx, vaultID)
	if err != nil {
		return err
	}
	after := func(bool) {}
	if s.beforeDelete != nil {
		if fn := s.beforeDelete(ctx, vaultID); fn != nil {
			after = fn
		}
	}
	if err := s.repo.Delete(ctx, vaultID); err != nil {
		after(false)
		return err
	}
	after(true)
	s.feedDeleted(vaultID)
	_ = s.fs.RemoveVaultDir(v.Slug)
	s.recordAudit(ctx, actor, v.ID, domain.ActionVaultDelete, ip, ua, map[string]any{
		"vault_id": v.ID,
		"slug":     v.Slug,
	})
	return nil
}

func (s *Service) UpdateName(ctx context.Context, vaultID uuid.UUID, newName string, actor uuid.UUID, ip, ua string) error {
	name := strings.TrimSpace(newName)
	if name == "" {
		return fmt.Errorf("%w: name is required", domain.ErrValidation)
	}
	if err := s.repo.UpdateName(ctx, vaultID, name); err != nil {
		return err
	}
	// Also for control-applied renames on a follower (actor == Nil).
	s.feedUpdated(vaultID, "name")
	s.recordAudit(ctx, actor, vaultID, domain.ActionVaultUpdate, ip, ua, map[string]any{
		"vault_id": vaultID,
		"name":     name,
	})
	// Renames replicate through the federation control state. Skip the
	// notify for control-applied renames (actor == Nil) to avoid a
	// rebuild loop on followers.
	if actor != uuid.Nil && s.controlNotify != nil {
		s.controlNotify.ControlChanged(vaultID)
	}
	return nil
}

func (s *Service) Get(ctx context.Context, vaultID uuid.UUID) (domain.Vault, error) {
	return s.repo.GetByID(ctx, vaultID)
}

func (s *Service) ListForUser(ctx context.Context, userID uuid.UUID) ([]domain.Vault, error) {
	return s.repo.ListForUser(ctx, userID)
}

func (s *Service) recordAudit(ctx context.Context, userID, vaultID uuid.UUID, action, ip, ua string, payload map[string]any) {
	_ = s.audit.Record(ctx, auditEntry(userID, vaultID, action, ip, ua, payload))
}

func auditEntry(userID, vaultID uuid.UUID, action, ip, ua string, payload map[string]any) domain.AuditEntry {
	body, err := json.Marshal(payload)
	if err != nil {
		body = []byte(`{}`)
	}
	entry := domain.AuditEntry{Action: action, Payload: body}
	if userID != uuid.Nil {
		uid := userID
		entry.UserID = &uid
	}
	if vaultID != uuid.Nil {
		vid := vaultID
		entry.VaultID = &vid
	}
	if ip != "" {
		entry.IP = &ip
	}
	if ua != "" {
		entry.UserAgent = &ua
	}
	return entry
}

// ---- Handlers --------------------------------------------------------------

const userIDKey = "auth.user"

type Handlers struct {
	svc *Service
}

func NewHandlers(svc *Service) *Handlers {
	return &Handlers{svc: svc}
}

func (h *Handlers) Register(r fiber.Router) {
	r.Get("/vaults", h.list)
	r.Post("/vaults", h.create)
	r.Get("/vaults/:vault", h.detail)
	// A name or read_only change needs vault.manage; a kind change alone
	// needs book.kind (docs/SPEC-ENTERPRISE.md §5.4), checked again in
	// the service with the kind-specific rules.
	r.Patch("/vaults/:vault", h.patchGuard, h.update)
	r.Delete("/vaults/:vault",
		capguard.RequireCapability(h.svc.resolver, domain.CapVaultManage),
		h.delete,
	)
	// Owner check happens in the service (only the owner may transfer),
	// so no capability middleware: a non-owner gets 403 regardless of role.
	r.Post("/vaults/:vault/transfer-ownership", h.transferOwnership)
	r.Post("/vaults/:vault/copies",
		capguard.RequireCapability(h.svc.resolver, domain.CapVaultExport),
		h.copy,
	)
}

type vaultDTO struct {
	ID          uuid.UUID       `json:"id"`
	Slug        string          `json:"slug"`
	Name        string          `json:"name"`
	CreatedBy   uuid.UUID       `json:"created_by"`
	OwnerUserID uuid.UUID       `json:"owner_user_id"`
	CopiedFrom  json.RawMessage `json:"copied_from,omitempty"`
	CreatedAt   string          `json:"created_at"`
}

func toDTO(v domain.Vault) vaultDTO {
	return vaultDTO{
		ID:          v.ID,
		Slug:        v.Slug,
		Name:        v.Name,
		CreatedBy:   v.CreatedBy,
		OwnerUserID: v.OwnerUserID,
		CopiedFrom:  v.CopiedFrom,
		CreatedAt:   v.CreatedAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
	}
}

func userFromCtx(c *fiber.Ctx) (*domain.User, error) {
	v := c.Locals(userIDKey)
	if v == nil {
		return nil, domain.ErrUnauthorized
	}
	u, ok := v.(*domain.User)
	if !ok || u == nil {
		return nil, domain.ErrUnauthorized
	}
	return u, nil
}

// vaultViewDTO is vaultDTO plus the caller's standing (SPEC-LIVROS §3.5):
// head = this server's seq for the vault, role/can_edit = the caller's
// role, federation = how this server relates to the vault's origin.
type vaultViewDTO struct {
	vaultDTO
	Head       int64          `json:"head"`
	Role       string         `json:"role"`
	CanEdit    bool           `json:"can_edit"`
	Federation FederationInfo `json:"federation"`
	// Mirror: this server only holds a read-only mirror of the vault
	// (badge "Espelho de <home> · somente leitura"); federation.home_url
	// names the home.
	Mirror bool `json:"mirror"`
	// Enterprise fields (docs/SPEC-ENTERPRISE.md §5.5): only once an
	// organization exists (§2).
	Kind   *string    `json:"kind,omitempty"`
	Group  *GroupRef  `json:"group,omitempty"`
	Access *AccessDTO `json:"access,omitempty"`
}

func toViewDTO(v View) vaultViewDTO {
	var kind *string
	var access *AccessDTO
	var group *GroupRef
	if e := v.Enterprise; e != nil {
		k := e.Kind
		kind, group = &k, e.Group
		a := e.Access
		access = &a
	}
	return vaultViewDTO{
		Kind:       kind,
		Group:      group,
		Access:     access,
		vaultDTO:   toDTO(v.Vault),
		Head:       v.Head,
		Role:       v.Role.Name,
		CanEdit:    v.CanEdit(),
		Federation: v.Federation,
		Mirror:     v.Federation.IsMirror() || v.Role.MirrorReadOnly,
	}
}

func (h *Handlers) list(c *fiber.Ctx) error {
	u, err := userFromCtx(c)
	if err != nil {
		return mapErr(c, err)
	}
	vs, err := h.svc.ListViews(c.UserContext(), u.ID)
	if err != nil {
		return mapErr(c, err)
	}
	// An agent token sees only the books in its scope (docs/SPEC-AI.md §3.2).
	agent := capguard.AgentFrom(c)
	out := make([]vaultViewDTO, 0, len(vs))
	for _, v := range vs {
		dto := toViewDTO(v)
		if agent != nil && !agent.Token.CoversBook(dto.ID) {
			continue
		}
		out = append(out, dto)
	}
	return c.JSON(fiber.Map{"vaults": out})
}

type createReq struct {
	Name      string     `json:"name"`
	Slug      string     `json:"slug,omitempty"`
	Kind      string     `json:"kind,omitempty"`
	GroupID   *uuid.UUID `json:"group_id,omitempty"`
	GrantRole string     `json:"grant_role,omitempty"`
}

func (h *Handlers) create(c *fiber.Ctx) error {
	u, err := userFromCtx(c)
	if err != nil {
		return mapErr(c, err)
	}
	var req createReq
	if err := c.BodyParser(&req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	v, err := h.svc.Create(c.UserContext(), CreateInput{
		Name:      req.Name,
		Slug:      req.Slug,
		Kind:      req.Kind,
		GroupID:   req.GroupID,
		GrantRole: req.GrantRole,
		CreatedBy: u.ID,
		IP:        c.IP(),
		UserAgent: string(c.Request().Header.UserAgent()),
	})
	if err != nil {
		var taken *SlugTakenError
		if errors.As(err, &taken) {
			return c.Status(http.StatusConflict).JSON(fiber.Map{
				"error":       "slug_taken",
				"slug":        taken.Slug,
				"suggestions": taken.Suggestions,
			})
		}
		return mapErr(c, err)
	}
	// Same shape as list/detail (head, role, can_edit, federation) so
	// clients can insert the new vault without a follow-up GET.
	view, err := h.svc.GetView(c.UserContext(), u.ID, v.ID)
	if err != nil {
		return mapErr(c, err)
	}
	return c.Status(http.StatusCreated).JSON(toViewDTO(view))
}

func (h *Handlers) detail(c *fiber.Ctx) error {
	u, err := userFromCtx(c)
	if err != nil {
		return mapErr(c, err)
	}
	vaultID, err := uuid.Parse(c.Params("vault"))
	if err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_vault_id"})
	}
	v, err := h.svc.GetView(c.UserContext(), u.ID, vaultID)
	if err != nil {
		return mapErr(c, err)
	}
	return c.JSON(toViewDTO(v))
}

type updateReq struct {
	Name      string     `json:"name"`
	Kind      *string    `json:"kind"`
	GroupID   *uuid.UUID `json:"group_id"`
	ReadOnly  *bool      `json:"read_only"`
	GrantRole string     `json:"grant_role"`
}

// patchGuard is the capability middleware of PATCH /api/vaults/:vault: a
// body that only changes kind/group_id needs book.kind, anything else
// vault.manage (as before E1).
func (h *Handlers) patchGuard(c *fiber.Ctx) error {
	var keys map[string]json.RawMessage
	_ = json.Unmarshal(c.Body(), &keys)
	kindOnly := len(keys) > 0
	for k := range keys {
		if k != "kind" && k != "group_id" && k != "grant_role" {
			kindOnly = false
		}
	}
	cp := domain.CapVaultManage
	if kindOnly {
		cp = domain.CapBookKind
	}
	return capguard.RequireCapability(h.svc.resolver, cp)(c)
}

func (h *Handlers) update(c *fiber.Ctx) error {
	vaultID, err := uuid.Parse(c.Params("vault"))
	if err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_vault_id"})
	}
	u, err := userFromCtx(c)
	if err != nil {
		return mapErr(c, err)
	}
	var req updateReq
	if err := c.BodyParser(&req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	ep := EnterprisePatch{Kind: req.Kind, GroupID: req.GroupID, ReadOnly: req.ReadOnly, GrantRole: req.GrantRole}
	if !ep.Empty() {
		if err := h.svc.PatchEnterprise(c.UserContext(), vaultID, u.ID, ep, c.IP(), string(c.Request().Header.UserAgent())); err != nil {
			return mapErr(c, err)
		}
	}
	if req.Name != "" || ep.Empty() {
		if err := h.svc.UpdateName(c.UserContext(), vaultID, req.Name, u.ID, c.IP(), string(c.Request().Header.UserAgent())); err != nil {
			return mapErr(c, err)
		}
	}
	v, err := h.svc.GetView(c.UserContext(), u.ID, vaultID)
	if err != nil {
		return mapErr(c, err)
	}
	return c.JSON(toViewDTO(v))
}

func (h *Handlers) delete(c *fiber.Ctx) error {
	vaultID, err := uuid.Parse(c.Params("vault"))
	if err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_vault_id"})
	}
	u, err := userFromCtx(c)
	if err != nil {
		return mapErr(c, err)
	}
	if err := h.svc.Delete(c.UserContext(), vaultID, u.ID, c.IP(), string(c.Request().Header.UserAgent())); err != nil {
		return mapErr(c, err)
	}
	return c.SendStatus(http.StatusNoContent)
}

func mapErr(c *fiber.Ctx, err error) error {
	if r, ok := enterpriseErr(c, err); ok {
		return r
	}
	switch {
	case errors.Is(err, domain.ErrNotFound):
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	case errors.Is(err, domain.ErrValidation):
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "validation"})
	case errors.Is(err, domain.ErrConflict):
		return c.Status(http.StatusConflict).JSON(fiber.Map{"error": "conflict"})
	case errors.Is(err, domain.ErrUnauthorized):
		return c.Status(http.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	case errors.Is(err, domain.ErrMirrorReadOnly):
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "mirror_read_only"})
	case errors.Is(err, domain.ErrForbidden), errors.Is(err, domain.ErrCapabilityMissing):
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	default:
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
	}
}
