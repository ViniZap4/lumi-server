// Package users implements user-facing CRUD plus the LGPD-mandated data
// export and account-erasure flows. Authentication primitives (login/
// register/logout/me/password) live in internal/auth; this package
// implements only profile management and the data-subject-rights endpoints.
package users

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/audit"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

const ExportRateLimitWindow = 24 * time.Hour
const MaxDisplayNameLen = 80

// Repo is the storage surface this package needs.
type Repo interface {
	GetByID(ctx context.Context, id uuid.UUID) (domain.User, error)
	GetByUsername(ctx context.Context, username string) (domain.User, error)
	UpdateDisplayName(ctx context.Context, id uuid.UUID, name string) error
	Delete(ctx context.Context, id uuid.UUID, forceDeleteOwnedVaults bool) error
	OwnedVaults(ctx context.Context, id uuid.UUID) ([]domain.Vault, error)
}

// VaultDirRemover removes a vault's on-disk directory. Implemented by
// *fs.Manager; wired via SetVaultDirRemover so erasure can clean up the
// filesystem side of force-deleted owned vaults.
type VaultDirRemover interface {
	RemoveVaultDir(slug string) error
}

// ConsentReader exposes the consent ledger for export.
type ConsentReader interface {
	ListForUser(ctx context.Context, userID uuid.UUID) ([]domain.Consent, error)
}

// AuditReader exposes the user's audit history for export + rate-limit lookup.
type AuditReader interface {
	ListForUser(ctx context.Context, userID uuid.UUID, limit, offset int) ([]domain.AuditEntry, error)
	LatestActionAt(ctx context.Context, userID uuid.UUID, action string) (any, error)
}

// VaultLister returns vaults visible to the user for export.
type VaultLister interface {
	ListForUser(ctx context.Context, userID uuid.UUID) ([]domain.Vault, error)
}

// PasswordChecker validates a plaintext password. Implemented by *auth.Service.
type PasswordChecker interface {
	CheckPassword(ctx context.Context, userID uuid.UUID, password string) error
}

// Service orchestrates user CRUD plus the two LGPD endpoints.
type Service struct {
	repo          Repo
	consents      ConsentReader
	audit         AuditReader
	recorder      audit.Recorder
	vaults        VaultLister
	vaultDirs     VaultDirRemover
	controlNotify ControlPlaneNotifier
	federations   FederationLister
	feed          ErasureFeed
	aiExport      func(ctx context.Context, userID uuid.UUID) (map[string]any, error)
	commentEraser func(ctx context.Context, userID uuid.UUID) error
	beforeErase   func(ctx context.Context, userID uuid.UUID) error
	now           func() time.Time
	extraExports  []exportSection
}

// AddExportSection adds a JSON file to the account export (LGPD art. 18),
// e.g. mfa.json with second-factor metadata (SPEC-ENTERPRISE §16.3).
func (s *Service) AddExportSection(file string, fn func(ctx context.Context, userID uuid.UUID) (any, error)) {
	s.extraExports = append(s.extraExports, exportSection{file: file, fn: fn})
}

type exportSection struct {
	file string
	fn   func(ctx context.Context, userID uuid.UUID) (any, error)
}

// SetAIExport adds the AI layer's data (consent ledger, agent token
// metadata; docs/SPEC-AI.md §5) to the account export as ai.json.
func (s *Service) SetAIExport(fn func(ctx context.Context, userID uuid.UUID) (map[string]any, error)) {
	s.aiExport = fn
}

// AddExportPart adds one more JSON file to the account export (for
// example enterprise.json, docs/SPEC-ENTERPRISE.md §16.3). A failing part
// fails the export.
func (s *Service) AddExportPart(file string, fn func(ctx context.Context, userID uuid.UUID) (map[string]any, error)) {
	s.AddExportSection(file, func(ctx context.Context, userID uuid.UUID) (any, error) {
		return fn(ctx, userID)
	})
}

// ErasureFeed hears LGPD erasure so the account feed ends the user's
// streams and revokes force-deleted vaults for their other members
// (implemented by *feed.Broker). Must not block.
type ErasureFeed interface {
	UserSessionsEnded(userID uuid.UUID, reason string)
	VaultDeleted(vaultID uuid.UUID)
}

// SetCommentEraser wires the comment pseudonymisation that runs before
// an account is erased (docs/SPEC-QUADRO-VIVO.md §10.4): the author token
// of the user's verified comments becomes a per-book pseudonym.
func (s *Service) SetCommentEraser(fn func(ctx context.Context, userID uuid.UUID) error) {
	s.commentEraser = fn
}

// SetFeed wires the account feed; nil disables.
func (s *Service) SetFeed(f ErasureFeed) { s.feed = f }

func NewService(repo Repo, consents ConsentReader, auditR AuditReader, recorder audit.Recorder, vaults VaultLister) *Service {
	if repo == nil || consents == nil || auditR == nil || recorder == nil || vaults == nil {
		panic("users.NewService: all dependencies are required")
	}
	return &Service{
		repo:     repo,
		consents: consents,
		audit:    auditR,
		recorder: recorder,
		vaults:   vaults,
		now:      time.Now,
	}
}

func (s *Service) Get(ctx context.Context, id uuid.UUID) (domain.User, error) {
	return s.repo.GetByID(ctx, id)
}

// UpdateDisplayName trims, length-checks, and writes.
func (s *Service) UpdateDisplayName(ctx context.Context, id uuid.UUID, name string, ip, ua *string) error {
	name = strings.TrimSpace(name)
	if n := utf8.RuneCountInString(name); n < 1 || n > MaxDisplayNameLen {
		return fmt.Errorf("display_name length %d out of range [1,%d]: %w", n, MaxDisplayNameLen, domain.ErrValidation)
	}
	if err := s.repo.UpdateDisplayName(ctx, id, name); err != nil {
		return err
	}
	payload, _ := json.Marshal(map[string]string{"field": "display_name"})
	_ = s.recorder.Record(ctx, domain.AuditEntry{
		UserID:    &id,
		Action:    domain.ActionUserUpdate,
		Payload:   payload,
		IP:        ip,
		UserAgent: ua,
		CreatedAt: s.now(),
	})
	return nil
}

// SetBeforeErase wires the enterprise erasure guard (orgs.Service): it
// refuses the last org owner and moves group/org books to their next
// owner. nil disables.
func (s *Service) SetBeforeErase(fn func(ctx context.Context, userID uuid.UUID) error) {
	s.beforeErase = fn
}

// SetVaultDirRemover wires the FS side of erasure. Pass nil to disable
// (row deletion still succeeds; directories are then orphaned until an
// operator sweep).
func (s *Service) SetVaultDirRemover(r VaultDirRemover) { s.vaultDirs = r }

// ControlPlaneNotifier propagates erasure to federated followers (v3 F3):
// the erased user's memberships vanish from the re-pushed control state,
// revoking their access on every follower server.
type ControlPlaneNotifier interface {
	ControlChanged(vaultID uuid.UUID)
}

// SetControlNotifier wires the federation control plane; nil disables.
func (s *Service) SetControlNotifier(n ControlPlaneNotifier) { s.controlNotify = n }

// SoleAdminError carries the offending vault ids when the caller hasn't
// opted into deleting them. The name (and the wire error it maps to,
// "sole_admin_vaults") predates v3's owner re-key; since the owner always
// holds an Admin grant the two sets coincide for callers, so the API shape
// is kept stable while the guard is now ownership-based.
type SoleAdminError struct{ VaultIDs []uuid.UUID }

func (e SoleAdminError) Error() string {
	return fmt.Sprintf("owner of %d vault(s)", len(e.VaultIDs))
}
func (e SoleAdminError) Unwrap() error { return domain.ErrSoleAdminVaults }

// Delete enacts LGPD right of erasure. Owned vaults block erasure unless
// forceVaults opts into deleting them (rows in-tx, directories after).
func (s *Service) Delete(ctx context.Context, id uuid.UUID, forceVaults bool, ip, ua *string) error {
	// Enterprise (docs/SPEC-ENTERPRISE.md §3.1, §5.3): the last org owner
	// cannot be erased, and group/org books the user owns move to their
	// next owner before the owned-vault guard runs.
	if s.beforeErase != nil {
		// Refuse first: nothing moves when the erasure would be refused
		// for the books that stay (standard and personal ones).
		if !forceVaults {
			pre, err := s.repo.OwnedVaults(ctx, id)
			if err != nil {
				return fmt.Errorf("owned-vault check: %w", err)
			}
			var ids []uuid.UUID
			for _, v := range pre {
				if k := v.BookKind(); k != domain.KindGroup && k != domain.KindOrg {
					ids = append(ids, v.ID)
				}
			}
			if len(ids) > 0 {
				return SoleAdminError{VaultIDs: ids}
			}
		}
		if err := s.beforeErase(ctx, id); err != nil {
			return err
		}
	}
	owned, err := s.repo.OwnedVaults(ctx, id)
	if err != nil {
		return fmt.Errorf("owned-vault check: %w", err)
	}
	if len(owned) > 0 && !forceVaults {
		ids := make([]uuid.UUID, len(owned))
		for i, v := range owned {
			ids[i] = v.ID
		}
		return SoleAdminError{VaultIDs: ids}
	}

	ownedIDs := make([]uuid.UUID, len(owned))
	for i, v := range owned {
		ownedIDs[i] = v.ID
	}
	payload, _ := json.Marshal(map[string]any{
		"force_delete_owned_vaults": forceVaults,
		"owned_vault_ids":           ownedIDs,
	})
	if err := s.recorder.Record(ctx, domain.AuditEntry{
		UserID:    &id,
		Action:    domain.ActionUserDelete,
		Payload:   payload,
		IP:        ip,
		UserAgent: ua,
		CreatedAt: s.now(),
	}); err != nil {
		return fmt.Errorf("audit user.delete: %w", err)
	}

	// Capture memberships BEFORE deletion: the FK cascade silently drops
	// them, and federated followers must hear the resulting control-state
	// change (LGPD erasure propagation).
	var memberVaults []domain.Vault
	if s.controlNotify != nil {
		memberVaults, _ = s.vaults.ListForUser(ctx, id)
	}

	// While the ledger still names the user: rewrite their comment headers
	// to a pseudonym (the FK would only null the ledger rows).
	if s.commentEraser != nil {
		if err := s.commentEraser(ctx, id); err != nil {
			return fmt.Errorf("comment pseudonymisation: %w", err)
		}
	}
	if err := s.repo.Delete(ctx, id, forceVaults); err != nil {
		return err
	}
	if s.feed != nil {
		s.feed.UserSessionsEnded(id, "deleted")
		if forceVaults {
			for _, v := range owned {
				s.feed.VaultDeleted(v.ID)
			}
		}
	}
	// Rows are gone; remove the on-disk directories of the force-deleted
	// owned vaults. Failures are non-fatal (the DB is authoritative and
	// the operator can sweep orphans), matching vaults.Service.Delete.
	if forceVaults && s.vaultDirs != nil {
		for _, v := range owned {
			_ = s.vaultDirs.RemoveVaultDir(v.Slug)
		}
	}
	// Re-push control state for every vault the user belonged to (owned
	// vaults were deleted outright; surviving shared vaults lose the
	// member entry).
	if s.controlNotify != nil {
		for _, v := range memberVaults {
			s.controlNotify.ControlChanged(v.ID)
		}
	}
	return nil
}

// CanExportNow returns false if the most recent user.export_request audit
// entry for this user is within ExportRateLimitWindow.
func (s *Service) CanExportNow(ctx context.Context, id uuid.UUID) (bool, error) {
	last, err := s.audit.LatestActionAt(ctx, id, domain.ActionUserExportRequest)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return true, nil
		}
		return false, err
	}
	t, ok := last.(time.Time)
	if !ok {
		return true, nil
	}
	return s.now().Sub(t) >= ExportRateLimitWindow, nil
}

// Manifest is the top-level export descriptor.
type Manifest struct {
	GeneratedAt time.Time           `json:"generated_at"`
	Version     string              `json:"manifest_version"`
	User        ManifestUser        `json:"user"`
	Vaults      []ManifestVault     `json:"vaults"`
	Audit       []domain.AuditEntry `json:"audit"`
	Consents    []domain.Consent    `json:"consents"`
}

type ManifestUser struct {
	ID          uuid.UUID `json:"id"`
	Username    string    `json:"username"`
	DisplayName string    `json:"display_name"`
	CreatedAt   time.Time `json:"created_at"`
}

type ManifestVault struct {
	ID   uuid.UUID `json:"id"`
	Slug string    `json:"slug"`
	Name string    `json:"name"`
	// LGPD right of access: where this vault's data is replicated to
	// (federated peer servers), when the control plane is wired.
	Federations []ManifestFederation `json:"federations,omitempty"`
}

// ManifestFederation is one peer server a vault's data flows to/from.
type ManifestFederation struct {
	PeerURL      string  `json:"peer_url"`
	Role         string  `json:"role"` // this server's role: home | follower
	Status       string  `json:"status"`
	Jurisdiction *string `json:"jurisdiction,omitempty"`
}

// FederationLister exposes vault federation links for the export manifest.
type FederationLister interface {
	ListForVault(ctx context.Context, vaultID uuid.UUID) ([]domain.Federation, error)
}

// SetFederationLister wires federation visibility into exports; nil disables.
func (s *Service) SetFederationLister(f FederationLister) { s.federations = f }

// Export builds a zip in memory and returns it. Phase 1 keeps it simple
// (manifest + consents + audit + vault metadata; not note bodies). Phase 2
// extends to streaming + per-vault note content.
func (s *Service) Export(ctx context.Context, id uuid.UUID) ([]byte, error) {
	user, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	consents, err := s.consents.ListForUser(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("consents: %w", err)
	}
	auditEntries, err := s.audit.ListForUser(ctx, id, 0, 0)
	if err != nil {
		return nil, fmt.Errorf("audit list: %w", err)
	}
	vaultList, err := s.vaults.ListForUser(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("vaults: %w", err)
	}

	mvs := make([]ManifestVault, 0, len(vaultList))
	for _, v := range vaultList {
		mv := ManifestVault{ID: v.ID, Slug: v.Slug, Name: v.Name}
		if s.federations != nil {
			if feds, err := s.federations.ListForVault(ctx, v.ID); err == nil {
				for _, f := range feds {
					mv.Federations = append(mv.Federations, ManifestFederation{
						PeerURL:      f.PeerURL,
						Role:         f.Role,
						Status:       f.Status,
						Jurisdiction: f.Jurisdiction,
					})
				}
			}
		}
		mvs = append(mvs, mv)
	}

	manifest := Manifest{
		GeneratedAt: s.now().UTC(),
		Version:     "1.0",
		User: ManifestUser{
			ID:          user.ID,
			Username:    user.Username,
			DisplayName: user.DisplayName,
			CreatedAt:   user.CreatedAt,
		},
		Vaults:   mvs,
		Audit:    auditEntries,
		Consents: consents,
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	if err := writeJSON(zw, "manifest.json", manifest); err != nil {
		return nil, err
	}
	if err := writeJSON(zw, "consents.json", consents); err != nil {
		return nil, err
	}
	if err := writeJSON(zw, "audit.json", auditEntries); err != nil {
		return nil, err
	}
	if s.aiExport != nil {
		ai, err := s.aiExport(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("ai export: %w", err)
		}
		if err := writeJSON(zw, "ai.json", ai); err != nil {
			return nil, err
		}
	}
	for _, x := range s.extraExports {
		v, err := x.fn(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("%s export: %w", x.file, err)
		}
		if err := writeJSON(zw, x.file, v); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("zip close: %w", err)
	}
	return buf.Bytes(), nil
}

// RecordExportRequest stamps the rate-limit window start.
func (s *Service) RecordExportRequest(ctx context.Context, id uuid.UUID, ip, ua *string) error {
	return s.recorder.Record(ctx, domain.AuditEntry{
		UserID:    &id,
		Action:    domain.ActionUserExportRequest,
		IP:        ip,
		UserAgent: ua,
		CreatedAt: s.now(),
	})
}

func writeJSON(zw *zip.Writer, name string, v any) error {
	w, err := zw.Create(name)
	if err != nil {
		return fmt.Errorf("create %s: %w", name, err)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("encode %s: %w", name, err)
	}
	return nil
}

// ---- Handlers ---------------------------------------------------------

const userIDKey = "auth.user"

type Handlers struct {
	svc      *Service
	password PasswordChecker
}

func NewHandlers(svc *Service, pc PasswordChecker) *Handlers {
	if svc == nil || pc == nil {
		panic("users.NewHandlers: svc and password checker required")
	}
	return &Handlers{svc: svc, password: pc}
}

func (h *Handlers) Register(r fiber.Router) {
	r.Get("/users/me/export", h.Export)
	r.Delete("/users/me", h.DeleteMe)
}

func (h *Handlers) currentUser(c *fiber.Ctx) (uuid.UUID, error) {
	v := c.Locals(userIDKey)
	if v == nil {
		return uuid.Nil, domain.ErrUnauthorized
	}
	u, ok := v.(*domain.User)
	if !ok || u == nil {
		return uuid.Nil, domain.ErrUnauthorized
	}
	return u.ID, nil
}

func (h *Handlers) Export(c *fiber.Ctx) error {
	uid, err := h.currentUser(c)
	if err != nil {
		return c.Status(http.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}
	ctx := c.UserContext()

	ok, err := h.svc.CanExportNow(ctx, uid)
	if err != nil {
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
	}
	if !ok {
		c.Set("Retry-After", fmt.Sprintf("%d", int(ExportRateLimitWindow.Seconds())))
		return c.Status(http.StatusTooManyRequests).JSON(fiber.Map{
			"error":         "rate_limited",
			"retry_after_s": int(ExportRateLimitWindow.Seconds()),
		})
	}

	ip, ua := callerIP(c), callerUA(c)
	if err := h.svc.RecordExportRequest(ctx, uid, ip, ua); err != nil {
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "audit_unavailable"})
	}

	user, err := h.svc.Get(ctx, uid)
	if err != nil {
		return mapErr(c, err)
	}

	body, err := h.svc.Export(ctx, uid)
	if err != nil {
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "export_failed"})
	}

	filename := fmt.Sprintf("lumi-export-%s-%s.zip",
		safeFilename(user.Username),
		time.Now().UTC().Format("2006-01-02"),
	)
	c.Set(fiber.HeaderContentType, "application/zip")
	c.Set(fiber.HeaderContentDisposition, fmt.Sprintf(`attachment; filename=%q`, filename))
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.Send(body)
}

type deleteMeReq struct {
	Password              string `json:"password"`
	DeleteSoleAdminVaults bool   `json:"delete_sole_admin_vaults"`
}

func (h *Handlers) DeleteMe(c *fiber.Ctx) error {
	uid, err := h.currentUser(c)
	if err != nil {
		return c.Status(http.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}
	ctx := c.UserContext()

	var body deleteMeReq
	if err := c.BodyParser(&body); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	if body.Password == "" {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "password_required"})
	}
	if err := h.password.CheckPassword(ctx, uid, body.Password); err != nil {
		if errors.Is(err, domain.ErrInvalidCredentials) {
			return c.Status(http.StatusUnauthorized).JSON(fiber.Map{"error": "invalid_credentials"})
		}
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
	}

	ip, ua := callerIP(c), callerUA(c)
	if err := h.svc.Delete(ctx, uid, body.DeleteSoleAdminVaults, ip, ua); err != nil {
		var soleAdmin SoleAdminError
		if errors.As(err, &soleAdmin) {
			return c.Status(http.StatusConflict).JSON(fiber.Map{
				"error":     "sole_admin_vaults",
				"vault_ids": soleAdmin.VaultIDs,
			})
		}
		return mapErr(c, err)
	}
	return c.SendStatus(http.StatusNoContent)
}

func callerIP(c *fiber.Ctx) *string {
	ip := c.IP()
	if ip == "" {
		return nil
	}
	return &ip
}

func callerUA(c *fiber.Ctx) *string {
	ua := c.Get(fiber.HeaderUserAgent)
	if ua == "" {
		return nil
	}
	return &ua
}

func safeFilename(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z',
			r >= 'a' && r <= 'z',
			r >= '0' && r <= '9',
			r == '_' || r == '-' || r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "user"
	}
	return b.String()
}

func mapErr(c *fiber.Ctx, err error) error {
	var coded *domain.CodedError
	if errors.As(err, &coded) {
		return c.Status(coded.Status).JSON(fiber.Map{"error": coded.Code})
	}
	switch {
	case errors.Is(err, domain.ErrNotFound):
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	case errors.Is(err, domain.ErrValidation):
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "validation"})
	case errors.Is(err, domain.ErrConflict):
		return c.Status(http.StatusConflict).JSON(fiber.Map{"error": "conflict"})
	default:
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
	}
}
