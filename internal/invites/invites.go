// Package invites generates and validates vault invitation tokens, and
// implements the accept-and-signup-in-one-step flow.
package invites

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/audit"
	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Tunables.
var (
	MinMaxUses     = 1
	MaxMaxUses     = 100
	MaxLifetime    = 30 * 24 * time.Hour
	MinLifetime    = 1 * time.Minute
	SessionTTL     = 30 * 24 * time.Hour
	MinPasswordLen = 8
	UsernameMinLen = 3
	UsernameMaxLen = 32
)

// Repo persists invite rows.
type Repo interface {
	Create(ctx context.Context, inv domain.Invite) error
	Get(ctx context.Context, token string) (domain.Invite, error)
	IncrementUse(ctx context.Context, token string, now time.Time) (domain.Invite, error)
	Revoke(ctx context.Context, token string, now time.Time) error
	ListForVault(ctx context.Context, vaultID uuid.UUID) ([]domain.Invite, error)
}

// UserRepo is the slice the invite service needs.
type UserRepo interface {
	GetByUsername(ctx context.Context, username string) (domain.User, error)
	CreateUserDirect(ctx context.Context, u domain.User) error
}

// MemberRepo is the slice the invite service needs.
type MemberRepo interface {
	Add(ctx context.Context, m domain.Member) error
	Get(ctx context.Context, vaultID, userID uuid.UUID) (domain.Member, error)
}

// VaultRepo is the slice the invite service needs.
type VaultRepo interface {
	GetByID(ctx context.Context, id uuid.UUID) (domain.Vault, error)
	GetBySlug(ctx context.Context, slug string) (domain.Vault, error)
}

// RoleRepo is the slice the invite service needs.
type RoleRepo interface {
	GetByID(ctx context.Context, roleID uuid.UUID) (domain.Role, error)
}

// ConsentRepo is the slice the invite service needs.
type ConsentRepo interface {
	Record(ctx context.Context, c domain.Consent) error
}

// SessionRepo is the slice the invite service needs.
type SessionRepo interface {
	Create(ctx context.Context, s domain.Session) error
}

// AuthHasher hides password hashing to avoid an import cycle.
type AuthHasher interface {
	HashPassword(plaintext string) (string, error)
}

// TokenIssuer hides session-token issuance to avoid an import cycle.
type TokenIssuer interface {
	NewSessionToken() string
}

// IssueToken returns a 32-byte hex random token for invites.
func IssueToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("invites: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// Service is the public façade.
type Service struct {
	repo          Repo
	users         UserRepo
	members       MemberRepo
	vaults        VaultRepo
	roles         RoleRepo
	consents      ConsentRepo
	sessions      SessionRepo
	hasher        AuthHasher
	tokens        TokenIssuer
	audit         audit.Recorder
	grants        capguard.Resolver
	publicBaseURL string
	now           func() time.Time
	feed          AccessFeed
	notifier      Notifier
	pending       PendingLister
	// restrict decides whether a signup's first session is enrolment-only
	// (docs/SPEC-ENTERPRISE.md §13.3); nil = never.
	restrict func(ctx context.Context, u domain.User) (string, error)
}

// SetSessionRestriction makes signup sessions honour the MFA policy: a
// required factor turns the first session into an enrolment-only one.
func (s *Service) SetSessionRestriction(fn func(ctx context.Context, u domain.User) (string, error)) {
	s.restrict = fn
}

type Deps struct {
	Repo     Repo
	Users    UserRepo
	Members  MemberRepo
	Vaults   VaultRepo
	Roles    RoleRepo
	Consents ConsentRepo
	Sessions SessionRepo
	Hasher   AuthHasher
	Tokens   TokenIssuer
	Audit    audit.Recorder
	// Resolver reads the inviter's role for the no-escalation check. nil
	// means only the vault owner can mint invites (fail closed).
	Resolver      capguard.Resolver
	PublicBaseURL string
	Now           func() time.Time
	// Feed hears joins for the account feed (vault.access on the
	// joiner's other devices). nil disables.
	Feed AccessFeed
}

// AccessFeed is implemented by *feed.Broker; must not block.
type AccessFeed interface {
	AccessChanged(vaultID uuid.UUID, userIDs ...uuid.UUID)
}

func NewService(d Deps) *Service {
	if d.Repo == nil || d.Users == nil || d.Members == nil || d.Vaults == nil ||
		d.Roles == nil || d.Consents == nil || d.Sessions == nil ||
		d.Hasher == nil || d.Tokens == nil {
		panic("invites.NewService: nil dependency")
	}
	a := d.Audit
	if a == nil {
		a = audit.Noop{}
	}
	now := d.Now
	if now == nil {
		now = time.Now
	}
	return &Service{
		repo:          d.Repo,
		users:         d.Users,
		members:       d.Members,
		vaults:        d.Vaults,
		roles:         d.Roles,
		consents:      d.Consents,
		sessions:      d.Sessions,
		hasher:        d.Hasher,
		tokens:        d.Tokens,
		audit:         a,
		grants:        d.Resolver,
		publicBaseURL: strings.TrimRight(d.PublicBaseURL, "/"),
		now:           now,
		feed:          d.Feed,
	}
}

// Notifier tells an invitee about an invite addressed to them (LUMI-26;
// *feed.Broker): vault.access{pending:true}. Must not block.
type Notifier interface {
	PendingInvite(user, vaultID uuid.UUID, role string, inviter uuid.UUID)
}

// SetNotifier wires the invitee notice.
func (s *Service) SetNotifier(n Notifier) { s.notifier = n }

// PendingLister lists the invites addressed to a user (*pg.InviteStore).
type PendingLister interface {
	PendingForInvitee(ctx context.Context, userID uuid.UUID) ([]domain.PendingInvite, error)
}

// SetPendingLister wires GET /api/users/me/invites.
func (s *Service) SetPendingLister(p PendingLister) { s.pending = p }

// TargetedInviteTTL is the lifetime of an invite addressed to a user.
const TargetedInviteTTL = 7 * 24 * time.Hour

// InviteUser addresses an invite to an account by username (LUMI-26).
// The caller always gets the same answer whether or not the account
// exists, is disabled or is already a member: no account enumeration.
// Errors are returned only for what the caller controls (role, rights).
func (s *Service) InviteUser(ctx context.Context, vaultID, inviter uuid.UUID, username string, roleID uuid.UUID, ip, ua string) error {
	if vaultID == uuid.Nil || roleID == uuid.Nil || inviter == uuid.Nil {
		return fmt.Errorf("%w: vault_id, role_id, inviter_id required", domain.ErrValidation)
	}
	role, err := s.roles.GetByID(ctx, roleID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return fmt.Errorf("%w: role does not belong to vault", domain.ErrValidation)
		}
		return fmt.Errorf("load role: %w", err)
	}
	if role.VaultID != vaultID {
		return fmt.Errorf("%w: role does not belong to vault", domain.ErrValidation)
	}
	vault, err := s.vaults.GetByID(ctx, vaultID)
	if err != nil {
		return fmt.Errorf("load vault: %w", err)
	}
	if vault.BookKind() == domain.KindPersonal {
		return domain.ErrBookKind
	}
	if err := capguard.AuthorizeGrant(ctx, s.grants, vault, inviter, role); err != nil {
		return err
	}
	name := strings.ToLower(strings.TrimSpace(username))
	user, err := s.users.GetByUsername(ctx, name)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil // same answer as success
		}
		return err
	}
	if user.DisabledAt != nil || user.ID == inviter {
		return nil
	}
	if _, err := s.members.Get(ctx, vaultID, user.ID); err == nil {
		return nil
	} else if !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	invitee := user.ID
	if _, err := s.Create(ctx, CreateInput{
		VaultID: vaultID, RoleID: roleID, InviterID: inviter, MaxUses: 1,
		ExpiresAt: s.now().UTC().Add(TargetedInviteTTL), IP: ip, UA: ua, InviteeID: &invitee,
	}); err != nil {
		return err
	}
	if s.notifier != nil {
		s.notifier.PendingInvite(invitee, vaultID, role.Name, inviter)
	}
	return nil
}

// PendingFor lists the live invites addressed to the user.
func (s *Service) PendingFor(ctx context.Context, userID uuid.UUID) ([]domain.PendingInvite, error) {
	if s.pending == nil {
		return []domain.PendingInvite{}, nil
	}
	return s.pending.PendingForInvitee(ctx, userID)
}

// Decline revokes an invite addressed to the user.
func (s *Service) Decline(ctx context.Context, userID uuid.UUID, token, ip, ua string) error {
	inv, err := s.repo.Get(ctx, token)
	if err != nil {
		return err
	}
	if inv.InviteeUserID == nil || *inv.InviteeUserID != userID {
		return domain.ErrNotFound
	}
	if err := s.repo.Revoke(ctx, token, s.now().UTC()); err != nil {
		return err
	}
	s.recordAudit(ctx, domain.ActionInviteRevoke, &userID, &inv.VaultID, ip, ua, map[string]any{"role_id": inv.RoleID.String(), "declined": true})
	return nil
}

func (s *Service) feedJoined(vaultID, userID uuid.UUID) {
	if s.feed != nil {
		s.feed.AccessChanged(vaultID, userID)
	}
}

type CreateInput struct {
	VaultID   uuid.UUID
	RoleID    uuid.UUID
	InviterID uuid.UUID
	MaxUses   int
	ExpiresAt time.Time
	EmailHint string
	IP        string
	UA        string
	// InviteeID addresses the invite to one account (LUMI-26).
	InviteeID *uuid.UUID
}

func (s *Service) Create(ctx context.Context, in CreateInput) (domain.Invite, error) {
	if in.VaultID == uuid.Nil || in.RoleID == uuid.Nil || in.InviterID == uuid.Nil {
		return domain.Invite{}, fmt.Errorf("%w: vault_id, role_id, inviter_id required", domain.ErrValidation)
	}
	if in.MaxUses < MinMaxUses || in.MaxUses > MaxMaxUses {
		return domain.Invite{}, fmt.Errorf("%w: max_uses must be in [%d,%d]", domain.ErrValidation, MinMaxUses, MaxMaxUses)
	}
	now := s.now().UTC()
	if !in.ExpiresAt.After(now.Add(MinLifetime)) {
		return domain.Invite{}, fmt.Errorf("%w: expires_at too soon", domain.ErrValidation)
	}
	if in.ExpiresAt.Sub(now) > MaxLifetime {
		return domain.Invite{}, fmt.Errorf("%w: expires_at exceeds max lifetime", domain.ErrValidation)
	}
	role, err := s.roles.GetByID(ctx, in.RoleID)
	if err != nil {
		return domain.Invite{}, fmt.Errorf("load role: %w", err)
	}
	if role.VaultID != in.VaultID {
		return domain.Invite{}, fmt.Errorf("%w: role does not belong to vault", domain.ErrValidation)
	}
	vault, err := s.vaults.GetByID(ctx, in.VaultID)
	if err != nil {
		return domain.Invite{}, fmt.Errorf("load vault: %w", err)
	}
	// A personal book has its owner only (docs/SPEC-ENTERPRISE.md §5.1).
	if vault.BookKind() == domain.KindPersonal {
		return domain.Invite{}, domain.ErrBookKind
	}
	// No escalation: members.invite alone must not mint an Admin invite.
	if err := capguard.AuthorizeGrant(ctx, s.grants, vault, in.InviterID, role); err != nil {
		return domain.Invite{}, err
	}

	inv := domain.Invite{
		Token:         IssueToken(),
		VaultID:       in.VaultID,
		InviterUserID: in.InviterID,
		RoleID:        in.RoleID,
		EmailHint:     strings.TrimSpace(in.EmailHint),
		MaxUses:       in.MaxUses,
		ExpiresAt:     in.ExpiresAt.UTC(),
		CreatedAt:     now,
		InviteeUserID: in.InviteeID,
	}
	if err := s.repo.Create(ctx, inv); err != nil {
		return domain.Invite{}, fmt.Errorf("persist invite: %w", err)
	}
	s.recordAudit(ctx, domain.ActionInviteCreate, &in.InviterID, &in.VaultID, in.IP, in.UA, map[string]any{
		"role_id":    in.RoleID.String(),
		"max_uses":   in.MaxUses,
		"expires_at": inv.ExpiresAt,
	})
	return inv, nil
}

type InviteInfo struct {
	VaultID       uuid.UUID
	VaultName     string
	VaultSlug     string
	RoleID        uuid.UUID
	RoleName      string
	InviterUserID uuid.UUID
	ExpiresAt     time.Time
	MaxUses       int
	UseCount      int
	EmailHint     string
}

func (s *Service) Info(ctx context.Context, token string) (InviteInfo, error) {
	if token == "" {
		return InviteInfo{}, domain.ErrNotFound
	}
	inv, err := s.repo.Get(ctx, token)
	if err != nil {
		return InviteInfo{}, err
	}
	if err := s.checkUsable(inv); err != nil {
		return InviteInfo{}, err
	}
	vault, err := s.vaults.GetByID(ctx, inv.VaultID)
	if err != nil {
		return InviteInfo{}, fmt.Errorf("load vault: %w", err)
	}
	role, err := s.roles.GetByID(ctx, inv.RoleID)
	if err != nil {
		return InviteInfo{}, fmt.Errorf("load role: %w", err)
	}
	return InviteInfo{
		VaultID:       vault.ID,
		VaultName:     vault.Name,
		VaultSlug:     vault.Slug,
		RoleID:        role.ID,
		RoleName:      role.Name,
		InviterUserID: inv.InviterUserID,
		ExpiresAt:     inv.ExpiresAt,
		MaxUses:       inv.MaxUses,
		UseCount:      inv.UseCount,
		EmailHint:     inv.EmailHint,
	}, nil
}

type ConsentInput struct {
	TosVersion     string
	PrivacyVersion string
	AcceptedAt     time.Time
}

type AcceptSignupInput struct {
	Token       string
	Username    string
	Password    string
	DisplayName string
	Consent     ConsentInput
	IP          string
	UA          string
}

// AcceptWithSignup creates a user, joins the vault, returns a session.
// Phase 1 trade-off: not transactional (storage tx not wired). Failure
// modes are handled by per-step error checks; partial state can be
// reconciled via background cleanup.
func (s *Service) AcceptWithSignup(ctx context.Context, in AcceptSignupInput) (domain.Session, error) {
	if err := s.validateSignup(in); err != nil {
		return domain.Session{}, err
	}
	username := strings.ToLower(strings.TrimSpace(in.Username))
	display := strings.TrimSpace(in.DisplayName)
	hash, err := s.hasher.HashPassword(in.Password)
	if err != nil {
		return domain.Session{}, fmt.Errorf("hash password: %w", err)
	}
	now := s.now().UTC()

	// An invite addressed to an account (LUMI-26) never creates another.
	if pre, err := s.repo.Get(ctx, in.Token); err == nil && pre.InviteeUserID != nil {
		return domain.Session{}, domain.ErrNotFound
	}
	inv, err := s.repo.IncrementUse(ctx, in.Token, now)
	if err != nil {
		return domain.Session{}, err
	}
	user := domain.User{
		ID:           uuid.New(),
		Username:     username,
		PasswordHash: hash,
		DisplayName:  display,
		CreatedAt:    now,
	}
	if err := s.users.CreateUserDirect(ctx, user); err != nil {
		return domain.Session{}, fmt.Errorf("create user: %w", err)
	}
	consent := domain.Consent{
		UserID:         user.ID,
		TosVersion:     in.Consent.TosVersion,
		PrivacyVersion: in.Consent.PrivacyVersion,
		AcceptedAt:     coalesce(in.Consent.AcceptedAt, now),
		IP:             nilIfEmpty(in.IP),
		UserAgent:      nilIfEmpty(in.UA),
	}
	if err := s.consents.Record(ctx, consent); err != nil {
		return domain.Session{}, fmt.Errorf("record consent: %w", err)
	}
	inviter := inv.InviterUserID
	if err := s.members.Add(ctx, domain.Member{
		VaultID: inv.VaultID, UserID: user.ID, RoleID: inv.RoleID, JoinedAt: now, InvitedBy: &inviter,
	}); err != nil {
		return domain.Session{}, fmt.Errorf("add member: %w", err)
	}
	session := domain.Session{
		Token:      s.tokens.NewSessionToken(),
		UserID:     user.ID,
		CreatedAt:  now,
		ExpiresAt:  now.Add(SessionTTL),
		LastUsedAt: now,
	}
	if s.restrict != nil {
		r, err := s.restrict(ctx, user)
		if err != nil {
			return domain.Session{}, fmt.Errorf("mfa policy: %w", err)
		}
		session.Restricted = r
	}
	if err := s.sessions.Create(ctx, session); err != nil {
		return domain.Session{}, fmt.Errorf("create session: %w", err)
	}
	s.recordAudit(ctx, domain.ActionAuthRegister, &user.ID, nil, in.IP, in.UA, map[string]any{"username": username, "via": "invite"})
	s.recordAudit(ctx, domain.ActionConsentAccept, &user.ID, nil, in.IP, in.UA, map[string]any{"tos_version": consent.TosVersion, "privacy_version": consent.PrivacyVersion})
	s.recordAudit(ctx, domain.ActionMemberAdd, &user.ID, &inv.VaultID, in.IP, in.UA, map[string]any{"role_id": inv.RoleID.String(), "via": "invite"})
	s.recordAudit(ctx, domain.ActionInviteAccept, &user.ID, &inv.VaultID, in.IP, in.UA, map[string]any{"signup": true})
	s.feedJoined(inv.VaultID, user.ID)
	return session, nil
}

type AcceptExistingInput struct {
	Token  string
	UserID uuid.UUID
	IP     string
	UA     string
}

func (s *Service) AcceptAsExistingUser(ctx context.Context, in AcceptExistingInput) error {
	if in.Token == "" || in.UserID == uuid.Nil {
		return fmt.Errorf("%w: token + user_id required", domain.ErrValidation)
	}
	pre, err := s.repo.Get(ctx, in.Token)
	if err != nil {
		return err
	}
	if pre.InviteeUserID != nil && *pre.InviteeUserID != in.UserID {
		return domain.ErrNotFound // addressed to someone else (LUMI-26)
	}
	if err := s.checkUsable(pre); err != nil {
		return err
	}
	if _, err := s.members.Get(ctx, pre.VaultID, in.UserID); err == nil {
		return fmt.Errorf("%w: user is already a member", domain.ErrConflict)
	} else if !errors.Is(err, domain.ErrNotFound) {
		return fmt.Errorf("check existing membership: %w", err)
	}

	now := s.now().UTC()
	inv, err := s.repo.IncrementUse(ctx, in.Token, now)
	if err != nil {
		return err
	}
	inviter := inv.InviterUserID
	if err := s.members.Add(ctx, domain.Member{
		VaultID: inv.VaultID, UserID: in.UserID, RoleID: inv.RoleID, JoinedAt: now, InvitedBy: &inviter,
	}); err != nil {
		return fmt.Errorf("add member: %w", err)
	}
	s.recordAudit(ctx, domain.ActionMemberAdd, &in.UserID, &inv.VaultID, in.IP, in.UA, map[string]any{"role_id": inv.RoleID.String(), "via": "invite"})
	s.recordAudit(ctx, domain.ActionInviteAccept, &in.UserID, &inv.VaultID, in.IP, in.UA, map[string]any{"signup": false})
	s.feedJoined(inv.VaultID, in.UserID)
	return nil
}

func (s *Service) Revoke(ctx context.Context, vaultID uuid.UUID, token string, actorID uuid.UUID, ip, ua string) error {
	if vaultID == uuid.Nil || token == "" {
		return fmt.Errorf("%w: vault_id and token required", domain.ErrValidation)
	}
	inv, err := s.repo.Get(ctx, token)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(inv.VaultID[:], vaultID[:]) != 1 {
		return domain.ErrNotFound
	}
	if err := s.repo.Revoke(ctx, token, s.now().UTC()); err != nil {
		return err
	}
	s.recordAudit(ctx, domain.ActionInviteRevoke, &actorID, &vaultID, ip, ua, map[string]any{"role_id": inv.RoleID.String()})
	return nil
}

func (s *Service) List(ctx context.Context, vaultID uuid.UUID) ([]domain.Invite, error) {
	if vaultID == uuid.Nil {
		return nil, fmt.Errorf("%w: vault_id required", domain.ErrValidation)
	}
	return s.repo.ListForVault(ctx, vaultID)
}

func (s *Service) PublicURL(token string) string {
	if s.publicBaseURL == "" {
		return ""
	}
	return s.publicBaseURL + "/invite/" + token
}

func (s *Service) checkUsable(inv domain.Invite) error {
	if inv.RevokedAt != nil {
		return domain.ErrInviteRevoked
	}
	if !inv.ExpiresAt.After(s.now()) {
		return domain.ErrInviteExpired
	}
	if inv.UseCount >= inv.MaxUses {
		return domain.ErrInviteExhausted
	}
	return nil
}

func (s *Service) validateSignup(in AcceptSignupInput) error {
	if in.Token == "" {
		return fmt.Errorf("%w: token required", domain.ErrValidation)
	}
	if err := validateUsername(in.Username); err != nil {
		return err
	}
	if len(in.Password) < MinPasswordLen {
		return fmt.Errorf("%w: password too short", domain.ErrValidation)
	}
	if in.Consent.TosVersion == "" || in.Consent.PrivacyVersion == "" {
		return domain.ErrConsentRequired
	}
	return nil
}

func validateUsername(u string) error {
	u = strings.TrimSpace(u)
	if len(u) < UsernameMinLen || len(u) > UsernameMaxLen {
		return fmt.Errorf("%w: username length out of range", domain.ErrValidation)
	}
	for _, r := range u {
		switch {
		case unicode.IsLower(r), unicode.IsDigit(r):
		case r == '.' || r == '_' || r == '-':
		default:
			return fmt.Errorf("%w: username invalid character %q", domain.ErrValidation, r)
		}
	}
	return nil
}

func (s *Service) recordAudit(ctx context.Context, action string, userID, vaultID *uuid.UUID, ip, ua string, payload map[string]any) {
	body, err := json.Marshal(payload)
	if err != nil {
		body = []byte(`{}`)
	}
	entry := domain.AuditEntry{
		UserID:    userID,
		VaultID:   vaultID,
		Action:    action,
		Payload:   body,
		IP:        nilIfEmpty(ip),
		UserAgent: nilIfEmpty(ua),
		CreatedAt: s.now().UTC(),
	}
	_ = s.audit.Record(ctx, entry)
}

func nilIfEmpty(s string) *string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	return &s
}

func coalesce(t, fallback time.Time) time.Time {
	if t.IsZero() {
		return fallback
	}
	return t
}

// ---- Handlers --------------------------------------------------------------

const userIDKey = "auth.user"

type Handlers struct {
	svc *Service
	// optional binds the caller's session on the public accept route
	// (auth.Optional): an existing account accepting with its token.
	optional fiber.Handler
}

// WithOptionalAuth binds a present session on the public accept route.
// Without it the route never sees the caller and an existing account's
// accept answers 401.
func (h *Handlers) WithOptionalAuth(mw fiber.Handler) *Handlers {
	h.optional = mw
	return h
}

func NewHandlers(svc *Service) *Handlers { return &Handlers{svc: svc} }

// RegisterPublic wires the unauthenticated invite routes. It MUST be called
// before the authenticated /api group is created: Fiber implements group
// middleware as a prefix-scoped app.Use, so a route registered after
// app.Group("/api", auth.Required(...)) would still demand a session.
func (h *Handlers) RegisterPublic(r fiber.Router) {
	r.Get("/api/invites/:token", h.info)
	if h.optional != nil {
		r.Post("/api/invites/:token/accept", h.optional, h.accept)
	} else {
		r.Post("/api/invites/:token/accept", h.accept)
	}
}

// RegisterAuthed wires the vault-scoped invite routes on the authed group.
func (h *Handlers) RegisterAuthed(authedGroup fiber.Router, resolver capguard.Resolver) {
	authedGroup.Post("/vaults/:vault/invites",
		capguard.RequireCapability(resolver, domain.CapMembersInvite),
		h.create,
	)
	authedGroup.Get("/vaults/:vault/invites",
		capguard.RequireCapability(resolver, domain.CapMembersInvite),
		h.list,
	)
	authedGroup.Delete("/vaults/:vault/invites/:token",
		capguard.RequireCapability(resolver, domain.CapMembersInvite),
		h.revoke,
	)
	authedGroup.Get("/users/me/invites", h.mine)
	authedGroup.Post("/users/me/invites/:token/decline", h.decline)
}

func (h *Handlers) mine(c *fiber.Ctx) error {
	uid, ok := capguard.UserIDFrom(c)
	if !ok || capguard.AgentFrom(c) != nil {
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "session_required"})
	}
	rows, err := h.svc.PendingFor(c.UserContext(), uid)
	if err != nil {
		return statusFromErr(c, err)
	}
	out := make([]fiber.Map, 0, len(rows))
	for _, r := range rows {
		out = append(out, fiber.Map{
			"token": r.Token, "vault_id": r.VaultID, "vault_name": r.VaultName, "vault_slug": r.VaultSlug,
			"role_id": r.RoleID, "role_name": r.RoleName, "inviter_user_id": r.InviterUserID,
			"inviter_username": r.InviterUsername, "expires_at": r.ExpiresAt, "created_at": r.CreatedAt,
		})
	}
	return c.JSON(fiber.Map{"invites": out})
}

func (h *Handlers) decline(c *fiber.Ctx) error {
	uid, ok := capguard.UserIDFrom(c)
	if !ok || capguard.AgentFrom(c) != nil {
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "session_required"})
	}
	if err := h.svc.Decline(c.UserContext(), uid, c.Params("token"), c.IP(), string(c.Request().Header.UserAgent())); err != nil {
		return statusFromErr(c, err)
	}
	return c.SendStatus(http.StatusNoContent)
}

type createReq struct {
	// User addresses the invite to an account by username (LUMI-26).
	User      string    `json:"user,omitempty"`
	RoleID    string    `json:"role_id"`
	MaxUses   int       `json:"max_uses"`
	ExpiresAt time.Time `json:"expires_at"`
	EmailHint string    `json:"email_hint,omitempty"`
}

type createResp struct {
	Token     string    `json:"token"`
	URL       string    `json:"url,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
	MaxUses   int       `json:"max_uses"`
	UseCount  int       `json:"use_count"`
}

func (h *Handlers) create(c *fiber.Ctx) error {
	vaultID, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	uid, _ := capguard.UserIDFrom(c)
	var req createReq
	if err := c.BodyParser(&req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	roleID, err := uuid.Parse(req.RoleID)
	if err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_role_id"})
	}
	if strings.TrimSpace(req.User) != "" {
		if err := h.svc.InviteUser(c.UserContext(), vaultID, uid, req.User, roleID, c.IP(), string(c.Request().Header.UserAgent())); err != nil {
			return statusFromErr(c, err)
		}
		return c.Status(http.StatusAccepted).JSON(fiber.Map{"status": "sent"})
	}
	inv, err := h.svc.Create(c.UserContext(), CreateInput{
		VaultID:   vaultID,
		RoleID:    roleID,
		InviterID: uid,
		MaxUses:   req.MaxUses,
		ExpiresAt: req.ExpiresAt,
		EmailHint: req.EmailHint,
		IP:        c.IP(),
		UA:        string(c.Request().Header.UserAgent()),
	})
	if err != nil {
		return statusFromErr(c, err)
	}
	return c.Status(http.StatusCreated).JSON(createResp{
		Token:     inv.Token,
		URL:       h.svc.PublicURL(inv.Token),
		ExpiresAt: inv.ExpiresAt,
		MaxUses:   inv.MaxUses,
		UseCount:  inv.UseCount,
	})
}

func (h *Handlers) list(c *fiber.Ctx) error {
	vaultID, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	rows, err := h.svc.List(c.UserContext(), vaultID)
	if err != nil {
		return statusFromErr(c, err)
	}
	out := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		// An invite addressed to an account stays out of the list: its
		// presence would tell the inviter the username exists (LUMI-26).
		// The invitee accepts or declines it; it expires in 7 days.
		if r.InviteeUserID != nil {
			continue
		}
		out = append(out, map[string]any{
			"token":           r.Token,
			"vault_id":        r.VaultID.String(),
			"role_id":         r.RoleID.String(),
			"inviter_user_id": r.InviterUserID.String(),
			"email_hint":      r.EmailHint,
			"max_uses":        r.MaxUses,
			"use_count":       r.UseCount,
			"expires_at":      r.ExpiresAt,
			"created_at":      r.CreatedAt,
			"revoked_at":      r.RevokedAt,
		})
	}
	return c.JSON(fiber.Map{"invites": out})
}

func (h *Handlers) revoke(c *fiber.Ctx) error {
	vaultID, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	uid, _ := capguard.UserIDFrom(c)
	token := c.Params("token")
	if err := h.svc.Revoke(c.UserContext(), vaultID, token, uid, c.IP(), string(c.Request().Header.UserAgent())); err != nil {
		return statusFromErr(c, err)
	}
	return c.SendStatus(http.StatusNoContent)
}

func (h *Handlers) info(c *fiber.Ctx) error {
	token := c.Params("token")
	info, err := h.svc.Info(c.UserContext(), token)
	if err != nil {
		return statusFromErr(c, err)
	}
	return c.JSON(fiber.Map{
		"vault_id":        info.VaultID.String(),
		"vault_name":      info.VaultName,
		"vault_slug":      info.VaultSlug,
		"role_id":         info.RoleID.String(),
		"role_name":       info.RoleName,
		"inviter_user_id": info.InviterUserID.String(),
		"expires_at":      info.ExpiresAt,
		"max_uses":        info.MaxUses,
		"use_count":       info.UseCount,
		"email_hint":      info.EmailHint,
		"requires_signup": !hasAuthHeader(c),
	})
}

type acceptSignupReq struct {
	Username    string  `json:"username"`
	Password    string  `json:"password"`
	DisplayName string  `json:"display_name,omitempty"`
	Consent     consent `json:"consent"`
}

type consent struct {
	TosVersion     string    `json:"tos_version"`
	PrivacyVersion string    `json:"privacy_version"`
	AcceptedAt     time.Time `json:"accepted_at"`
}

func (h *Handlers) accept(c *fiber.Ctx) error {
	token := c.Params("token")
	if token == "" {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "missing_token"})
	}
	ip := c.IP()
	ua := string(c.Request().Header.UserAgent())

	if hasAuthHeader(c) {
		v := c.Locals(userIDKey)
		u, _ := v.(*domain.User)
		if u == nil {
			return c.Status(http.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
		}
		if err := h.svc.AcceptAsExistingUser(c.UserContext(), AcceptExistingInput{
			Token: token, UserID: u.ID, IP: ip, UA: ua,
		}); err != nil {
			return statusFromErr(c, err)
		}
		info, _ := h.svc.Info(c.UserContext(), token)
		return c.JSON(fiber.Map{"vault": fiber.Map{
			"id": info.VaultID.String(), "slug": info.VaultSlug, "name": info.VaultName,
		}})
	}

	var req acceptSignupReq
	if err := c.BodyParser(&req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	preview, _ := h.svc.Info(c.UserContext(), token)
	session, err := h.svc.AcceptWithSignup(c.UserContext(), AcceptSignupInput{
		Token:       token,
		Username:    req.Username,
		Password:    req.Password,
		DisplayName: req.DisplayName,
		Consent: ConsentInput{
			TosVersion:     req.Consent.TosVersion,
			PrivacyVersion: req.Consent.PrivacyVersion,
			AcceptedAt:     req.Consent.AcceptedAt,
		},
		IP: ip, UA: ua,
	})
	if err != nil {
		return statusFromErr(c, err)
	}
	out := fiber.Map{
		"token":      session.Token,
		"expires_at": session.ExpiresAt,
		"vault": fiber.Map{
			"id":   preview.VaultID.String(),
			"slug": preview.VaultSlug,
			"name": preview.VaultName,
		},
	}
	if session.Restricted != "" {
		out["restricted"] = session.Restricted
	}
	return c.Status(http.StatusCreated).JSON(out)
}

func hasAuthHeader(c *fiber.Ctx) bool {
	if v := strings.TrimSpace(c.Get("X-Lumi-Token")); v != "" {
		return true
	}
	if v := strings.TrimSpace(c.Get("Authorization")); v != "" {
		return true
	}
	return false
}

func statusFromErr(c *fiber.Ctx, err error) error {
	var coded *domain.CodedError
	if errors.As(err, &coded) {
		return c.Status(coded.Status).JSON(fiber.Map{"error": coded.Code})
	}
	switch {
	case errors.Is(err, domain.ErrInviteExpired),
		errors.Is(err, domain.ErrInviteRevoked),
		errors.Is(err, domain.ErrInviteExhausted):
		return c.Status(http.StatusGone).JSON(fiber.Map{"error": err.Error()})
	case errors.Is(err, domain.ErrConflict):
		return c.Status(http.StatusConflict).JSON(fiber.Map{"error": err.Error()})
	case errors.Is(err, domain.ErrConsentRequired):
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "consent_required"})
	case errors.Is(err, domain.ErrValidation):
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	case errors.Is(err, domain.ErrUnauthorized), errors.Is(err, domain.ErrTokenInvalid), errors.Is(err, domain.ErrTokenExpired):
		return c.Status(http.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	case errors.Is(err, domain.ErrForbidden), errors.Is(err, domain.ErrCapabilityMissing):
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	case errors.Is(err, domain.ErrNotFound):
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	default:
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
	}
}
