// Package agent implements the AI layer's server side (docs/SPEC-AI.md in
// the umbrella repo): `lpk_` agent tokens, the per-book ai_policy, the
// consent ledger, runs and taint, and human-only confirmations of
// destructive or tainted agent writes. The ops executor (internal/notes)
// consumes it through small interfaces.
package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
)

// Store is the persistence the service needs (pg.AgentStore).
type Store interface {
	CreateAgentToken(ctx context.Context, t domain.AgentToken, max int) error
	AgentTokenByHash(ctx context.Context, hash string) (domain.AgentToken, error)
	ListAgentTokens(ctx context.Context, userID uuid.UUID) ([]domain.AgentToken, error)
	RevokeAgentToken(ctx context.Context, userID, id uuid.UUID, now time.Time) error
	TouchAgentToken(ctx context.Context, id uuid.UUID, now time.Time) error

	UpsertAgentRun(ctx context.Context, tokenID uuid.UUID, runID string, now time.Time) (domain.AgentRun, error)
	TaintAgentRun(ctx context.Context, tokenID uuid.UUID, runID, reason string, now time.Time) error

	GetAIPolicy(ctx context.Context, vaultID uuid.UUID) (pg.AIPolicyRecord, error)
	SetAIPolicy(ctx context.Context, vaultID uuid.UUID, policy string, by uuid.UUID, now time.Time) error
	IsSharedBook(ctx context.Context, vaultID uuid.UUID) (bool, error)

	ListAIConsents(ctx context.Context, userID uuid.UUID) ([]domain.AIConsent, error)
	UpsertAIConsent(ctx context.Context, c domain.AIConsent) (domain.AIConsent, error)
	DeleteAIConsent(ctx context.Context, userID, id uuid.UUID) error
	EraseAIConsents(ctx context.Context, userID uuid.UUID) (int64, error)

	InsertAIConfirmation(ctx context.Context, c domain.AIConfirmation) error
	GetAIConfirmation(ctx context.Context, id string) (domain.AIConfirmation, error)
	ListPendingAIConfirmations(ctx context.Context, userID uuid.UUID, now time.Time) ([]domain.AIConfirmation, error)
	DecideAIConfirmation(ctx context.Context, userID uuid.UUID, id, status, client string, now time.Time) (domain.AIConfirmation, error)
	RedeemAIConfirmation(ctx context.Context, secretHash string, tokenID uuid.UUID, requestSHA string, now time.Time) (domain.AIConfirmation, bool, error)

	PurgeAgent(ctx context.Context, now time.Time) (int64, error)
}

// Recorder writes audit rows (names and ids only).
type Recorder interface {
	Record(ctx context.Context, e domain.AuditEntry) error
}

// Feed publishes AI events on the account feed (feed.Broker).
type Feed interface {
	AIConfirm(userID uuid.UUID, data any)
	VaultUpdated(vaultID uuid.UUID, fields ...string)
}

// Service is the AI layer.
type Service struct {
	store    Store
	roles    capguard.Resolver
	audit    Recorder
	feed     Feed
	isMirror func(ctx context.Context, vaultID uuid.UUID) bool
	books    func(ctx context.Context, userID uuid.UUID) ([]uuid.UUID, error)
	now      func() time.Time
	// noteFilter keeps the note ids a user can see (restricted folders).
	noteFilter func(ctx context.Context, userID, vaultID uuid.UUID, ids []string) []string
}

// SetBookLister wires "the books a user belongs to" (token introspection
// of an all-books token).
func (s *Service) SetBookLister(fn func(ctx context.Context, userID uuid.UUID) ([]uuid.UUID, error)) {
	s.books = fn
}

// NewService builds the service. audit, feed and isMirror may be nil.
func NewService(store Store, roles capguard.Resolver, audit Recorder, feed Feed, isMirror func(ctx context.Context, vaultID uuid.UUID) bool) *Service {
	return &Service{store: store, roles: roles, audit: audit, feed: feed, isMirror: isMirror, now: func() time.Time { return time.Now().UTC() }}
}

// SetClock replaces the clock (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// ---- helpers ----------------------------------------------------------------

func randomSecret(prefix string) (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("agent: random: %w", err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// HashSecret is the stored form of a token or confirm secret.
func HashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// newULID is a Crockford base32 ULID (48-bit ms time + 80 random bits).
func newULID(now time.Time) string {
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	var b [16]byte
	ms := uint64(now.UnixMilli())
	for i := 5; i >= 0; i-- {
		b[i] = byte(ms)
		ms >>= 8
	}
	_, _ = rand.Read(b[6:])
	out := make([]byte, 26)
	var acc uint64
	bits, idx := 0, 25
	for i := 15; i >= 0; i-- {
		acc |= uint64(b[i]) << bits
		bits += 8
		for bits >= 5 && idx >= 0 {
			out[idx] = alphabet[acc&31]
			acc >>= 5
			bits -= 5
			idx--
		}
	}
	for idx >= 0 {
		out[idx] = alphabet[acc&31]
		acc >>= 5
		idx--
	}
	return string(out)
}

func (s *Service) record(ctx context.Context, userID uuid.UUID, vaultID *uuid.UUID, action string, payload map[string]any) {
	if s.audit == nil {
		return
	}
	body, err := json.Marshal(payload)
	if err != nil {
		body = []byte(`{}`)
	}
	uid := userID
	_ = s.audit.Record(ctx, domain.AuditEntry{UserID: &uid, VaultID: vaultID, Action: action, Payload: body, CreatedAt: s.now()})
}

func denied(status int, code string, details map[string]any) *domain.AgentDenied {
	return &domain.AgentDenied{Status: status, Code: code, Details: details}
}

// ---- tokens -----------------------------------------------------------------

// MintInput is the body of POST /api/agent-tokens.
type MintInput struct {
	Name          string
	Runtime       string
	Provider      string
	AllBooks      bool
	Books         []uuid.UUID
	Scope         []string
	ExpiresInDays int
}

// Mint creates a token for userID and returns the secret (shown once).
func (s *Service) Mint(ctx context.Context, userID uuid.UUID, in MintInput) (string, domain.AgentToken, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || utf8.RuneCountInString(name) > 64 {
		return "", domain.AgentToken{}, fmt.Errorf("%w: name must be 1-64 characters", domain.ErrValidation)
	}
	if !domain.ValidAgentRuntime(in.Runtime) {
		return "", domain.AgentToken{}, fmt.Errorf("%w: runtime must be mcp, mac, tui or server", domain.ErrValidation)
	}
	provider := in.Provider
	if provider == "" && in.Runtime == domain.AgentRuntimeMCP {
		provider = domain.AIProviderAnthropic
	}
	if !domain.ValidAIProvider(provider) {
		return "", domain.AgentToken{}, fmt.Errorf("%w: provider must be anthropic, apple, ollama or other", domain.ErrValidation)
	}
	scope, err := domain.NormaliseAIScope(in.Scope)
	if err != nil {
		return "", domain.AgentToken{}, err
	}
	days := in.ExpiresInDays
	ttl := domain.AgentTokenDefaultTTL
	if days != 0 {
		if days < 1 || days > 365 {
			return "", domain.AgentToken{}, fmt.Errorf("%w: expires_in_days must be 1-365", domain.ErrValidation)
		}
		ttl = time.Duration(days) * 24 * time.Hour
	}
	books := []uuid.UUID{}
	if !in.AllBooks {
		if len(in.Books) == 0 || len(in.Books) > 200 {
			return "", domain.AgentToken{}, fmt.Errorf("%w: books must be \"*\" or 1-200 book ids", domain.ErrValidation)
		}
		seen := map[uuid.UUID]bool{}
		for _, b := range in.Books {
			if seen[b] {
				continue
			}
			seen[b] = true
			if _, err := s.roles.RoleForUser(ctx, b, userID); err != nil {
				if errors.Is(err, domain.ErrNotFound) {
					return "", domain.AgentToken{}, fmt.Errorf("%w: not a member of book %s", domain.ErrValidation, b)
				}
				return "", domain.AgentToken{}, err
			}
			books = append(books, b)
		}
	}
	secret, err := randomSecret(domain.AgentTokenPrefix)
	if err != nil {
		return "", domain.AgentToken{}, err
	}
	now := s.now()
	t := domain.AgentToken{
		ID: uuid.New(), UserID: userID, TokenHash: HashSecret(secret), Prefix: secret[len(domain.AgentTokenPrefix) : len(domain.AgentTokenPrefix)+8],
		Name: name, Runtime: in.Runtime, Provider: provider, AllBooks: in.AllBooks, Books: books, Scope: scope,
		CreatedAt: now, ExpiresAt: now.Add(ttl),
	}
	if err := s.store.CreateAgentToken(ctx, t, domain.AgentTokensPerUser); err != nil {
		return "", domain.AgentToken{}, err
	}
	s.record(ctx, userID, nil, domain.ActionAgentTokenCreate, map[string]any{
		"token_id": t.ID, "runtime": t.Runtime, "provider": t.Provider, "scope": t.Scope, "all_books": t.AllBooks, "books": t.Books,
	})
	return secret, t, nil
}

// List returns the user's tokens.
func (s *Service) List(ctx context.Context, userID uuid.UUID) ([]domain.AgentToken, error) {
	return s.store.ListAgentTokens(ctx, userID)
}

// Revoke revokes one of the user's tokens.
func (s *Service) Revoke(ctx context.Context, userID, id uuid.UUID) error {
	if err := s.store.RevokeAgentToken(ctx, userID, id, s.now()); err != nil {
		return err
	}
	s.record(ctx, userID, nil, domain.ActionAgentTokenRevoke, map[string]any{"token_id": id})
	return nil
}

// Authenticate resolves a raw `lpk_` token. Unknown or revoked →
// ErrTokenInvalid; expired → ErrTokenExpired.
func (s *Service) Authenticate(ctx context.Context, raw string) (domain.AgentToken, error) {
	if !strings.HasPrefix(raw, domain.AgentTokenPrefix) || len(raw) != len(domain.AgentTokenPrefix)+43 {
		return domain.AgentToken{}, domain.ErrTokenInvalid
	}
	t, err := s.store.AgentTokenByHash(ctx, HashSecret(raw))
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return domain.AgentToken{}, domain.ErrTokenInvalid
		}
		return domain.AgentToken{}, err
	}
	now := s.now()
	if t.RevokedAt != nil {
		return domain.AgentToken{}, domain.ErrTokenInvalid
	}
	if !now.Before(t.ExpiresAt) {
		return domain.AgentToken{}, domain.ErrTokenExpired
	}
	_ = s.store.TouchAgentToken(ctx, t.ID, now)
	return t, nil
}

// ---- runs and taint -----------------------------------------------------------

// BeginRun records the run and returns whether it is tainted. external
// adds the harness-declared taint (Lumi-Agent-Taint: external).
func (s *Service) BeginRun(ctx context.Context, t domain.AgentToken, runID string, external bool) (bool, error) {
	now := s.now()
	r, err := s.store.UpsertAgentRun(ctx, t.ID, runID, now)
	if err != nil {
		return false, err
	}
	tainted := r.TaintedAt != nil
	if external && !tainted {
		if err := s.store.TaintAgentRun(ctx, t.ID, runID, domain.TaintExternal, now); err != nil {
			return false, err
		}
		tainted = true
	}
	return tainted, nil
}

// TaintSharedRead marks the run tainted after it read a shared book.
func (s *Service) TaintSharedRead(ctx context.Context, a *domain.AgentContext) {
	if a == nil || a.RunID == "" || a.Tainted {
		return
	}
	if err := s.store.TaintAgentRun(ctx, a.Token.ID, a.RunID, domain.TaintSharedRead, s.now()); err == nil {
		a.Tainted = true
	}
}

// ---- book gate ----------------------------------------------------------------

// PolicyView is a book's AI policy as clients see it.
type PolicyView struct {
	Policy        *string    `json:"policy"`
	Effective     string     `json:"effective"`
	Shared        bool       `json:"shared"`
	SetBy         *uuid.UUID `json:"set_by,omitempty"`
	SetByUsername string     `json:"set_by_username,omitempty"`
	SetAt         *time.Time `json:"set_at,omitempty"`
}

// Policy returns the book's policy view.
func (s *Service) Policy(ctx context.Context, vaultID uuid.UUID) (PolicyView, error) {
	rec, err := s.store.GetAIPolicy(ctx, vaultID)
	if err != nil {
		return PolicyView{}, err
	}
	shared, err := s.shared(ctx, vaultID)
	if err != nil {
		return PolicyView{}, err
	}
	v := PolicyView{Effective: domain.EffectiveAIPolicy(rec.Policy, shared), Shared: shared, SetBy: rec.SetBy, SetByUsername: rec.SetByUsername, SetAt: rec.SetAt}
	if rec.Policy != "" {
		p := rec.Policy
		v.Policy = &p
	}
	return v, nil
}

// SetPolicy stores the book's policy ("" = back to the default). The
// caller checked vault.manage and that the request is a session.
func (s *Service) SetPolicy(ctx context.Context, vaultID, by uuid.UUID, policy string) (PolicyView, error) {
	if policy != "" && !domain.ValidAIPolicy(policy) {
		return PolicyView{}, fmt.Errorf("%w: policy must be off, read, allowed or null", domain.ErrValidation)
	}
	if err := s.store.SetAIPolicy(ctx, vaultID, policy, by, s.now()); err != nil {
		return PolicyView{}, err
	}
	vid := vaultID
	s.record(ctx, by, &vid, domain.ActionAIPolicySet, map[string]any{"policy": policy})
	if s.feed != nil {
		s.feed.VaultUpdated(vaultID, "ai_policy")
	}
	return s.Policy(ctx, vaultID)
}

func (s *Service) shared(ctx context.Context, vaultID uuid.UUID) (bool, error) {
	if s.isMirror != nil && s.isMirror(ctx, vaultID) {
		return true, nil
	}
	return s.store.IsSharedBook(ctx, vaultID)
}

// GateVault resolves the agent's ceiling on one book: book scope, the
// book's effective policy and the user's consent (SPEC-AI §3–§5). It
// returns a copy of a scoped to the vault, or the refusal.
func (s *Service) GateVault(ctx context.Context, a *domain.AgentContext, vaultID uuid.UUID) (*domain.AgentContext, *domain.AgentDenied) {
	if a == nil {
		return nil, denied(http.StatusForbidden, "agent_forbidden", nil)
	}
	if !a.Token.CoversBook(vaultID) {
		return nil, denied(http.StatusForbidden, "agent_forbidden", map[string]any{"reason": "book_out_of_scope"})
	}
	rec, err := s.store.GetAIPolicy(ctx, vaultID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, denied(http.StatusForbidden, "capability_missing", nil)
		}
		return nil, denied(http.StatusInternalServerError, "internal", nil)
	}
	shared, err := s.shared(ctx, vaultID)
	if err != nil {
		return nil, denied(http.StatusInternalServerError, "internal", nil)
	}
	policy := domain.EffectiveAIPolicy(rec.Policy, shared)
	if policy == domain.AIPolicyOff {
		return nil, denied(http.StatusForbidden, "ai_policy_off", map[string]any{"vault_id": vaultID, "shared": shared})
	}
	rows, err := s.store.ListAIConsents(ctx, a.Token.UserID)
	if err != nil {
		return nil, denied(http.StatusInternalServerError, "internal", nil)
	}
	switch domain.DecideAIConsent(rows, a.Token.Provider, vaultID, s.now()) {
	case domain.ConsentDenied:
		return nil, denied(http.StatusForbidden, "ai_consent_denied", map[string]any{"provider": a.Token.Provider, "vault_id": vaultID})
	case domain.ConsentRequired:
		return nil, denied(http.StatusForbidden, "ai_consent_required", map[string]any{"provider": a.Token.Provider, "vault_id": vaultID})
	}
	out := *a
	out.VaultID = vaultID
	out.Policy = policy
	out.Shared = shared
	out.Ceiling = domain.AgentCeiling(a.Token.Scope, policy)
	return &out, nil
}

// ---- consents -------------------------------------------------------------------

// ListConsents returns the user's ledger.
func (s *Service) ListConsents(ctx context.Context, userID uuid.UUID) ([]domain.AIConsent, error) {
	return s.store.ListAIConsents(ctx, userID)
}

// SetConsent records a decision. vaultID nil = all the user's books; a
// book must be one the user belongs to.
func (s *Service) SetConsent(ctx context.Context, userID uuid.UUID, provider string, vaultID *uuid.UUID, scope string) (domain.AIConsent, error) {
	if !domain.ValidAIProvider(provider) {
		return domain.AIConsent{}, fmt.Errorf("%w: unknown provider", domain.ErrValidation)
	}
	if scope != domain.AIConsentAlways && scope != domain.AIConsentOnce && scope != domain.AIConsentNever {
		return domain.AIConsent{}, fmt.Errorf("%w: scope must be always, once or never", domain.ErrValidation)
	}
	if vaultID != nil {
		if _, err := s.roles.RoleForUser(ctx, *vaultID, userID); err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return domain.AIConsent{}, fmt.Errorf("%w: not a member of this book", domain.ErrValidation)
			}
			return domain.AIConsent{}, err
		}
	}
	now := s.now()
	c := domain.AIConsent{ID: uuid.New(), UserID: userID, Provider: provider, VaultID: vaultID, Scope: scope, CreatedAt: now, UpdatedAt: now}
	if scope == domain.AIConsentOnce {
		exp := now.Add(domain.AIConsentOnceTTL)
		c.ExpiresAt = &exp
	}
	out, err := s.store.UpsertAIConsent(ctx, c)
	if err != nil {
		return domain.AIConsent{}, err
	}
	s.record(ctx, userID, vaultID, domain.ActionAIConsentSet, map[string]any{"provider": provider, "scope": scope, "consent_id": out.ID})
	return out, nil
}

// DeleteConsent deletes one row of the user's ledger.
func (s *Service) DeleteConsent(ctx context.Context, userID, id uuid.UUID) error {
	if err := s.store.DeleteAIConsent(ctx, userID, id); err != nil {
		return err
	}
	s.record(ctx, userID, nil, domain.ActionAIConsentDelete, map[string]any{"consent_id": id})
	return nil
}

// EraseConsents deletes the user's whole ledger (LGPD).
func (s *Service) EraseConsents(ctx context.Context, userID uuid.UUID) (int64, error) {
	n, err := s.store.EraseAIConsents(ctx, userID)
	if err != nil {
		return 0, err
	}
	s.record(ctx, userID, nil, domain.ActionAIConsentErase, map[string]any{"count": n})
	return n, nil
}

// TokenView is a token as listed (never the secret or its hash).
type TokenView struct {
	ID         uuid.UUID  `json:"id"`
	Prefix     string     `json:"prefix"`
	Name       string     `json:"name"`
	Runtime    string     `json:"runtime"`
	Provider   string     `json:"provider"`
	Books      any        `json:"books"`
	Scope      []string   `json:"scope"`
	Origin     string     `json:"origin"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	Active     bool       `json:"active"`
}

// ViewOf renders a token for the API.
func (s *Service) ViewOf(t domain.AgentToken) TokenView {
	v := TokenView{ID: t.ID, Prefix: domain.AgentTokenPrefix + t.Prefix, Name: t.Name, Runtime: t.Runtime, Provider: t.Provider,
		Scope: t.Scope, Origin: t.Origin(), CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt, LastUsedAt: t.LastUsedAt,
		RevokedAt: t.RevokedAt, Active: t.Active(s.now())}
	if t.AllBooks {
		v.Books = "*"
	} else {
		v.Books = t.Books
	}
	return v
}

// ExportAI is the user's AI data for the account export and the consent
// export: the consent ledger and token metadata (never secrets).
func (s *Service) ExportAI(ctx context.Context, userID uuid.UUID) (map[string]any, error) {
	consents, err := s.store.ListAIConsents(ctx, userID)
	if err != nil {
		return nil, err
	}
	tokens, err := s.store.ListAgentTokens(ctx, userID)
	if err != nil {
		return nil, err
	}
	views := make([]TokenView, 0, len(tokens))
	for _, t := range tokens {
		views = append(views, s.ViewOf(t))
	}
	return map[string]any{"generated_at": s.now(), "ai_consents": consents, "agent_tokens": views}, nil
}

// Purge applies the retention (SPEC-AI §10).
func (s *Service) Purge(ctx context.Context) (int64, error) { return s.store.PurgeAgent(ctx, s.now()) }
