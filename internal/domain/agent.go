package domain

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

// AI agent layer (docs/SPEC-AI.md, umbrella repo). An agent acts as the
// user who minted its `lpk_` token, through the ops executor, with
// effective capabilities = role ∩ token scope ∩ book ai_policy ceiling,
// minus a hard floor no scope can lift.

// AgentTokenPrefix marks an agent token on the wire.
const AgentTokenPrefix = "lpk_"

// Agent runtimes (token field; origin ai:<runtime>).
const (
	AgentRuntimeMCP    = "mcp"
	AgentRuntimeMac    = "mac"
	AgentRuntimeTUI    = "tui"
	AgentRuntimeServer = "server"
)

// AI providers (token field; key of the consent ledger).
const (
	AIProviderAnthropic = "anthropic"
	AIProviderApple     = "apple"
	AIProviderOllama    = "ollama"
	AIProviderOther     = "other"
)

// AI capability set (token scope, SPEC-AI §3.1).
const (
	AIScopeRead        = "read"
	AIScopeWrite       = "write"
	AIScopeDestructive = "destructive"
)

// Book AI policies (vaults.ai_policy, SPEC-AI §4.1). "" = unset.
const (
	AIPolicyOff     = "off"
	AIPolicyRead    = "read"
	AIPolicyAllowed = "allowed"
)

// Consent scopes (ai_consents.scope, SPEC-AI §5).
const (
	AIConsentAlways = "always"
	AIConsentOnce   = "once"
	AIConsentNever  = "never"
)

// Limits and lifetimes.
const (
	AgentTokenDefaultTTL   = 90 * 24 * time.Hour
	AgentTokenMaxTTL       = 365 * 24 * time.Hour
	AgentTokensPerUser     = 20
	AgentRunTTL            = 24 * time.Hour
	AIConfirmationTTL      = 120 * time.Second
	AIConfirmationRetain   = 7 * 24 * time.Hour
	AIConsentOnceTTL       = time.Hour
	AgentWritesPerMinute   = 60
	AgentTokenRetainRevoke = 30 * 24 * time.Hour
)

// Audit actions (names and ids only).
const (
	ActionAgentTokenCreate = "agent_token.create"
	ActionAgentTokenRevoke = "agent_token.revoke"
	ActionAIPolicySet      = "ai_policy.set"
	ActionAIConsentSet     = "ai_consent.set"
	ActionAIConsentDelete  = "ai_consent.delete"
	ActionAIConsentErase   = "ai_consent.erase"
	ActionAIConfirmRequest = "ai.confirm.request"
	ActionAIConfirmApprove = "ai.confirm.approve"
	ActionAIConfirmDeny    = "ai.confirm.deny"
)

// AgentToken is one `lpk_` token (agent_tokens, migration 0014). The
// secret is never stored; TokenHash is its sha256 hex.
type AgentToken struct {
	ID         uuid.UUID
	UserID     uuid.UUID
	TokenHash  string
	Prefix     string
	Name       string
	Runtime    string
	Provider   string
	AllBooks   bool
	Books      []uuid.UUID
	Scope      []string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
}

// Active reports whether the token may be used at now.
func (t AgentToken) Active(now time.Time) bool {
	return t.RevokedAt == nil && now.Before(t.ExpiresAt)
}

// CoversBook reports whether vaultID is in the token's book scope.
func (t AgentToken) CoversBook(vaultID uuid.UUID) bool {
	return t.AllBooks || slices.Contains(t.Books, vaultID)
}

// Origin is the executor origin of the token's writes (SPEC-OPS §10.5).
func (t AgentToken) Origin() string { return "ai:" + t.Runtime }

// ValidAgentRuntime reports whether r is a known runtime.
func ValidAgentRuntime(r string) bool {
	switch r {
	case AgentRuntimeMCP, AgentRuntimeMac, AgentRuntimeTUI, AgentRuntimeServer:
		return true
	}
	return false
}

// ValidAIProvider reports whether p is a known provider.
func ValidAIProvider(p string) bool {
	switch p {
	case AIProviderAnthropic, AIProviderApple, AIProviderOllama, AIProviderOther:
		return true
	}
	return false
}

// NormaliseAIScope validates and closes a token scope: write implies
// read, destructive implies write. Returns it sorted read, write,
// destructive.
func NormaliseAIScope(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("%w: scope needs at least one of read, write, destructive", ErrValidation)
	}
	var r, w, d bool
	for _, s := range in {
		switch strings.TrimSpace(s) {
		case AIScopeRead:
			r = true
		case AIScopeWrite:
			r, w = true, true
		case AIScopeDestructive:
			r, w, d = true, true, true
		default:
			return nil, fmt.Errorf("%w: unknown scope %q", ErrValidation, s)
		}
	}
	out := []string{}
	if r {
		out = append(out, AIScopeRead)
	}
	if w {
		out = append(out, AIScopeWrite)
	}
	if d {
		out = append(out, AIScopeDestructive)
	}
	return out, nil
}

// aiUniverse is every vault capability an agent may ever hold. Anything
// outside it is the hard floor (members, roles, invites, vault.*, audit,
// admin): no scope, role or policy lifts it.
var aiUniverse = CapabilitySet{CapNoteRead, CapNoteCreate, CapNoteEdit, CapNoteDelete, CapNoteMove, CapNoteComment}

// InAgentHardFloor reports whether cap is forbidden to every agent token.
func InAgentHardFloor(cap Capability) bool {
	for _, c := range aiUniverse {
		if c == cap {
			return false
		}
	}
	return true
}

// AICeiling is what an agent may do on one book before the role: the
// vault capabilities plus the right to run destructive ops.
type AICeiling struct {
	Caps        CapabilitySet
	Destructive bool
}

// Has reports whether the ceiling grants cap (never a hard-floor cap).
func (c AICeiling) Has(cap Capability) bool {
	return !InAgentHardFloor(cap) && slices.Contains(c.Caps, cap)
}

// scopeCeiling maps a token scope to capabilities (SPEC-AI §3.1).
func scopeCeiling(scope []string) AICeiling {
	var out AICeiling
	for _, s := range scope {
		switch s {
		case AIScopeRead:
			out.Caps = append(out.Caps, CapNoteRead)
		case AIScopeWrite:
			out.Caps = append(out.Caps, CapNoteCreate, CapNoteEdit, CapNoteComment)
		case AIScopeDestructive:
			out.Caps = append(out.Caps, CapNoteDelete, CapNoteMove)
			out.Destructive = true
		}
	}
	return out
}

// policyCeiling maps an effective book policy to capabilities (§4.1).
func policyCeiling(policy string) AICeiling {
	switch policy {
	case AIPolicyRead:
		return AICeiling{Caps: CapabilitySet{CapNoteRead}}
	case AIPolicyAllowed:
		return AICeiling{Caps: append(CapabilitySet(nil), aiUniverse...), Destructive: true}
	}
	return AICeiling{}
}

// AgentCeiling is token scope ∩ book policy ceiling. The role is
// intersected at the check (capguard, executor).
func AgentCeiling(scope []string, effectivePolicy string) AICeiling {
	a, b := scopeCeiling(scope), policyCeiling(effectivePolicy)
	out := AICeiling{Destructive: a.Destructive && b.Destructive}
	for _, c := range a.Caps {
		if slices.Contains(b.Caps, c) && !InAgentHardFloor(c) {
			out.Caps = append(out.Caps, c)
		}
	}
	return out
}

// AgentAllows is the full check: role ∩ ceiling − hard floor.
func AgentAllows(role CapabilitySet, ceiling AICeiling, cap Capability) bool {
	return role.Has(cap) && ceiling.Has(cap)
}

// EffectiveAIPolicy resolves a book's stored policy ("" = unset): unset is
// allowed on a personal book and off on a shared one (Q13a).
func EffectiveAIPolicy(stored string, shared bool) string {
	switch stored {
	case AIPolicyOff, AIPolicyRead, AIPolicyAllowed:
		return stored
	}
	if shared {
		return AIPolicyOff
	}
	return AIPolicyAllowed
}

// ValidAIPolicy reports whether p is a policy a book admin may set.
func ValidAIPolicy(p string) bool {
	return p == AIPolicyOff || p == AIPolicyRead || p == AIPolicyAllowed
}

// AIConsent is one ledger row (ai_consents, migration 0015). VaultID nil
// means all the user's books.
type AIConsent struct {
	ID        uuid.UUID  `json:"id"`
	UserID    uuid.UUID  `json:"-"`
	Provider  string     `json:"provider"`
	VaultID   *uuid.UUID `json:"vault_id"`
	Scope     string     `json:"scope"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// Consent decisions.
const (
	ConsentAllowed  = "allowed"
	ConsentDenied   = "denied"
	ConsentRequired = "required"
)

// DecideAIConsent applies the ledger to (provider, vault): the book row
// wins over the all-books row; never denies; always or an unexpired once
// allows; an expired once counts as absent; nothing → consent required.
func DecideAIConsent(rows []AIConsent, provider string, vaultID uuid.UUID, now time.Time) string {
	var book, all *AIConsent
	for i := range rows {
		r := &rows[i]
		if r.Provider != provider {
			continue
		}
		if r.VaultID == nil {
			all = r
		} else if *r.VaultID == vaultID {
			book = r
		}
	}
	for _, r := range []*AIConsent{book, all} {
		if r == nil {
			continue
		}
		switch r.Scope {
		case AIConsentNever:
			return ConsentDenied
		case AIConsentAlways:
			return ConsentAllowed
		case AIConsentOnce:
			if r.ExpiresAt != nil && now.Before(*r.ExpiresAt) {
				return ConsentAllowed
			}
			// An expired once is as if absent (the purge deletes it).
		}
	}
	return ConsentRequired
}

// AgentRun is one (token, run id) with its taint (agent_runs).
type AgentRun struct {
	TokenID     uuid.UUID
	RunID       string
	CreatedAt   time.Time
	LastSeenAt  time.Time
	TaintedAt   *time.Time
	TaintReason string
}

// Taint reasons.
const (
	TaintSharedRead = "shared_read"
	TaintExternal   = "external"
)

// ValidRunID reports whether id is a valid Lumi-Agent-Run value.
func ValidRunID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// Confirmation statuses (ai_confirmations.status plus derived ones).
const (
	ConfirmPending  = "pending"
	ConfirmApproved = "approved"
	ConfirmDenied   = "denied"
	ConfirmExpired  = "expired"
	ConfirmUsed     = "used"
)

// Confirmation reasons.
const (
	ConfirmReasonDestructive = "destructive"
	ConfirmReasonTainted     = "tainted"
	// ConfirmReasonBulk: the run's writes reach more than 20 distinct notes
	// cumulatively (projects v2 bulk edits, SPEC-PROJECTS-V2 §7).
	ConfirmReasonBulk = "bulk"
)

// AIConfirmation is one confirmation of an agent write (ai_confirmations).
type AIConfirmation struct {
	ID              string
	SecretHash      string
	TokenID         uuid.UUID
	UserID          uuid.UUID
	VaultID         uuid.UUID
	RunID           string
	RequestSHA256   string
	Reasons         []string
	Summary         json.RawMessage
	Status          string
	CreatedAt       time.Time
	ExpiresAt       time.Time
	DecidedAt       *time.Time
	DecidedByClient string
	UsedAt          *time.Time
}

// StatusAt is the status a caller sees at now (expired and used are
// derived).
func (c AIConfirmation) StatusAt(now time.Time) string {
	switch {
	case c.UsedAt != nil:
		return ConfirmUsed
	case c.Status == ConfirmDenied:
		return ConfirmDenied
	case !now.Before(c.ExpiresAt):
		return ConfirmExpired
	}
	return c.Status
}

// AgentContext is an authenticated agent request: the token, its run,
// and (for a book route) the book's ceiling. Set by the auth middleware
// in capguard locals; nil for sessions.
type AgentContext struct {
	Token   AgentToken
	RunID   string
	Tainted bool
	// Book-scoped part, set when the request names a vault.
	VaultID uuid.UUID
	Policy  string // effective ai_policy
	Shared  bool
	Ceiling AICeiling
}

// AgentDenied is a refusal of an agent request with a stable code.
type AgentDenied struct {
	Status  int
	Code    string
	Details map[string]any
}

func (e *AgentDenied) Error() string { return "agent denied: " + e.Code }
