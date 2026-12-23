package sso

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Config is identity_providers.config (docs/SPEC-ENTERPRISE.md §9.1).
type Config struct {
	Vendor              string   `json:"vendor,omitempty"`
	AllowedEmailDomains []string `json:"allowed_email_domains,omitempty"`
	EmailLinking        bool     `json:"email_linking,omitempty"`
	JIT                 bool     `json:"jit,omitempty"`
	JITUnrestricted     bool     `json:"jit_unrestricted,omitempty"`
	AllowAdminLogin     bool     `json:"allow_admin_login,omitempty"`
	DefaultOrgRole      string   `json:"default_org_role,omitempty"`
	GroupsClaim         string   `json:"groups_claim,omitempty"`
	AllowedTenants      []string `json:"allowed_tenants,omitempty"`
	HostedDomain        string   `json:"hosted_domain,omitempty"`
	AllowedOrgs         []string `json:"allowed_orgs,omitempty"`
	TrustIdPMFA         *bool    `json:"trust_idp_mfa,omitempty"`
	UsernameClaim       string   `json:"username_claim,omitempty"`
	// ExchangeAudiences are the aud values that mean this server in the
	// provider's access tokens (§9.12.2); StableSubject is sub or
	// entra_oid (forced for vendor entra, §9.12.4).
	ExchangeAudiences []string `json:"exchange_audiences,omitempty"`
	StableSubject     string   `json:"stable_subject,omitempty"`
}

// ProviderRow is one identity_providers row.
type ProviderRow struct {
	ID           uuid.UUID
	Slug         string
	DisplayName  string
	Kind         string // oidc | github
	Issuer       string
	DiscoveryURL string
	ClientID     string
	SecretEnc    []byte
	SecretKeyID  string
	Scopes       []string
	Config       Config
	Enabled      bool
	CreatedBy    *uuid.UUID
	CreatedAt    time.Time
	UpdatedAt    time.Time
	// Who gets an account (access.go). Without Rules, jit decides.
	AccessRequests bool
	RulesUnmatched string // ask | block
	Rules          []DomainRule
}

// rules is the provider as the reference rules read it.
func (p ProviderRow) rules() Provider {
	return Provider{
		Slug: p.Slug, Kind: p.Kind, Vendor: p.Config.Vendor, Issuer: p.Issuer, ClientID: p.ClientID,
		AllowedTenants: p.Config.AllowedTenants, HostedDomain: p.Config.HostedDomain,
		EmailLinking: p.Config.EmailLinking, AllowedEmailDomains: p.Config.AllowedEmailDomains,
		AllowedOrgs: p.Config.AllowedOrgs, JIT: p.Config.JIT, JITUnrestricted: p.Config.JITUnrestricted,
	}
}

// exchangeRules is the provider as the exchange reference reads it.
func (p ProviderRow) exchangeRules() ExchangeProvider {
	trust := p.Config.TrustIdPMFA != nil && *p.Config.TrustIdPMFA && p.Kind == "oidc"
	return ExchangeProvider{Provider: p.rules(), ExchangeAudiences: p.Config.ExchangeAudiences,
		StableSubject: p.Config.StableSubject, TrustIdPMFA: trust, Disabled: !p.Enabled}
}

func (p ProviderRow) groupsClaim() string {
	if p.Config.GroupsClaim == "" {
		return "groups"
	}
	return p.Config.GroupsClaim
}

// State is one sso_states row.
type State struct {
	StateHash          string
	ProviderID         uuid.UUID
	Audience           string
	Nonce              string
	PKCEVerifierEnc    []byte
	BrowserBindingHash string
	ReturnTo           string
	Client             string
	ClientChallenge    string
	LinkUserID         *uuid.UUID
	// LinkSessionRef is the SessionRef of the session that asked for the
	// link; only that session can complete it (§10.2).
	LinkSessionRef string
	CreatedAt      time.Time
	ExpiresAt      time.Time
	UsedAt         *time.Time
}

// IdentityRow is one external_identities row.
type IdentityRow struct {
	ID          uuid.UUID
	UserID      uuid.UUID
	ProviderID  uuid.UUID
	Issuer      string
	Subject     string
	LinkedAt    time.Time
	ConfirmedAt *time.Time
	LastLoginAt *time.Time
	// StableSubject is the provider's stable subject (§9.12.4,
	// "entra:<tid>:<oid>"), "" until an interactive login records it.
	StableSubject string
	// AdmittedDomain is set on an identity let in by an administrator or
	// by a rule: the domain proven then, "" for none.
	AdmittedDomain *string
}

// admits reports whether r may sign in although allowed_email_domains,
// which jit relies on, does not name its domain (§9.6): an administrator
// or a rule let it in, and its domain is still the one they saw.
func (r IdentityRow) admits(proven string) bool {
	return r.ConfirmedAt != nil && r.AdmittedDomain != nil && (*r.AdmittedDomain == "" || *r.AdmittedDomain == proven)
}

// LinkTicket is one sso_link_tickets row.
type LinkTicket struct {
	TicketHash      string
	ProviderID      uuid.UUID
	Issuer          string
	Subject         string
	UserID          uuid.UUID
	Client          string
	ClientChallenge string
	ExpiresAt       time.Time
}

// PendingLink is one sso_pending_links row (§10.2).
type PendingLink struct {
	CodeHash        string
	ProviderID      uuid.UUID
	Issuer          string
	Subject         string
	UserID          uuid.UUID
	SessionRef      string
	ClientChallenge string
	ExpiresAt       time.Time
}

// MappingRow is one group_mappings row.
type MappingRow struct {
	ID         uuid.UUID
	ProviderID uuid.UUID
	Claim      string
	Value      string
	GroupID    uuid.UUID
	CreatedAt  time.Time
}

// UserInfo is what resolution reads about an account.
type UserInfo struct {
	ID          uuid.UUID
	Username    string
	Email       string
	Disabled    bool
	ServerAdmin bool
}

// NewUser is a just-in-time account (§10.3).
type NewUser struct {
	Username     string
	PasswordHash string // random, unusable
	DisplayName  string
	Email        string // verified email or ""
	OrgRole      string // member | guest | "" (org default)
	// Groups are joined as a plain member.
	Groups []uuid.UUID
	// ProviderUpdatedAt is the provider as CreateJITUser's caller read it.
	ProviderUpdatedAt time.Time
}

// Store is the persistence of single sign-on (*pg.SSOStore).
type Store interface {
	ListProviders(ctx context.Context) ([]ProviderRow, error)
	GetProvider(ctx context.Context, id uuid.UUID) (ProviderRow, error)
	CreateProvider(ctx context.Context, p ProviderRow) (ProviderRow, error)
	// UpdateProvider writes the row, and with rules replaces its domain
	// rules (domain.ErrUnknownGroup when a group is gone).
	UpdateProvider(ctx context.Context, p ProviderRow, rules bool) error
	DeleteProvider(ctx context.Context, id uuid.UUID) error

	// CreateState inserts a state unless maxLive live states exist
	// (domain.ErrRateLimited).
	CreateState(ctx context.Context, s State, maxLive int) error
	// ConsumeState marks the state used and returns it as it was; a used,
	// expired or unknown state is domain.ErrNotFound.
	ConsumeState(ctx context.Context, stateHash string) (State, error)

	FindIdentity(ctx context.Context, issuer, subject string) (IdentityRow, error)
	IdentitiesOfUser(ctx context.Context, user uuid.UUID) ([]IdentityRow, error)
	// LinkIdentity inserts a link; domain.ErrConflict when (issuer,
	// subject) or (user, provider) is taken.
	LinkIdentity(ctx context.Context, r IdentityRow) error
	TouchIdentity(ctx context.Context, id uuid.UUID) error
	// ConfirmIdentity confirms a pending pre-link of user (§7.4).
	ConfirmIdentity(ctx context.Context, user, id uuid.UUID) error
	// EndUserSessions ends every session of user (panel sessions too).
	EndUserSessions(ctx context.Context, user uuid.UUID) error
	DeleteIdentity(ctx context.Context, user, id uuid.UUID) error

	// ActiveUsersByEmail lists active accounts whose email matches,
	// case-insensitively.
	ActiveUsersByEmail(ctx context.Context, email string) ([]UserInfo, error)
	// UserInfo reads one account (domain.ErrNotFound when absent).
	UserInfo(ctx context.Context, id uuid.UUID) (UserInfo, error)
	UsernameTaken(ctx context.Context, username string) (bool, error)
	// CreateJITUser creates the account, records its SSO consent and
	// links the identity in one transaction, which also ends the
	// identity's access request. ErrRequestBlocked when that is blocked;
	// ErrProviderChanged when the provider is not the one u was decided by.
	CreateJITUser(ctx context.Context, u NewUser, id IdentityRow, consent domain.Consent) (domain.User, error)
	// RecordFirstConsent records c unless the user has accepted before.
	RecordFirstConsent(ctx context.Context, user uuid.UUID, c domain.Consent) error

	RequestStore

	// UserSignInMethods reports whether the user has a usable password
	// and how many identities.
	UserSignInMethods(ctx context.Context, user uuid.UUID) (passwordSet bool, identities int, err error)

	// CreatePendingLink parks an identity a link flow brought back;
	// ConsumePendingLink spends it (domain.ErrNotFound when absent).
	CreatePendingLink(ctx context.Context, l PendingLink) error
	ConsumePendingLink(ctx context.Context, codeHash string) (PendingLink, error)

	CreateLinkTicket(ctx context.Context, t LinkTicket) error
	ConsumeLinkTicket(ctx context.Context, ticketHash string) (LinkTicket, error)

	ListMappings(ctx context.Context, provider uuid.UUID) ([]MappingRow, error)
	CreateMapping(ctx context.Context, m MappingRow) (MappingRow, error)
	DeleteMapping(ctx context.Context, provider, id uuid.UUID) (MappingRow, error)
	// SyncGroups applies §10.4 for one user and provider in one
	// transaction: want is the set of mapped groups the claim selects.
	SyncGroups(ctx context.Context, user, provider uuid.UUID, want []uuid.UUID) (added, removed int, err error)
	// ClearMappingMarks is the mapping-delete settlement of §10.4.
	ClearMappingMarks(ctx context.Context, provider, group uuid.UUID) error

	// DeleteSessionsByRoot ends every session rooted in method.
	DeleteSessionsByRoot(ctx context.Context, method string) ([]uuid.UUID, error)
	// CountIdentities counts a provider's links, pending ones included.
	CountIdentities(ctx context.Context, provider uuid.UUID) (int, error)
	// CountOnlySignIn counts accounts whose only sign-in is this provider.
	CountOnlySignIn(ctx context.Context, provider uuid.UUID) (int, error)

	GetSetting(ctx context.Context, key string) (string, bool, error)
	// GetSettings reads the string values of the given keys (absent and
	// non-string rows are left out).
	GetSettings(ctx context.Context, keys []string) (map[string]string, error)
	// SetSetting changes one setting in one transaction: it locks the
	// key, calls entry with the settings of keys as they were (an error
	// changes nothing), writes the value and the audit row, and returns
	// the settings of keys as they are now.
	SetSetting(ctx context.Context, key, value string, by *uuid.UUID, keys []string,
		entry func(old map[string]string) (domain.AuditEntry, error)) (map[string]string, error)
	// AdminSessionAuthMethod is admin_tokens.auth_method of a panel
	// session ("" when unknown or a token).
	AdminSessionAuthMethod(ctx context.Context, tokenID uuid.UUID) (string, error)
	// SSOAdminsElsewhere counts server admins or org owners other than
	// user with a confirmed identity of an enabled provider.
	SSOAdminsElsewhere(ctx context.Context, user uuid.UUID) (int, error)
}

// Audit is the audit_log writer.
type Audit interface {
	Record(ctx context.Context, e domain.AuditEntry) error
}

// SessionListener hears sessions ended in bulk (the account feed).
type SessionListener interface {
	UserSessionsEnded(userID uuid.UUID, reason string)
}
