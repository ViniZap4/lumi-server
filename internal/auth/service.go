package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Service is the entry point for all auth operations.
type Service struct {
	users    UserRepo
	sessions SessionStore
	consents ConsentStore
	audit    AuditRecorder
	cfg      Config

	rlUser *RateLimiter
	rlIP   *RateLimiter

	dummyHash string

	listener SessionListener

	// agent authenticates `lpk_` tokens (SetAgentGate); nil = refused.
	agent AgentGate

	// mfa is the second factor (SetMFA, mfa.go); nil = no factors.
	mfa MFAGate

	// Device links (devicelink.go); nil links disables the feature.
	links        DeviceLinkStore
	rlLinkIssue  *RateLimiter
	rlLinkRedeem *RateLimiter

	// passwordPolicy reads password_login (policy.go); nil = enabled.
	passwordPolicy func(ctx context.Context) string
	// registrationPolicy reads the policy in force (policy.go); nil = cfg.
	registrationPolicy func(ctx context.Context) RegistrationPolicy
}

// SessionListener hears about sessions ending so long-lived streams (the
// account feed) close at once instead of at their next re-check.
// Implementations must not block. Reasons: "revoked", "expired", "deleted".
type SessionListener interface {
	SessionEnded(token, reason string)
	UserSessionsEnded(userID uuid.UUID, reason string)
}

// SetSessionListener wires the listener; nil disables.
func (s *Service) SetSessionListener(l SessionListener) { s.listener = l }

func NewService(users UserRepo, sessions SessionStore, consents ConsentStore, audit AuditRecorder, cfg Config) (*Service, error) {
	if users == nil || sessions == nil || consents == nil || audit == nil {
		return nil, fmt.Errorf("auth: nil dependency: users=%v sessions=%v consents=%v audit=%v",
			users == nil, sessions == nil, consents == nil, audit == nil)
	}
	cfg = cfg.withDefaults()
	dummy, err := bcrypt.GenerateFromPassword([]byte("lumi-dummy-"+uuid.NewString()), cfg.BcryptCost)
	if err != nil {
		return nil, fmt.Errorf("auth: precompute dummy hash: %w", err)
	}
	return &Service{
		users:     users,
		sessions:  sessions,
		consents:  consents,
		audit:     audit,
		cfg:       cfg,
		dummyHash: string(dummy),
		rlUser:    NewRateLimiter(5, time.Minute, 30*time.Minute),
		rlIP:      NewRateLimiter(30, time.Minute, 30*time.Minute),
	}, nil
}

func (s *Service) Config() Config { return s.cfg }

type ConsentInput struct {
	TosVersion     string
	PrivacyVersion string
}

type RegisterInput struct {
	Username    string
	Password    string
	DisplayName string
	Consent     ConsentInput
	IP          string
	UserAgent   string
	// Client is the declared client kind (domain.NormaliseClient).
	Client string
}

type LoginInput struct {
	Username  string
	Password  string
	IP        string
	UserAgent string
	// Client is the declared client kind (domain.NormaliseClient); the
	// operations executor derives op:<client> from it (SPEC-OPS §10.5).
	Client string
}

const (
	usernameMin = 3
	usernameMax = 32
)

// CanonicaliseUsername applies the registration rules (trim, lower-case,
// 3-32 of [a-z0-9_-], no leading/trailing separator). Exposed so operator
// tooling creates accounts under exactly the same rules as Register.
func CanonicaliseUsername(raw string) (string, error) { return canonicaliseUsername(raw) }

func canonicaliseUsername(raw string) (string, error) {
	u := strings.TrimSpace(strings.ToLower(raw))
	if len(u) < usernameMin || len(u) > usernameMax {
		return "", fmt.Errorf("auth: username length out of range: %w", domain.ErrValidation)
	}
	for i, r := range u {
		switch {
		case unicode.IsLower(r), unicode.IsDigit(r):
		case r == '-' || r == '_':
			if i == 0 || i == len(u)-1 {
				return "", fmt.Errorf("auth: username may not start or end with separator: %w", domain.ErrValidation)
			}
		default:
			return "", fmt.Errorf("auth: username contains invalid character %q: %w", r, domain.ErrValidation)
		}
	}
	return u, nil
}

// Register is the public signup: it creates a new user, records consent
// and issues an initial session. It is refused unless the registration
// policy in force is open.
func (s *Service) Register(ctx context.Context, in RegisterInput) (domain.Session, error) {
	if u, err := canonicaliseUsername(in.Username); err == nil && ReservedUsername(u) {
		return domain.Session{}, fmt.Errorf("auth: username is reserved: %w", domain.ErrValidation)
	}
	return s.register(ctx, in, s.cfg.RequireConsent, true)
}

// reservedUsernames are never assigned to a new account by registration
// or provisioning (docs/SPEC-ENTERPRISE.md §10.3, authoritative list).
// The bootstrap admin and existing accounts are unaffected.
var reservedUsernames = map[string]bool{
	"admin": true, "root": true, "system": true, "lumi": true, "api": true,
	"support": true, "owner": true, "null": true, "anonymous": true,
}

// ReservedUsername reports whether u is on the reserved list.
func ReservedUsername(u string) bool { return reservedUsernames[u] }

// registerSkippingConsent is the bootstrap entry point; the registration
// policy does not apply to it.
func (s *Service) registerSkippingConsent(ctx context.Context, in RegisterInput) (domain.Session, error) {
	return s.register(ctx, in, false, false)
}

func (s *Service) register(ctx context.Context, in RegisterInput, requireConsent, public bool) (domain.Session, error) {
	username, err := canonicaliseUsername(in.Username)
	if err != nil {
		return domain.Session{}, err
	}
	client, err := domain.NormaliseClient(in.Client)
	if err != nil {
		return domain.Session{}, err
	}
	if err := ValidatePassword(in.Password); err != nil {
		return domain.Session{}, err
	}
	if requireConsent {
		if strings.TrimSpace(in.Consent.TosVersion) == "" || strings.TrimSpace(in.Consent.PrivacyVersion) == "" {
			return domain.Session{}, fmt.Errorf("auth: missing consent versions: %w", domain.ErrConsentRequired)
		}
		if s.cfg.TosVersion != "" && in.Consent.TosVersion != s.cfg.TosVersion {
			return domain.Session{}, fmt.Errorf("auth: stale tos version: %w", domain.ErrConsentRequired)
		}
		if s.cfg.PrivacyVersion != "" && in.Consent.PrivacyVersion != s.cfg.PrivacyVersion {
			return domain.Session{}, fmt.Errorf("auth: stale privacy version: %w", domain.ErrConsentRequired)
		}
	}

	hash, err := HashPassword(in.Password, s.cfg.BcryptCost)
	if err != nil {
		return domain.Session{}, fmt.Errorf("auth: register: %w", err)
	}

	// Read right before the insert: a signup already past the handler's
	// check (hashing takes a while) must not land after an admin closed
	// registration.
	if public && s.Registration(ctx) != PolicyOpen {
		return domain.Session{}, errRegistrationClosed
	}

	user, err := s.users.CreateUser(ctx, CreateUserInput{
		Username:     username,
		PasswordHash: hash,
		DisplayName:  strings.TrimSpace(in.DisplayName),
	})
	if err != nil {
		return domain.Session{}, fmt.Errorf("auth: create user: %w", err)
	}

	tosVersion := in.Consent.TosVersion
	privacyVersion := in.Consent.PrivacyVersion
	if tosVersion == "" {
		tosVersion = s.cfg.TosVersion
	}
	if privacyVersion == "" {
		privacyVersion = s.cfg.PrivacyVersion
	}
	consent := domain.Consent{
		UserID:         user.ID,
		TosVersion:     tosVersion,
		PrivacyVersion: privacyVersion,
		AcceptedAt:     time.Now().UTC(),
		IP:             nilIfEmpty(in.IP),
		UserAgent:      nilIfEmpty(in.UserAgent),
	}
	if err := s.consents.RecordConsent(ctx, consent); err != nil {
		return domain.Session{}, fmt.Errorf("auth: record consent: %w", err)
	}

	// A new account has no factor: when the policy requires one, its
	// first session is enrolment-only (§13.3).
	restricted, err := s.mfaGate(ctx, user, client, domain.MFAPurposeLogin)
	if err != nil {
		return domain.Session{}, fmt.Errorf("auth: register: %w", err)
	}
	session, err := s.issueSessionAs(ctx, user.ID, client, restricted)
	if err != nil {
		return domain.Session{}, fmt.Errorf("auth: register: %w", err)
	}

	s.recordAudit(ctx, domain.AuditEntry{
		UserID:    &user.ID,
		Action:    domain.ActionAuthRegister,
		Payload:   mustJSON(map[string]any{"username": user.Username}),
		IP:        nilIfEmpty(in.IP),
		UserAgent: nilIfEmpty(in.UserAgent),
	})
	s.recordAudit(ctx, domain.AuditEntry{
		UserID:    &user.ID,
		Action:    domain.ActionConsentAccept,
		Payload:   mustJSON(map[string]any{"tos_version": tosVersion, "privacy_version": privacyVersion}),
		IP:        nilIfEmpty(in.IP),
		UserAgent: nilIfEmpty(in.UserAgent),
	})
	return session, nil
}

// Login authenticates and issues a session. Constant-time on user-not-found
// via a precomputed dummy hash.
func (s *Service) Login(ctx context.Context, in LoginInput) (domain.Session, error) {
	client, err := domain.NormaliseClient(in.Client)
	if err != nil {
		return domain.Session{}, err
	}
	if s.policyRefuses(ctx, in) {
		return domain.Session{}, domain.ErrInvalidCredentials
	}
	user, err := s.verifyLogin(ctx, in, domain.ActionAuthLoginFailed)
	if err != nil {
		return domain.Session{}, err
	}
	restricted, err := s.mfaGate(ctx, user, client, domain.MFAPurposeLogin)
	if err != nil {
		return domain.Session{}, err
	}
	s.loginSucceeded(ctx, user)
	session, err := s.issueSessionAs(ctx, user.ID, client, restricted)
	if err != nil {
		return domain.Session{}, fmt.Errorf("auth: login issue session: %w", err)
	}
	var payload []byte
	if restricted != "" {
		payload = mustJSON(map[string]any{"restricted": restricted})
	}
	s.recordAudit(ctx, domain.AuditEntry{
		UserID:    &user.ID,
		Action:    domain.ActionAuthLogin,
		Payload:   payload,
		IP:        nilIfEmpty(in.IP),
		UserAgent: nilIfEmpty(in.UserAgent),
	})
	return session, nil
}

// AdminLogin verifies an admin-panel password login (SPEC-PARTE2 §10)
// with exactly the public login's checks: the same per-IP and per-user
// rate limiters, bcrypt against a dummy hash for unknown users, the
// persistent lockout and failed-login accounting. The account must also
// be a server admin. Every refusal is audited as admin.login_failed and
// answered with domain.ErrInvalidCredentials (or domain.ErrRateLimited),
// so the caller cannot tell an unknown user from a wrong password, a
// disabled account or a non-admin. The one exception mirrors the public
// login: a locked server admin who gives the RIGHT password gets
// *domain.AccountLockedError. It issues nothing: the admin service
// mints its own session token.
func (s *Service) AdminLogin(ctx context.Context, in LoginInput) (domain.User, error) {
	user, err := s.verifyLogin(ctx, in, domain.ActionAdminLoginFailed)
	var locked *domain.AccountLockedError
	if errors.As(err, &locked) && !user.ServerAdmin {
		// The panel tells a lock only to a server admin who proved the
		// password; anyone else learns nothing about the account.
		return domain.User{}, domain.ErrInvalidCredentials
	}
	if err != nil {
		return domain.User{}, err
	}
	if !user.ServerAdmin {
		// The password was right: no lockout count, but still refused
		// with the same answer, after the same bcrypt cost.
		id := user.ID
		s.recordFailure(ctx, domain.ActionAdminLoginFailed, &id, in, "not_server_admin")
		return domain.User{}, domain.ErrInvalidCredentials
	}
	// A server admin with a factor finishes at POST /admin/v1/session/mfa.
	// The panel cannot enrol, so a policy that requires a factor the admin
	// lacks does not refuse the panel (T19): the app's enrolment-only
	// session enforces it.
	if s.mfa != nil {
		challenged, methods, _, err := s.mfa.LoginState(ctx, user)
		if err != nil {
			return domain.User{}, fmt.Errorf("auth: admin login mfa: %w", err)
		}
		if challenged {
			return domain.User{}, s.challenge(user, "", domain.MFAPurposeAdmin, methods)
		}
	}
	s.loginSucceeded(ctx, user)
	return user, nil
}

// verifyLogin is the credential check shared by Login and AdminLogin;
// failAction is the audit action of its refusals.
func (s *Service) verifyLogin(ctx context.Context, in LoginInput, failAction string) (domain.User, error) {
	fail := func(uid *uuid.UUID, reason string) {
		s.recordFailure(ctx, failAction, uid, in, reason)
	}
	username, err := canonicaliseUsername(in.Username)
	if err != nil {
		s.consumeFailureBudget("", in.IP)
		_ = CheckPassword(s.dummyHash, in.Password)
		fail(nil, "invalid_username")
		return domain.User{}, domain.ErrInvalidCredentials
	}

	if !s.rlIP.Allow(in.IP) {
		fail(nil, "rate_limited_ip")
		return domain.User{}, fmt.Errorf("auth: ip throttled: %w", domain.ErrRateLimited)
	}
	if !s.rlUser.Allow(username) {
		fail(nil, "rate_limited_user")
		return domain.User{}, fmt.Errorf("auth: user throttled: %w", domain.ErrRateLimited)
	}

	user, lookupErr := s.users.GetByUsername(ctx, username)
	hash := s.dummyHash
	var realUser bool
	if lookupErr == nil {
		hash = user.PasswordHash
		realUser = true
	} else if !errors.Is(lookupErr, domain.ErrNotFound) {
		_ = CheckPassword(s.dummyHash, in.Password)
		fail(nil, "lookup_error")
		return domain.User{}, fmt.Errorf("auth: look up user: %w", lookupErr)
	}

	// A disabled account gets the same answer as a wrong password, after
	// the same bcrypt cost, so the response reveals neither the state nor
	// that the account exists. A locked account is told so only when the
	// password is right (the caller already owns the account); a wrong
	// password during the lock is the generic refusal and does not extend
	// the lock.
	if realUser {
		now := time.Now()
		if reason := blockedReason(user, now); reason != "" {
			id := user.ID
			if reason == "account_locked" {
				if CheckPassword(hash, in.Password) == nil {
					fail(&id, reason)
					return user, &domain.AccountLockedError{RetryAfter: user.LockedUntil.Sub(now)}
				}
				fail(&id, "account_locked_bad_password")
				return domain.User{}, domain.ErrInvalidCredentials
			}
			_ = CheckPassword(s.dummyHash, in.Password)
			fail(&id, reason)
			return domain.User{}, domain.ErrInvalidCredentials
		}
	}

	cmpErr := CheckPassword(hash, in.Password)
	if !realUser || cmpErr != nil {
		var uid *uuid.UUID
		if realUser {
			id := user.ID
			uid = &id
			s.countLoginFailure(ctx, id)
		}
		fail(uid, "invalid_credentials")
		return domain.User{}, domain.ErrInvalidCredentials
	}

	// The lockout counter is cleared only once the whole login succeeds
	// (loginSucceeded): with a second factor, a right password alone must
	// not wipe the wrong codes counted against the account (T22).
	s.rlUser.Reset(username)
	return user, nil
}

// loginSucceeded clears the persistent lockout after a complete login.
func (s *Service) loginSucceeded(ctx context.Context, user domain.User) {
	if user.FailedLogins > 0 || user.LockedUntil != nil {
		s.resetLoginFailures(ctx, user.ID)
	}
}

func (s *Service) Logout(ctx context.Context, token string) error {
	if token == "" {
		return nil
	}
	sess, err := s.sessions.GetSession(ctx, token)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("auth: logout lookup: %w", err)
	}
	if err := s.sessions.DeleteSession(ctx, token); err != nil {
		return fmt.Errorf("auth: logout delete: %w", err)
	}
	if s.listener != nil {
		s.listener.SessionEnded(token, "revoked")
	}
	uid := sess.UserID
	s.recordAudit(ctx, domain.AuditEntry{
		UserID: &uid,
		Action: domain.ActionAuthLogout,
	})
	return nil
}

// CheckPassword satisfies users.PasswordChecker (LGPD erasure password
// confirmation flow).
func (s *Service) CheckPassword(ctx context.Context, userID uuid.UUID, password string) error {
	user, err := s.users.GetByID(ctx, userID)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		// Not a wrong password: a step-up counts those and ends the session.
		return fmt.Errorf("auth: check password: %w", err)
	}
	if err != nil {
		_ = CheckPassword(s.dummyHash, password)
		return domain.ErrInvalidCredentials
	}
	return CheckPassword(user.PasswordHash, password)
}

func (s *Service) ChangePassword(ctx context.Context, userID uuid.UUID, oldPassword, newPassword string) error {
	user, err := s.users.GetByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("auth: change password: %w", err)
	}
	if err := CheckPassword(user.PasswordHash, oldPassword); err != nil {
		s.recordAudit(ctx, domain.AuditEntry{
			UserID:  &userID,
			Action:  domain.ActionAuthLoginFailed,
			Payload: mustJSON(map[string]any{"reason": "old_password_mismatch", "in": "change_password"}),
		})
		return domain.ErrInvalidCredentials
	}
	if err := ValidatePassword(newPassword); err != nil {
		return err
	}
	if oldPassword == newPassword {
		return fmt.Errorf("auth: new password equals old: %w", domain.ErrValidation)
	}
	hash, err := HashPassword(newPassword, s.cfg.BcryptCost)
	if err != nil {
		return fmt.Errorf("auth: change password hash: %w", err)
	}
	if err := s.users.UpdatePasswordHash(ctx, userID, hash); err != nil {
		return fmt.Errorf("auth: change password store: %w", err)
	}
	if _, err := s.sessions.DeleteSessionsForUser(ctx, userID); err != nil {
		s.cfg.Logger.Warn().Err(err).Str("user_id", userID.String()).Msg("auth: failed to revoke sessions after password change")
	}
	if s.listener != nil {
		s.listener.UserSessionsEnded(userID, "revoked")
	}
	s.DropMFAChallenges(userID)
	s.recordAudit(ctx, domain.AuditEntry{
		UserID: &userID,
		Action: domain.ActionAuthPasswordChange,
	})
	return nil
}

func (s *Service) UpdateDisplayName(ctx context.Context, userID uuid.UUID, displayName string) error {
	dn := strings.TrimSpace(displayName)
	if len(dn) > 80 {
		return fmt.Errorf("auth: display name too long: %w", domain.ErrValidation)
	}
	if err := s.users.UpdateDisplayName(ctx, userID, dn); err != nil {
		return fmt.Errorf("auth: update display name: %w", err)
	}
	s.recordAudit(ctx, domain.AuditEntry{
		UserID:  &userID,
		Action:  domain.ActionUserUpdate,
		Payload: mustJSON(map[string]any{"field": "display_name"}),
	})
	return nil
}

// Validate checks a full session: an enrolment-only session (§13.3) is
// refused with domain.ErrMFAEnrolmentRequired. WS, the optional routes
// and every other caller use it; only Required admits restricted
// sessions, and then only on the enrolment routes.
func (s *Service) Validate(ctx context.Context, token string) (domain.Session, domain.User, error) {
	sess, user, err := s.validate(ctx, token)
	if err == nil && sess.Restricted != "" {
		return domain.Session{}, domain.User{}, domain.ErrMFAEnrolmentRequired
	}
	return sess, user, err
}

// validate is Validate without the restriction check.
func (s *Service) validate(ctx context.Context, token string) (domain.Session, domain.User, error) {
	// An agent token is never a session (WS, feed, device links…).
	if token == "" || strings.HasPrefix(token, domain.AgentTokenPrefix) {
		return domain.Session{}, domain.User{}, domain.ErrTokenInvalid
	}
	sess, err := s.sessions.GetSession(ctx, token)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return domain.Session{}, domain.User{}, domain.ErrTokenInvalid
		}
		return domain.Session{}, domain.User{}, fmt.Errorf("auth: validate lookup: %w", err)
	}

	now := time.Now().UTC()
	if !sess.ExpiresAt.After(now) {
		_ = s.sessions.DeleteSession(ctx, token)
		return domain.Session{}, domain.User{}, domain.ErrTokenExpired
	}

	user, err := s.users.GetByID(ctx, sess.UserID)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		// Not an answer about the session: ended here, a short failure of the
		// database would sign the person out, and a client that is signed out
		// erases its copy.
		return domain.Session{}, domain.User{}, fmt.Errorf("auth: validate user: %w", err)
	}
	if err != nil || user.DisabledAt != nil {
		_ = s.sessions.DeleteSession(ctx, token)
		return domain.Session{}, domain.User{}, domain.ErrTokenInvalid
	}

	if sess.RootExpiresAt != nil && !sess.RootExpiresAt.After(now) {
		_ = s.sessions.DeleteSession(ctx, token)
		return domain.Session{}, domain.User{}, domain.ErrTokenExpired
	}
	newExpiry := capExpiry(now.Add(s.cfg.SessionTTL), sess.RootExpiresAt)
	if sess.Restricted != "" || sess.IsExchange() {
		newExpiry = sess.ExpiresAt // enrolment-only and exchange: never slide
	}
	// The checks above run on every request; only the write is spared.
	if !sess.TouchDue(now, newExpiry) {
		return sess, user, nil
	}
	if err := s.sessions.TouchSession(ctx, token, now, newExpiry); err == nil {
		sess.LastUsedAt = now
		sess.ExpiresAt = newExpiry
	} else {
		s.cfg.Logger.Warn().Err(err).Msg("auth: session touch failed")
	}
	return sess, user, nil
}

// Check reports whether token is still a live session WITHOUT sliding its
// TTL (Validate does slide). Used by the account feed's periodic re-check.
// reason is "" while valid, else "revoked" (unknown token: logged out or
// revoked), "expired" or "deleted" (user erased). err is a transient
// lookup failure.
func (s *Service) Check(ctx context.Context, token string) (reason string, err error) {
	if token == "" {
		return "revoked", nil
	}
	sess, err := s.sessions.GetSession(ctx, token)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return "revoked", nil
		}
		return "", fmt.Errorf("auth: check lookup: %w", err)
	}
	if !sess.ExpiresAt.After(time.Now().UTC()) {
		return "expired", nil
	}
	user, err := s.users.GetByID(ctx, sess.UserID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return "deleted", nil
		}
		return "", fmt.Errorf("auth: check user: %w", err)
	}
	if user.DisabledAt != nil {
		return "revoked", nil
	}
	return "", nil
}

func (s *Service) issueSession(ctx context.Context, userID uuid.UUID, client string) (domain.Session, error) {
	return s.IssueSessionWithLineage(ctx, userID, client, Lineage{})
}

// issueSessionAs issues a password-lineage session, restricted when
// restricted is non-empty (MFA enrolment, §13.3).
func (s *Service) issueSessionAs(ctx context.Context, userID uuid.UUID, client, restricted string) (domain.Session, error) {
	return s.IssueSessionWithLineage(ctx, userID, client, Lineage{Restricted: restricted})
}

// Lineage is how a new session was established (docs/SPEC-ENTERPRISE.md
// §9.8). The zero value is a password session.
type Lineage struct {
	AuthMethod     string     // password | sso:<slug> | device | device_link
	RootAuthMethod string     // "" = AuthMethod
	ParentRef      string     // SessionRef of the parent, "" for a root
	RootExpiresAt  *time.Time // absolute cap inherited from an SSO root
	Restricted     string     // "" or domain.SessionRestrictedMFAEnrolment (§13.3)
	// RootAuthenticatedAt is inherited by derived sessions (ParentRef
	// set); a root session (password or SSO login) is stamped now.
	RootAuthenticatedAt *time.Time
	// ExchangeClientID marks a token-exchange session (§9.12.5): client
	// must be domain.ClientExchange, RootExpiresAt is its fixed expiry,
	// and root_authenticated_at stays NULL (never fresh).
	ExchangeClientID *uuid.UUID
	// ExchangeKid is the client key that authenticated the exchange: the
	// insert re-checks it (with the client and provider enabled) under a
	// row lock, so a revocation in flight never leaves a live session.
	ExchangeKid string
}

// ExchangeSessionStore inserts an exchange session only while its
// client is enabled, still holds kid, and its provider is enabled;
// domain.ErrExchangeRevoked otherwise (*pg.SessionStore).
type ExchangeSessionStore interface {
	CreateExchangeSession(ctx context.Context, s domain.Session, kid string) error
}

// LineageFrom is the lineage a session derived from parent inherits:
// its root method and its absolute cap, with method as its own.
func LineageFrom(parent domain.Session, method string) Lineage {
	return Lineage{
		AuthMethod:     method,
		RootAuthMethod: parent.RootAuthMethodOf(),
		ParentRef:      SessionRef(parent.Token),
		RootExpiresAt:  parent.RootExpiresAt,

		RootAuthenticatedAt: parent.RootAuthenticatedAt,
	}
}

// FreshAuthWindow is how recent an authentication must be for
// fresh-authentication gates (§10.2, §11.3, §13.4).
const FreshAuthWindow = 5 * time.Minute

// FreshlyAuthenticated reports whether the person behind sess signed in
// with a password or SSO (root_authenticated_at, inherited by derived
// sessions) or stepped up within FreshAuthWindow. CreatedAt never
// counts: redeeming a device link mints a new session, not a new proof.
func FreshlyAuthenticated(sess domain.Session, now time.Time) bool {
	if sess.Restricted != "" || sess.IsExchange() {
		return false
	}
	if t := sess.RootAuthenticatedAt; t != nil {
		if age := now.Sub(*t); age > -time.Second && age < FreshAuthWindow {
			return true
		}
	}
	return StepUpFresh(&sess, now)
}

func capExpiry(t time.Time, root *time.Time) time.Time {
	if root != nil && root.Before(t) {
		return *root
	}
	return t
}

// IssueSessionWithLineage issues a session that records how it was
// established; its expiry never passes lin.RootExpiresAt.
func (s *Service) IssueSessionWithLineage(ctx context.Context, userID uuid.UUID, client string, lin Lineage) (domain.Session, error) {
	token, err := IssueToken()
	if err != nil {
		return domain.Session{}, fmt.Errorf("auth: issue token: %w", err)
	}
	now := time.Now().UTC()
	sess := domain.Session{
		Token:      token,
		UserID:     userID,
		CreatedAt:  now,
		ExpiresAt:  capExpiry(now.Add(s.cfg.SessionTTL), lin.RootExpiresAt),
		LastUsedAt: now,
		Client:     client,

		AuthMethod:     lin.AuthMethod,
		RootAuthMethod: lin.RootAuthMethod,
		ParentRef:      lin.ParentRef,
		RootExpiresAt:  lin.RootExpiresAt,
		Restricted:     lin.Restricted,

		RootAuthenticatedAt: lin.RootAuthenticatedAt,
		ExchangeClientID:    lin.ExchangeClientID,
	}
	// A token-exchange session proves neither when the person
	// authenticated nor that they are present (§9.12.5): it is never
	// stamped, never derived, and lives until its fixed expiry.
	if (lin.ExchangeClientID != nil) != (client == domain.ClientExchange) {
		return domain.Session{}, fmt.Errorf("auth: exchange lineage: %w", domain.ErrValidation)
	}
	if lin.ExchangeClientID != nil {
		if lin.RootExpiresAt == nil || lin.ParentRef != "" || lin.Restricted != "" {
			return domain.Session{}, fmt.Errorf("auth: exchange lineage: %w", domain.ErrValidation)
		}
		sess.RootAuthenticatedAt = nil
		sess.ExpiresAt = *lin.RootExpiresAt
	} else if lin.ParentRef == "" && lin.RootAuthenticatedAt == nil {
		t := now
		sess.RootAuthenticatedAt = &t
	}
	if sess.AuthMethod == "" {
		sess.AuthMethod = "password"
	}
	if sess.RootAuthMethod == "" {
		sess.RootAuthMethod = sess.AuthMethod
	}
	if lin.Restricted != "" {
		sess.ExpiresAt = capExpiry(now.Add(RestrictedSessionTTL), lin.RootExpiresAt)
	}
	if !sess.ExpiresAt.After(now) {
		return domain.Session{}, fmt.Errorf("auth: parent session already expired: %w", domain.ErrTokenExpired)
	}
	if lin.ExchangeClientID != nil {
		es, ok := s.sessions.(ExchangeSessionStore)
		if !ok || lin.ExchangeKid == "" {
			return domain.Session{}, fmt.Errorf("auth: exchange sessions need a guarded store: %w", domain.ErrExchangeRevoked)
		}
		if err := es.CreateExchangeSession(ctx, sess, lin.ExchangeKid); err != nil {
			return domain.Session{}, fmt.Errorf("auth: persist exchange session: %w", err)
		}
		return sess, nil
	}
	if err := s.sessions.CreateSession(ctx, sess); err != nil {
		return domain.Session{}, fmt.Errorf("auth: persist session: %w", err)
	}
	return sess, nil
}

// HashPassword exposes the password-hashing primitive for callers (e.g.
// internal/invites which creates users without going through Register).
func (s *Service) HashPassword(plaintext string) (string, error) {
	return HashPassword(plaintext, s.cfg.BcryptCost)
}

// NewSessionToken exposes session-token issuance to callers like
// internal/invites that synthesise a session at the end of accept-with-signup.
func (s *Service) NewSessionToken() string {
	t, _ := IssueToken()
	return t
}

// Persistent lockout (docs/ADMIN.md): after LockoutThreshold consecutive
// wrong passwords an existing account refuses logins for 2^(n-threshold)
// seconds, capped at LockoutMax. Unlike the in-memory limiters it survives
// restarts and is visible to (and cleared by) the operator.
const (
	LockoutThreshold = 10
	LockoutMax       = 15 * time.Minute
)

// LoginAttempts is the optional persistent-lockout surface of a UserRepo
// (implemented by *pg.UserStore). Repos without it skip the lockout.
type LoginAttempts interface {
	RecordLoginFailure(ctx context.Context, id uuid.UUID, threshold int, maxLock time.Duration) error
	ResetLoginFailures(ctx context.Context, id uuid.UUID) error
}

// blockedReason is "account_disabled", "account_locked" or "".
func blockedReason(u domain.User, now time.Time) string {
	switch {
	case u.DisabledAt != nil:
		return "account_disabled"
	case u.LockedUntil != nil && u.LockedUntil.After(now):
		return "account_locked"
	}
	return ""
}

func (s *Service) countLoginFailure(ctx context.Context, id uuid.UUID) {
	la, ok := s.users.(LoginAttempts)
	if !ok {
		return
	}
	if err := la.RecordLoginFailure(ctx, id, LockoutThreshold, LockoutMax); err != nil {
		s.cfg.Logger.Warn().Err(err).Msg("auth: record login failure")
	}
}

func (s *Service) resetLoginFailures(ctx context.Context, id uuid.UUID) {
	la, ok := s.users.(LoginAttempts)
	if !ok {
		return
	}
	if err := la.ResetLoginFailures(ctx, id); err != nil {
		s.cfg.Logger.Warn().Err(err).Msg("auth: reset login failures")
	}
}

func (s *Service) consumeFailureBudget(username, ip string) {
	if username != "" {
		s.rlUser.Allow(username)
	}
	if ip != "" {
		s.rlIP.Allow(ip)
	}
}

func (s *Service) recordFailure(ctx context.Context, action string, uid *uuid.UUID, in LoginInput, reason string) {
	s.recordAudit(ctx, domain.AuditEntry{
		UserID:    uid,
		Action:    action,
		Payload:   mustJSON(map[string]any{"reason": reason, "username": maskUsername(in.Username)}),
		IP:        nilIfEmpty(in.IP),
		UserAgent: nilIfEmpty(in.UserAgent),
	})
}

func (s *Service) recordAudit(ctx context.Context, e domain.AuditEntry) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Record(ctx, e); err != nil {
		s.cfg.Logger.Error().Err(err).Str("action", e.Action).Msg("auth: audit record failed")
	}
}

func maskUsername(u string) string {
	u = strings.ToLower(strings.TrimSpace(u))
	if u == "" {
		return ""
	}
	if len(u) <= 2 {
		return u[:1] + "*"
	}
	return u[:1] + strings.Repeat("*", len(u)-2) + u[len(u)-1:]
}

func nilIfEmpty(s string) *string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	return &s
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return b
}
