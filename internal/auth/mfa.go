package auth

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// MFAGate is the second-factor engine seen from the login
// (*mfa.Service; docs/SPEC-ENTERPRISE.md §13.3).
type MFAGate interface {
	LoginState(ctx context.Context, u domain.User) (challenged bool, methods []string, enrolRequired bool, err error)
	NewChallenge(user uuid.UUID, client, purpose string) (string, time.Time, error)
	NewBoundChallenge(user uuid.UUID, client, purpose, bound string) (string, time.Time, error)
	PeekChallenge(token, purpose string) (uuid.UUID, string, bool)
	DropChallenge(token string)
	DropUserChallenges(user uuid.UUID)
	VerifyChallenge(ctx context.Context, token, purpose, method, code string) (uuid.UUID, string, error)
	VerifyBoundChallenge(ctx context.Context, token, purpose, method, code string) (uuid.UUID, string, string, error)
}

// RestrictionClearer lifts or ends enrolment-only sessions (*pg.SessionStore).
type RestrictionClearer interface {
	ClearRestriction(ctx context.Context, token string) error
	DeleteRestrictedSessions(ctx context.Context, userID uuid.UUID, exceptToken string) (int, error)
}

// SetMFA enables second factors; nil keeps logins password-only.
func (s *Service) SetMFA(g MFAGate) { s.mfa = g }

// mfaGate decides what a right password leads to: an MFA challenge
// (returned as *domain.MFARequiredError), an enrolment-only session
// (restricted = mfa_enrolment) or a normal session ("").
func (s *Service) mfaGate(ctx context.Context, user domain.User, client, purpose string) (string, error) {
	if s.mfa == nil {
		return "", nil
	}
	challenged, methods, enrol, err := s.mfa.LoginState(ctx, user)
	if err != nil {
		return "", fmt.Errorf("auth: mfa state: %w", err)
	}
	if challenged {
		return "", s.challenge(user, client, purpose, methods)
	}
	if enrol {
		return domain.SessionRestrictedMFAEnrolment, nil
	}
	return "", nil
}

func (s *Service) challenge(user domain.User, client, purpose string, methods []string) error {
	tok, exp, err := s.mfa.NewChallenge(user.ID, client, purpose)
	if err != nil {
		return err
	}
	return &domain.MFARequiredError{Token: tok, Methods: methods, ExpiresAt: exp, UserID: user.ID}
}

// MFAVerifyInput finishes a login challenged for a second factor.
type MFAVerifyInput struct {
	Token     string
	Method    string
	Code      string
	IP        string
	UserAgent string
}

// CompleteMFALogin is POST /api/auth/mfa/verify: the mfa_token from the
// password step plus a TOTP or recovery code → a session for the client
// the token was minted for. Each wrong code spends one of the token's 5
// attempts and counts toward the account lockout (T22). While the account
// is locked no code is checked.
func (s *Service) CompleteMFALogin(ctx context.Context, in MFAVerifyInput) (domain.Session, error) {
	user, client, _, err := s.verifyChallenge(ctx, in, domain.MFAPurposeLogin, domain.ActionAuthLoginFailed)
	if err != nil {
		return domain.Session{}, err
	}
	sess, err := s.issueSessionAs(ctx, user.ID, client, "")
	if err != nil {
		return domain.Session{}, fmt.Errorf("auth: mfa login issue session: %w", err)
	}
	s.recordAudit(ctx, domain.AuditEntry{
		UserID:    &user.ID,
		Action:    domain.ActionAuthLogin,
		Payload:   mustJSON(map[string]any{"mfa": safeMethod(in.Method)}),
		IP:        nilIfEmpty(in.IP),
		UserAgent: nilIfEmpty(in.UserAgent),
	})
	return sess, nil
}

// AdminCompleteMFA finishes a panel password login challenged for a
// second factor (POST /admin/v1/session/mfa). It issues nothing: the
// admin service mints its own session.
func (s *Service) AdminCompleteMFA(ctx context.Context, in MFAVerifyInput) (domain.User, error) {
	user, _, _, err := s.verifyChallenge(ctx, in, domain.MFAPurposeAdmin, domain.ActionAdminLoginFailed)
	if err != nil {
		return domain.User{}, err
	}
	if !user.ServerAdmin {
		return domain.User{}, domain.ErrInvalidCredentials
	}
	return user, nil
}

func (s *Service) verifyChallenge(ctx context.Context, in MFAVerifyInput, purpose, failAction string) (domain.User, string, string, error) {
	if s.mfa == nil {
		return domain.User{}, "", "", domain.ErrMFATokenInvalid
	}
	if !s.rlIP.Allow(in.IP) {
		return domain.User{}, "", "", fmt.Errorf("auth: ip throttled: %w", domain.ErrRateLimited)
	}
	uid, _, ok := s.mfa.PeekChallenge(in.Token, purpose)
	if !ok {
		return domain.User{}, "", "", domain.ErrMFATokenInvalid
	}
	user, err := s.users.GetByID(ctx, uid)
	if err != nil {
		s.mfa.DropChallenge(in.Token)
		return domain.User{}, "", "", domain.ErrMFATokenInvalid
	}
	now := time.Now()
	switch blockedReason(user, now) {
	case "account_disabled":
		s.mfa.DropChallenge(in.Token)
		return domain.User{}, "", "", domain.ErrMFATokenInvalid
	case "account_locked":
		// The caller proved the password; no code is checked (or
		// counted) until the lock ends.
		return domain.User{}, "", "", &domain.AccountLockedError{RetryAfter: user.LockedUntil.Sub(now)}
	}
	_, client, bound, err := s.mfa.VerifyBoundChallenge(ctx, in.Token, purpose, in.Method, in.Code)
	if err != nil {
		if errors.Is(err, domain.ErrMFAInvalidCode) {
			id := user.ID
			s.countLoginFailure(ctx, id)
			s.recordFailure(ctx, failAction, &id, LoginInput{Username: user.Username, IP: in.IP, UserAgent: in.UserAgent}, "mfa_invalid_code")
		}
		return domain.User{}, "", "", err
	}
	s.loginSucceeded(ctx, user)
	return user, client, bound, nil
}

func safeMethod(m string) string {
	switch m {
	case domain.MFAMethodTOTP, domain.MFAMethodRecovery:
		return m
	}
	return "unknown"
}

// ClearRestriction lifts the caller's enrolment-only restriction once a
// factor is confirmed (§13.3).
func (s *Service) ClearRestriction(ctx context.Context, token string) error {
	rc, ok := s.sessions.(RestrictionClearer)
	if !ok {
		return nil
	}
	return rc.ClearRestriction(ctx, token)
}

// Routes an enrolment-only session may call (§13.3). Exact paths (the
// router is case-insensitive, so compare lower-cased); anything with an
// encoded or dot segment is refused before matching.
var (
	restrictedExact = map[string]string{
		"/api/users/me":         "GET",
		"/api/auth/logout":      "POST",
		"/api/users/me/notices": "GET",
		"/api/auth/mfa":         "GET",
		"/api/auth/mfa/totp":    "POST",
	}
	restrictedConfirm = regexp.MustCompile(`^/api/auth/mfa/totp/[0-9a-f-]{36}/confirm$`)
	restrictedAck     = regexp.MustCompile(`^/api/users/me/notices/[0-9a-f-]{36}/seen$`)
)

// RestrictedAllowed reports whether an enrolment-only session may call
// method path.
func RestrictedAllowed(method, path string) bool {
	if strings.Contains(path, "..") || strings.Contains(path, "%") || strings.Contains(path, "//") {
		return false
	}
	p := strings.ToLower(path)
	if m, ok := restrictedExact[p]; ok {
		return m == method
	}
	if method == "POST" && (restrictedConfirm.MatchString(p) || restrictedAck.MatchString(p)) {
		return true
	}
	return false
}

// EndRestrictedSessions ends the user's enrolment-only sessions except
// keep (a first factor was just confirmed).
func (s *Service) EndRestrictedSessions(ctx context.Context, user uuid.UUID, keep string) error {
	rc, ok := s.sessions.(RestrictionClearer)
	if !ok {
		return nil
	}
	// Restricted sessions never held a feed or a socket: nothing live
	// to close.
	_, err := rc.DeleteRestrictedSessions(ctx, user, keep)
	return err
}

// RestrictedSessionTTL bounds an enrolment-only session; it never slides.
const RestrictedSessionTTL = time.Hour

// StepUpTTL is how long a step-up lasts (§13.4).
const StepUpTTL = 5 * time.Minute

// StepUpFresh reports a step-up on sess within StepUpTTL of now. A mark
// in the future (clock skew between replicas) counts only up to 1 s.
func StepUpFresh(sess *domain.Session, now time.Time) bool {
	if sess == nil || sess.StepUpAt == nil || sess.Restricted != "" || sess.IsExchange() {
		return false
	}
	age := now.Sub(*sess.StepUpAt)
	return age > -time.Second && age < StepUpTTL
}

// DropMFAChallenges forgets the user's pending MFA challenges (password
// changed or set, sessions ended, account disabled).
func (s *Service) DropMFAChallenges(user uuid.UUID) {
	if s.mfa != nil {
		s.mfa.DropUserChallenges(user)
	}
}

// SSOMFAState is what an SSO login of user must do about lumi factors
// (§13.3, T22): challenged when a confirmed factor exists, enrol when
// the policy requires one the user lacks.
func (s *Service) SSOMFAState(ctx context.Context, user uuid.UUID) (challenged, enrol bool, err error) {
	if s.mfa == nil {
		return false, false, nil
	}
	u, err := s.users.GetByID(ctx, user)
	if err != nil {
		return false, false, err
	}
	challenged, _, enrol, err = s.mfa.LoginState(ctx, u)
	return challenged, enrol, err
}

// SSOChallenge mints the lumi-factor challenge an SSO sign-in of user
// must pass before its handoff code is issued (§13.3, T22): purpose
// "sso", single use, ChallengeTTL, ChallengeAttempts wrong codes, each
// counting toward the account lockout. bound is the SSO lineage the
// finisher needs; it never leaves the server.
func (s *Service) SSOChallenge(ctx context.Context, user uuid.UUID, client, bound string) (*domain.MFARequiredError, error) {
	if s.mfa == nil {
		return nil, domain.ErrMFATokenInvalid
	}
	u, err := s.users.GetByID(ctx, user)
	if err != nil {
		return nil, err
	}
	_, methods, _, err := s.mfa.LoginState(ctx, u)
	if err != nil {
		return nil, err
	}
	if methods == nil {
		methods = []string{}
	}
	tok, exp, err := s.mfa.NewBoundChallenge(user, client, domain.MFAPurposeSSO, bound)
	if err != nil {
		return nil, err
	}
	return &domain.MFARequiredError{Token: tok, Methods: methods, ExpiresAt: exp, UserID: user}, nil
}

// CompleteSSOMFA passes an SSO sign-in's lumi-factor challenge and
// returns the user, the client and the bound SSO lineage. It issues
// nothing: the SSO service issues the handoff with that lineage (never a
// password session). A password-login mfa_token never passes here.
func (s *Service) CompleteSSOMFA(ctx context.Context, in MFAVerifyInput) (domain.User, string, string, error) {
	return s.verifyChallenge(ctx, in, domain.MFAPurposeSSO, domain.ActionAuthLoginFailed)
}
