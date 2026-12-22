package admin

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Second factors on the admin API (docs/SPEC-ENTERPRISE.md §13, §7.4,
// §15.1, T6, T22).

// ActionMFAReset is the audit action of an admin MFA reset (§16.1).
const ActionMFAReset = domain.ActionMFAReset

// ActionStepUp is the audit action of a panel step-up.
const ActionStepUp = domain.ActionAuthStepUp

// StepUpTTL is how long a panel step-up lasts.
const StepUpTTL = auth.StepUpTTL

// MFA is the second-factor engine seen from the admin API (*mfa.Service).
type MFA interface {
	Methods(ctx context.Context, user uuid.UUID) ([]string, error)
	VerifyFactor(ctx context.Context, user uuid.UUID, method, code, context string) error
	ResetFactors(ctx context.Context, user uuid.UUID) (int, error)
	DropUserChallenges(user uuid.UUID)
}

// MFALogin finishes a panel password login challenged for a factor
// (*auth.Service).
type MFALogin interface {
	AdminCompleteMFA(ctx context.Context, in auth.MFAVerifyInput) (domain.User, error)
}

// PasswordCheck verifies a user's password (*auth.Service).
type PasswordCheck interface {
	CheckPassword(ctx context.Context, userID uuid.UUID, password string) error
}

// StepUpMarker persists admin_tokens.step_up_at with its audit row
// (*pg.AdminStore).
type StepUpMarker interface {
	MarkTokenStepUp(ctx context.Context, id uuid.UUID, at time.Time, e domain.AuditEntry) error
}

var errMFAOff = errors.New("admin: mfa not configured")

// SteppedUp reports a panel step-up within StepUpTTL. An lpa_ token has
// no person behind it and never steps up.
func (t Token) SteppedUp(now time.Time) bool {
	if !t.IsSession() || t.StepUpAt == nil {
		return false
	}
	age := now.Sub(*t.StepUpAt)
	return age > -time.Second && age < StepUpTTL
}

// CreateSessionMFA finishes a panel login whose password step answered
// mfa_required: the mfa_token and a TOTP or recovery code → an lps_
// session.
func (s *Service) CreateSessionMFA(ctx context.Context, ip, ua, token, method, code string) (string, Token, error) {
	l, ok := s.Login.(MFALogin)
	if s.Login == nil || !ok {
		return "", Token{}, errSessionLoginOff
	}
	u, err := l.AdminCompleteMFA(ctx, auth.MFAVerifyInput{Token: token, Method: method, Code: code, IP: ip, UserAgent: ua})
	if err != nil {
		return "", Token{}, err
	}
	return s.mintSession(ctx, ip, ua, u, method)
}

// stepUpFails bounds wrong step-up attempts per admin session
// (SPEC-ADMIN §7.4: 5 in 10 minutes, then the session ends).
type stepUpFails struct {
	mu sync.Mutex
	m  map[uuid.UUID][]time.Time
}

func (f *stepUpFails) add(id uuid.UUID, now time.Time) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.m == nil {
		f.m = map[uuid.UUID][]time.Time{}
	}
	var keep []time.Time
	for _, t := range f.m[id] {
		if now.Sub(t) < 10*time.Minute {
			keep = append(keep, t)
		}
	}
	keep = append(keep, now)
	f.m[id] = keep
	if len(f.m) > 4096 {
		for k, v := range f.m {
			if len(v) == 0 || now.Sub(v[len(v)-1]) >= 10*time.Minute {
				delete(f.m, k)
			}
		}
	}
	return len(keep)
}

// StepUp — the panel re-enters the admin's password, plus the second
// factor when the admin has one (§13.4, T6), and the session gets a
// 5-minute step-up mark (admin_tokens.step_up_at). 5 wrong attempts in
// 10 minutes end the session. lpa_ tokens confirm by typed target and
// cannot step up here.
func (s *Service) StepUp(ctx context.Context, a Actor, t Token, password, method, code string) (time.Time, error) {
	if !t.IsSession() || t.UserID == nil {
		return time.Time{}, fmt.Errorf("%w: step-up is for admin sessions (lps_)", domain.ErrConflict)
	}
	// The password step is the E1 contract and never depends on MFA
	// being configured; only the factor part does.
	marker, ok := s.Store.(StepUpMarker)
	passwords := s.Passwords
	if passwords == nil {
		passwords, _ = s.Login.(PasswordCheck)
	}
	if passwords == nil || !ok {
		return time.Time{}, errors.New("admin: step-up not wired (no password checker or token store)")
	}
	uid := *t.UserID
	failed := func() error {
		if s.stepUpFails.add(t.ID, s.clock()) >= 5 {
			_ = s.EndSession(ctx, a, t)
		}
		return domain.ErrInvalidCredentials
	}
	if err := passwords.CheckPassword(ctx, uid, password); err != nil {
		if errors.Is(err, domain.ErrInvalidCredentials) {
			return time.Time{}, failed()
		}
		return time.Time{}, err
	}
	how := "password"
	if s.MFA != nil {
		methods, err := s.MFA.Methods(ctx, uid)
		if err != nil {
			return time.Time{}, err
		}
		if len(methods) > 0 {
			if code == "" {
				return time.Time{}, domain.ErrMFACodeRequired
			}
			if err := s.MFA.VerifyFactor(ctx, uid, method, code, "admin_step_up"); err != nil {
				if errors.Is(err, domain.ErrMFAInvalidCode) {
					_ = failed()
					return time.Time{}, domain.ErrMFAInvalidCode
				}
				return time.Time{}, err
			}
			how = "password+" + method
		}
	}
	now := s.clock().UTC()
	if err := marker.MarkTokenStepUp(ctx, t.ID, now, s.entry(a, ActionStepUp, &uid, nil, map[string]any{"method": how})); err != nil {
		return time.Time{}, err
	}
	s.logAction(a, ActionStepUp).Msg("admin action")
	return now.Add(StepUpTTL), nil
}

// ResetMFA removes every factor and recovery code of a user, ends all
// their sessions (public, derived and panel) and leaves the notice the
// user sees at the next sign-in (§7.4, §13.5). confirm must re-type the
// username. An lps_ session needs a fresh step-up.
func (s *Service) ResetMFA(ctx context.Context, a Actor, t Token, id uuid.UUID, confirm string) (int, error) {
	if s.MFA == nil {
		return 0, errMFAOff
	}
	if t.IsSession() && !t.SteppedUp(s.clock()) {
		return 0, domain.ErrStepUpRequired
	}
	u, err := s.Store.GetUser(ctx, id)
	if err != nil {
		return 0, err
	}
	if confirm != u.Username {
		return 0, &InvalidError{Field: "username", Detail: "must re-type the user's username"}
	}
	if u.ServerAdmin && a.APIToken {
		return 0, domain.ErrSessionRequired // like the password
	}
	// Sessions end first (with the audit row, in one transaction): if the
	// reset then fails, the user is signed out and keeps their factors,
	// never the reverse.
	if _, err := s.Store.EndUserSessions(ctx, id, func(n int) domain.AuditEntry {
		return s.entry(a, ActionMFAReset, &u.ID, nil, map[string]any{"username": u.Username, "sessions": n})
	}); err != nil {
		return 0, err
	}
	s.endUserSessions(id)
	factors, err := s.MFA.ResetFactors(ctx, id)
	if err != nil {
		return 0, err
	}
	s.logAction(a, ActionMFAReset).Str("user_id", id.String()).Int("factors", factors).Msg("admin action")
	return factors, nil
}

// factorMethods lists the session user's factor methods (for the
// mfa_required answer of the panel step-up).
func (s *Service) factorMethods(ctx context.Context, t Token) ([]string, error) {
	if s.MFA == nil || t.UserID == nil {
		return []string{}, nil
	}
	m, err := s.MFA.Methods(ctx, *t.UserID)
	if m == nil {
		m = []string{}
	}
	return m, err
}
