package auth

import (
	"context"
	"errors"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Password login policy (docs/SPEC-ENTERPRISE.md §12): enabled,
// admin_only or disabled. The policy is read on every login through a
// hook so it applies live; without a hook it is "enabled".
const (
	PasswordEnabled   = "enabled"
	PasswordAdminOnly = "admin_only"
	PasswordDisabled  = "disabled"
)

// errRegistrationClosed refuses a public signup while the policy is
// invite-only (403 registration_closed).
var errRegistrationClosed = errors.New("auth: public registration is closed")

// SetPasswordPolicy wires the policy reader (nil = always enabled).
func (s *Service) SetPasswordPolicy(f func(ctx context.Context) string) { s.passwordPolicy = f }

// PasswordPolicy is the current policy.
func (s *Service) PasswordPolicy(ctx context.Context) string {
	if s.passwordPolicy == nil {
		return PasswordEnabled
	}
	switch p := s.passwordPolicy(ctx); p {
	case PasswordAdminOnly, PasswordDisabled:
		return p
	}
	return PasswordEnabled
}

// policyRefuses reports whether the public password login is refused by
// policy for this username. A refusal costs the same bcrypt as a wrong
// password, answers the generic invalid_credentials (no policy oracle)
// and never counts toward the lockout (§12), so a policy can never lock
// an SSO user out.
func (s *Service) policyRefuses(ctx context.Context, in LoginInput) bool {
	pol := s.PasswordPolicy(ctx)
	if pol == PasswordEnabled {
		return false
	}
	if pol == PasswordAdminOnly {
		if u, err := canonicaliseUsername(in.Username); err == nil {
			if user, err := s.users.GetByUsername(ctx, u); err == nil && user.ServerAdmin {
				return false
			}
		}
	}
	_ = CheckPassword(s.dummyHash, in.Password)
	s.recordFailure(ctx, domain.ActionAuthLoginFailed, nil, in, "policy")
	return true
}

// VerifyPassword checks a username and password with every rule of the
// login (rate limits, lockout accounting, constant cost) and issues
// nothing. Used where a password proves ownership of an account (SSO
// email linking, docs/SPEC-ENTERPRISE.md §10.1 step 3).
func (s *Service) VerifyPassword(ctx context.Context, in LoginInput) (domain.User, error) {
	u, err := s.verifyLogin(ctx, in, domain.ActionAuthLoginFailed)
	var locked *domain.AccountLockedError
	if errors.As(err, &locked) {
		return domain.User{}, domain.ErrInvalidCredentials
	}
	return u, err
}

// SetRegistrationPolicy wires the reader of the registration policy in
// force (docs/SPEC-ADMIN.md §3.9: the panel's value, else the env
// default). It is read on every signup and every /api/info, so a change
// applies live; nil = the configured default.
func (s *Service) SetRegistrationPolicy(f func(ctx context.Context) RegistrationPolicy) {
	s.registrationPolicy = f
}

// Registration is the registration policy in force. Anything but a plain
// "open" is invite-only.
func (s *Service) Registration(ctx context.Context) RegistrationPolicy {
	p := s.cfg.RegistrationPolicy
	if s.registrationPolicy != nil {
		p = s.registrationPolicy(ctx)
	}
	if p == PolicyOpen {
		return PolicyOpen
	}
	return PolicyInviteOnly
}
