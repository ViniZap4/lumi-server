package sso

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/mfa"
)

// SSO sign-ins and lumi factors (docs/SPEC-ENTERPRISE.md §13.3, T22).
//
// An SSO sign-in of an account with a lumi factor gets no handoff code
// from the callback unless the IdP's MFA counts (trusted provider + amr).
// The callback sends the app to return_to#sso_mfa=<lmf_…>&sso_methods=<m,…>;
// the app passes the factor at POST /api/auth/sso/mfa {mfa_token, method,
// code} and receives {"sso": "<handoff code>"}, which it redeems exactly
// like the #sso=<code> of a plain callback. The pre-link confirm
// (POST /api/auth/sso/link/confirm) answers 401 mfa_required with an
// mfa_token of the same kind; its completion links the identity first.
// The handoff always carries the SSO lineage (auth_method sso:<slug>, the
// callback's authentication time and SSO session cap), never a password
// session's.

// ssoBound is the SSO context an MFA challenge carries (server-side
// only).
type ssoBound struct {
	Kind        string    `json:"k"` // login | link
	Provider    uuid.UUID `json:"p"`
	Challenge   string    `json:"c"` // the app's PKCE challenge
	RootExpires time.Time `json:"r"`
	AuthAt      time.Time `json:"a"`
	Issuer      string    `json:"i,omitempty"` // link only
	Subject     string    `json:"s,omitempty"` // link only
}

// amrClaim reads an ID token's amr: a JSON array of at most mfa.MaxAMR
// strings of at most 32 bytes each. Anything else is treated as absent
// (never as "MFA done").
func amrClaim(v any) []string {
	arr, ok := v.([]any)
	if !ok || len(arr) > mfa.MaxAMR {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		s, ok := x.(string)
		if !ok || len(s) > 32 {
			return nil
		}
		out = append(out, s)
	}
	return out
}

// idpMFA reports whether the IdP's own MFA satisfies lumi's for p:
// an OIDC provider configured with trust_idp_mfa and an amr that names a
// multi-factor method. GitHub never counts (§9.1).
func idpMFA(p ProviderRow, amr []string) bool {
	if p.Kind != "oidc" || p.Config.TrustIdPMFA == nil {
		return false
	}
	return mfa.SSOSatisfiesMFA(*p.Config.TrustIdPMFA, amr)
}

func (s *Service) mfaChallenge(ctx context.Context, uid uuid.UUID, client string, b ssoBound) (*domain.MFARequiredError, error) {
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	return s.auth.SSOChallenge(ctx, uid, client, string(raw))
}

// MFAInput is POST /api/auth/sso/mfa.
type MFAInput struct {
	Token     string
	Method    string
	Code      string
	IP        string
	UserAgent string
}

// CompleteMFA passes the lumi factor of an SSO sign-in (or of a pre-link
// confirm) and returns the single-use handoff code, bound to the app's
// PKCE challenge of the start. Wrong codes spend the challenge's attempts
// and count toward the account lockout; the challenge is single use.
func (s *Service) CompleteMFA(ctx context.Context, in MFAInput) (string, error) {
	u, _, raw, err := s.auth.CompleteSSOMFA(ctx, auth.MFAVerifyInput{Token: in.Token, Method: in.Method, Code: in.Code, IP: in.IP, UserAgent: in.UserAgent})
	if err != nil {
		return "", err
	}
	var b ssoBound
	if err := json.Unmarshal([]byte(raw), &b); err != nil || (b.Kind != "login" && b.Kind != "link") {
		return "", domain.ErrMFATokenInvalid
	}
	now := s.now().UTC()
	if !b.RootExpires.After(now) {
		return "", domain.ErrMFATokenInvalid
	}
	// The provider may have been disabled while the factor was asked.
	p, err := s.usable(ctx, b.Provider)
	if err != nil {
		return "", fail(http.StatusForbidden, "sso_provider_unavailable")
	}
	uid := u.ID
	audit := map[string]any{"provider": p.Slug, "mfa": methodLabel(in.Method)}
	if b.Kind == "link" {
		if err := s.store.LinkIdentity(ctx, IdentityRow{UserID: uid, ProviderID: p.ID, Issuer: b.Issuer, Subject: b.Subject, ConfirmedAt: &now, LastLoginAt: &now}); err != nil {
			if errors.Is(err, domain.ErrConflict) {
				return "", fail(http.StatusConflict, "identity_in_use")
			}
			return "", err
		}
		s.record(ctx, &uid, ActionLink, map[string]any{"provider": p.Slug, "subject": last4(b.Subject), "via": "email_offer"}, in.IP)
		audit["subject"] = last4(b.Subject)
	}
	s.record(ctx, &uid, ActionLogin, audit, in.IP)
	return s.issueHandoff(ctx, p, uid, b.Challenge, b.RootExpires, b.AuthAt, "", "")
}

func methodLabel(m string) string {
	switch m {
	case domain.MFAMethodTOTP, domain.MFAMethodRecovery:
		return m
	}
	return "unknown"
}
