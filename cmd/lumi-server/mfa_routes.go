package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/invites"
	"github.com/ViniZap4/lumi-server/internal/mfa"
	"github.com/ViniZap4/lumi-server/internal/secretbox"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
	"github.com/ViniZap4/lumi-server/internal/users"
)

// buildMFA wires the second factor (docs/SPEC-ENTERPRISE.md §13, wave
// E4). Env:
//   - LUMI_SECRET_KEY (base64 of 32 bytes) or LUMI_SECRET_KEY_FILE, and
//     LUMI_SECRET_KEY_PREVIOUS during a rotation: seals TOTP seeds. Without
//     a key TOTP enrolment answers 409 secret_key_missing and no policy
//     requires a factor (nobody could enrol: T19).
//   - LUMI_MFA_POLICY: off|optional|required|required_for_admins (default:
//     optional with an organization, off without; neither requires).
//
// The login asks an enrolled factor whatever the policy (§13.2).
func buildMFA(cfg config, zlog zerolog.Logger, pool *pgxpool.Pool, authSvc *auth.Service, audit mfa.AuditRecorder, box *secretbox.Box) (*mfa.Service, error) {
	policy := strings.TrimSpace(os.Getenv("LUMI_MFA_POLICY"))
	if !mfa.ValidPolicy(policy) {
		return nil, fmt.Errorf("LUMI_MFA_POLICY must be off, optional, required or required_for_admins")
	}
	if !box.Enabled() && (policy == "required" || policy == "required_for_admins") {
		zlog.Warn().Str("policy", policy).
			Msg("LUMI_MFA_POLICY requires a second factor but LUMI_SECRET_KEY is not set: nobody can enrol TOTP, so the policy is not enforced")
	}
	svc := mfa.NewService(mfa.Config{
		Store:  pg.NewMFAStore(pool),
		Box:    box,
		Policy: mfa.StaticPolicy(policy),
		Audit:  audit,
		Issuer: serverDisplayName(cfg),
		Log:    zlog,
	})
	authSvc.SetMFA(svc)
	return svc, nil
}

// wireMFA connects the second factor to the account export (mfa.json,
// §16.3) and to invite signups (an enrolment-only first session when
// the policy requires a factor, §13.3).
func wireMFA(m *mfa.Service, u *users.Service, inv *invites.Service) {
	u.AddExportSection("mfa.json", m.Export)
	inv.SetSessionRestriction(m.SessionRestriction)
}
