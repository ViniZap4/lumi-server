package mfa

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/secretbox"
)

// Store is the persistence the service needs (*pg.MFAStore).
type Store interface {
	CreatePendingTOTP(ctx context.Context, f domain.MFAFactor, maxFactors int) error
	Factor(ctx context.Context, user, id uuid.UUID) (domain.MFAFactor, error)
	Factors(ctx context.Context, user uuid.UUID) ([]domain.MFAFactor, error)
	HasFactor(ctx context.Context, user uuid.UUID) (bool, error)
	ConfirmFactor(ctx context.Context, user, id uuid.UUID, step int64, onlyFirst bool) (bool, error)
	AdvanceStep(ctx context.Context, id uuid.UUID, step int64) (bool, error)
	DeleteFactor(ctx context.Context, user, id uuid.UUID, keepOne bool) (bool, error)
	ConfirmedCount(ctx context.Context, user uuid.UUID) (int, error)
	ReplaceRecoveryCodes(ctx context.Context, user uuid.UUID, hashes []string) error
	UseRecoveryCode(ctx context.Context, user uuid.UUID, hash string) (bool, error)
	RecoveryRemaining(ctx context.Context, user uuid.UUID) (int, error)
	ResetUser(ctx context.Context, user uuid.UUID) (int, error)
	OrgRole(ctx context.Context, user uuid.UUID) (string, error)
	OrgExists(ctx context.Context) (bool, error)
	Notices(ctx context.Context, user uuid.UUID) ([]domain.AccountNotice, error)
	AckNotice(ctx context.Context, user, id uuid.UUID, at time.Time) (bool, error)
}

// PolicySource answers the server's MFA policy (§13.2). The env default
// is LUMI_MFA_POLICY; a server_settings row wins once that table exists.
type PolicySource interface {
	MFAPolicy(ctx context.Context) string
}

// StaticPolicy is a fixed policy value; "" means the §13.2 default
// (optional with an organization, off without one: neither requires).
type StaticPolicy string

func (p StaticPolicy) MFAPolicy(context.Context) string { return string(p) }

// ValidPolicy reports a known policy value.
func ValidPolicy(p string) bool {
	switch p {
	case "", domain.MFAPolicyOff, domain.MFAPolicyOptional, domain.MFAPolicyRequired, domain.MFAPolicyRequiredForAdmins:
		return true
	}
	return false
}

// AuditRecorder writes audit rows.
type AuditRecorder interface {
	Record(ctx context.Context, e domain.AuditEntry) error
}

const (
	// ChallengeTTL bounds an mfa_token (§13.3).
	ChallengeTTL = 5 * time.Minute
	// ChallengeAttempts wrong codes kill an mfa_token (§13.3).
	ChallengeAttempts = 5
	// MaxFactors bounds the confirmed factors of one account.
	MaxFactors = 10
	// challengeCap bounds the in-memory challenges (memory DoS guard).
	challengeCap = 50_000

	challengePrefix = "lmf_"
	issuerDefault   = "lumi"
)

// Service is the MFA engine.
type Service struct {
	store  Store
	box    *secretbox.Box
	policy PolicySource
	audit  AuditRecorder
	issuer string
	log    zerolog.Logger
	now    func() time.Time

	mu         sync.Mutex
	challenges map[string]*challenge     // sha256(token) hex → challenge
	attempts   map[uuid.UUID][]time.Time // codes tried per account
}

type challenge struct {
	user    uuid.UUID
	client  string
	purpose string
	// bound is opaque context the challenge carries for its finisher
	// (the SSO lineage of an SSO login, §13.3); never shown to clients.
	bound    string
	expires  time.Time
	attempts int
}

// Config wires a Service.
type Config struct {
	Store  Store
	Box    *secretbox.Box
	Policy PolicySource
	Audit  AuditRecorder
	// Issuer is the otpauth issuer label (the server's display name).
	Issuer string
	Log    zerolog.Logger
}

func NewService(cfg Config) *Service {
	if cfg.Policy == nil {
		cfg.Policy = StaticPolicy("")
	}
	if strings.TrimSpace(cfg.Issuer) == "" {
		cfg.Issuer = issuerDefault
	}
	return &Service{
		store: cfg.Store, box: cfg.Box, policy: cfg.Policy, audit: cfg.Audit,
		issuer: cfg.Issuer, log: cfg.Log, now: time.Now, challenges: map[string]*challenge{}, attempts: map[uuid.UUID][]time.Time{},
	}
}

// SetClock replaces the clock (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// SecretKeyConfigured reports whether TOTP enrolment is possible.
func (s *Service) SecretKeyConfigured() bool { return s.box.Enabled() }

// ---- policy --------------------------------------------------------------------------

// Policy is the effective policy value (never "").
func (s *Service) Policy(ctx context.Context) string {
	p := s.policy.MFAPolicy(ctx)
	if p == "" || !ValidPolicy(p) {
		if ok, err := s.store.OrgExists(ctx); err == nil && ok {
			return domain.MFAPolicyOptional
		}
		return domain.MFAPolicyOff
	}
	return p
}

// RequiredFor reports whether the policy requires u to hold a factor.
// Without LUMI_SECRET_KEY nobody can enrol, so nothing is required: a
// required policy must never lock everyone out (T19).
func (s *Service) RequiredFor(ctx context.Context, u domain.User) (bool, error) {
	if !s.box.Enabled() {
		return false, nil
	}
	switch s.Policy(ctx) {
	case domain.MFAPolicyRequired:
		return true, nil
	case domain.MFAPolicyRequiredForAdmins:
		if u.ServerAdmin {
			return true, nil
		}
		role, err := s.store.OrgRole(ctx, u.ID)
		if err != nil {
			return false, err
		}
		return role == "owner" || role == "admin", nil
	}
	return false, nil
}

// Methods lists the ways u can pass a challenge: "totp" with a confirmed
// TOTP factor, "recovery" while unused recovery codes remain. Empty when
// u has no confirmed factor.
func (s *Service) Methods(ctx context.Context, user uuid.UUID) ([]string, error) {
	fs, err := s.store.Factors(ctx, user)
	if err != nil || len(fs) == 0 {
		return nil, err
	}
	var out []string
	for _, f := range fs {
		if f.Kind == "totp" {
			out = append(out, domain.MFAMethodTOTP)
			break
		}
	}
	n, err := s.store.RecoveryRemaining(ctx, user)
	if err != nil {
		return nil, err
	}
	if n > 0 {
		out = append(out, domain.MFAMethodRecovery)
	}
	return out, nil
}

// LoginState is what a password login must do next for u: challenged
// (a confirmed factor exists; methods lists how to pass, possibly empty
// for a kind this server cannot check, which then fails closed) or
// enrolRequired (an enrolment-only session).
func (s *Service) LoginState(ctx context.Context, u domain.User) (challenged bool, methods []string, enrolRequired bool, err error) {
	has, err := s.store.HasFactor(ctx, u.ID)
	if err != nil {
		return false, nil, false, err
	}
	if has {
		methods, err = s.Methods(ctx, u.ID)
		if methods == nil {
			methods = []string{}
		}
		return true, methods, false, err
	}
	enrolRequired, err = s.RequiredFor(ctx, u)
	return false, nil, enrolRequired, err
}

// ---- challenges ----------------------------------------------------------------------

func tokenKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

const (
	// challengesPerUser bounds the live mfa_tokens of one account (the
	// oldest goes first), so one account cannot fill the table.
	challengesPerUser = 5
	// UserAttempts codes per UserAttemptWindow per account, across all
	// its mfa_tokens: parallel tokens cannot multiply the guesses the
	// lockout allows (T22).
	UserAttempts      = 10
	UserAttemptWindow = 15 * time.Minute
)

// NewChallenge mints a single-use mfa_token bound to user, client and
// purpose. Only its hash is kept.
func (s *Service) NewChallenge(user uuid.UUID, client, purpose string) (string, time.Time, error) {
	return s.NewBoundChallenge(user, client, purpose, "")
}

// NewBoundChallenge is NewChallenge carrying bound, returned only to the
// caller that passes the challenge (VerifyBoundChallenge).
func (s *Service) NewBoundChallenge(user uuid.UUID, client, purpose, bound string) (string, time.Time, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", time.Time{}, err
	}
	token := challengePrefix + base64.RawURLEncoding.EncodeToString(b[:])
	now := s.now()
	exp := now.Add(ChallengeTTL)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.challenges) >= challengeCap {
		s.sweepLocked(now)
		if len(s.challenges) >= challengeCap {
			return "", time.Time{}, domain.ErrRateLimited
		}
	}
	// Per-user cap: drop the oldest live challenges of this user.
	var mine []string
	for k, c := range s.challenges {
		if c.user == user {
			mine = append(mine, k)
		}
	}
	for len(mine) >= challengesPerUser {
		oldest := 0
		for i := range mine {
			if s.challenges[mine[i]].expires.Before(s.challenges[mine[oldest]].expires) {
				oldest = i
			}
		}
		delete(s.challenges, mine[oldest])
		mine = append(mine[:oldest], mine[oldest+1:]...)
	}
	s.challenges[tokenKey(token)] = &challenge{user: user, client: client, purpose: purpose, bound: bound, expires: exp}
	return token, exp, nil
}

func (s *Service) sweepLocked(now time.Time) {
	for k, c := range s.challenges {
		if !now.Before(c.expires) {
			delete(s.challenges, k)
		}
	}
	for u, ts := range s.attempts {
		if len(ts) == 0 || now.Sub(ts[len(ts)-1]) >= UserAttemptWindow {
			delete(s.attempts, u)
		}
	}
}

// PeekChallenge returns the live challenge's user and client without
// spending an attempt.
func (s *Service) PeekChallenge(token, purpose string) (uuid.UUID, string, bool) {
	if !strings.HasPrefix(token, challengePrefix) {
		return uuid.Nil, "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := tokenKey(token)
	c, ok := s.challenges[k]
	if !ok {
		return uuid.Nil, "", false
	}
	if !s.now().Before(c.expires) {
		delete(s.challenges, k)
		return uuid.Nil, "", false
	}
	if c.purpose != purpose {
		return uuid.Nil, "", false
	}
	return c.user, c.client, true
}

// DropChallenge forgets a challenge (the account became unusable).
func (s *Service) DropChallenge(token string) {
	s.mu.Lock()
	delete(s.challenges, tokenKey(token))
	s.mu.Unlock()
}

// DropUserChallenges forgets every live challenge of user (password
// change, sessions ended, factors reset, account disabled).
func (s *Service) DropUserChallenges(user uuid.UUID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, c := range s.challenges {
		if c.user == user {
			delete(s.challenges, k)
		}
	}
}

// VerifyChallenge checks code against the challenge's user. The token is
// taken out of the table while its code is checked, so two parallel
// requests never both use it. Success spends it. A wrong code spends one
// of ChallengeAttempts (the token comes back while attempts remain) and
// returns ErrMFAInvalidCode with the user, which the caller counts toward
// the account lockout. Every code also spends one of the account's
// UserAttempts per UserAttemptWindow, whatever the token
// (domain.ErrRateLimited above it).
func (s *Service) VerifyChallenge(ctx context.Context, token, purpose, method, code string) (uuid.UUID, string, error) {
	u, c, _, err := s.VerifyBoundChallenge(ctx, token, purpose, method, code)
	return u, c, err
}

// VerifyBoundChallenge is VerifyChallenge that also returns the bound
// context of the challenge (only on success).
func (s *Service) VerifyBoundChallenge(ctx context.Context, token, purpose, method, code string) (uuid.UUID, string, string, error) {
	if !strings.HasPrefix(token, challengePrefix) {
		return uuid.Nil, "", "", domain.ErrMFATokenInvalid
	}
	k := tokenKey(token)
	now := s.now()
	s.mu.Lock()
	c, ok := s.challenges[k]
	if !ok || !now.Before(c.expires) || c.purpose != purpose || c.attempts >= ChallengeAttempts {
		if ok && c.purpose == purpose {
			delete(s.challenges, k)
		}
		s.mu.Unlock()
		return uuid.Nil, "", "", domain.ErrMFATokenInvalid
	}
	var recent []time.Time
	for _, t := range s.attempts[c.user] {
		if now.Sub(t) < UserAttemptWindow {
			recent = append(recent, t)
		}
	}
	if len(recent) >= UserAttempts {
		s.attempts[c.user] = recent
		s.mu.Unlock()
		return c.user, c.client, "", domain.ErrRateLimited
	}
	s.attempts[c.user] = append(recent, now)
	c.attempts++
	delete(s.challenges, k) // in flight: nobody else can use it
	s.mu.Unlock()

	err := s.VerifyFactor(ctx, c.user, method, code, purpose)
	if err == nil {
		return c.user, c.client, c.bound, nil
	}
	if c.attempts < ChallengeAttempts && errors.Is(err, domain.ErrMFAInvalidCode) {
		s.mu.Lock()
		s.challenges[k] = c
		s.mu.Unlock()
	}
	return c.user, c.client, "", err
}

// ---- factor checks -------------------------------------------------------------------

// VerifyFactor checks one code of method for user: TOTP against every
// confirmed TOTP factor (replay refused through last_step), or a recovery
// code (spent on success). Every refusal is ErrMFAInvalidCode and is
// audited as auth.mfa.verify_failed (method and context only).
func (s *Service) VerifyFactor(ctx context.Context, user uuid.UUID, method, code, context string) error {
	ok, err := s.verify(ctx, user, method, code)
	if err != nil {
		return err
	}
	if !ok {
		s.record(ctx, user, domain.ActionMFAVerifyFailed, map[string]any{"method": safeMethod(method), "in": context})
		return domain.ErrMFAInvalidCode
	}
	return nil
}

func safeMethod(m string) string {
	switch m {
	case domain.MFAMethodTOTP, domain.MFAMethodRecovery:
		return m
	}
	return "unknown"
}

func (s *Service) verify(ctx context.Context, user uuid.UUID, method, code string) (bool, error) {
	if len(code) > 64 {
		return false, nil
	}
	switch method {
	case domain.MFAMethodTOTP:
		fs, err := s.store.Factors(ctx, user)
		if err != nil {
			return false, err
		}
		now := s.now()
		for _, f := range fs {
			if f.Kind != "totp" {
				continue
			}
			seed, err := s.box.Open(seedAAD(f.ID), f.SecretEnc, f.SecretKeyID)
			if err != nil {
				// Key missing or rotated away: this factor cannot pass
				// (fail closed); recovery codes still work.
				s.log.Warn().Str("factor_id", f.ID.String()).Msg("mfa: cannot open totp seed")
				continue
			}
			step, ok := MatchTOTP(seed, code, now, f.LastStep)
			clear(seed)
			if !ok {
				continue
			}
			advanced, err := s.store.AdvanceStep(ctx, f.ID, step)
			if err != nil {
				return false, err
			}
			return advanced, nil
		}
		return false, nil
	case domain.MFAMethodRecovery:
		n, ok := NormaliseRecovery(code)
		if !ok {
			return false, nil
		}
		return s.store.UseRecoveryCode(ctx, user, HashRecovery(user, n))
	}
	return false, nil
}

func seedAAD(id uuid.UUID) secretbox.AAD {
	return secretbox.AAD{Table: "mfa_factors", Row: id.String(), Column: "secret_enc"}
}

// ---- enrolment -----------------------------------------------------------------------

// Enrolment is a TOTP enrolment in progress: the seed is shown once.
type Enrolment struct {
	FactorID   uuid.UUID
	Secret     string // base32
	OTPAuthURI string
}

// BeginTOTP starts a TOTP enrolment for u. Refused without
// LUMI_SECRET_KEY (409 secret_key_missing, §9.8).
func (s *Service) BeginTOTP(ctx context.Context, u domain.User, name string) (Enrolment, error) {
	if !s.box.Enabled() {
		return Enrolment{}, domain.ErrSecretKeyMissing
	}
	name = strings.TrimSpace(name)
	if utf8.RuneCountInString(name) > 64 {
		return Enrolment{}, fmt.Errorf("mfa: name too long: %w", domain.ErrValidation)
	}
	seed, err := NewSeed()
	if err != nil {
		return Enrolment{}, err
	}
	defer clear(seed)
	id := uuid.New()
	sealed, kid, err := s.box.Seal(seedAAD(id), seed)
	if err != nil {
		return Enrolment{}, err
	}
	if err := s.store.CreatePendingTOTP(ctx, domain.MFAFactor{ID: id, UserID: u.ID, Kind: "totp", Name: name,
		SecretEnc: sealed, SecretKeyID: kid}, MaxFactors); err != nil {
		return Enrolment{}, err
	}
	return Enrolment{FactorID: id, Secret: SeedBase32(seed), OTPAuthURI: OTPAuthURI(s.issuer, u.Username, seed)}, nil
}

// ConfirmTOTP confirms a pending TOTP factor with its first code. The
// account's first factor also gets recovery codes, returned once. Without
// steppedUp (a fresh step-up that presented an existing factor) only a
// first factor can be confirmed: 428 step_up_required otherwise.
func (s *Service) ConfirmTOTP(ctx context.Context, user, factorID uuid.UUID, code string, steppedUp bool) ([]string, error) {
	f, err := s.store.Factor(ctx, user, factorID)
	if err != nil {
		return nil, err
	}
	if f.ConfirmedAt != nil || f.Kind != "totp" {
		return nil, domain.ErrNotFound
	}
	seed, err := s.box.Open(seedAAD(f.ID), f.SecretEnc, f.SecretKeyID)
	if err != nil {
		if errors.Is(err, secretbox.ErrNoKey) {
			return nil, domain.ErrSecretKeyMissing
		}
		return nil, err
	}
	step, ok := MatchTOTP(seed, code, s.now(), 0)
	clear(seed)
	if !ok {
		s.record(ctx, user, domain.ActionMFAVerifyFailed, map[string]any{"method": "totp", "in": "enrol"})
		return nil, domain.ErrMFAInvalidCode
	}
	confirmed, err := s.store.ConfirmFactor(ctx, user, factorID, step, !steppedUp)
	if err != nil {
		return nil, err
	}
	if !confirmed {
		if !steppedUp {
			if has, herr := s.store.HasFactor(ctx, user); herr == nil && has {
				return nil, domain.ErrStepUpRequired
			}
		}
		return nil, domain.ErrNotFound
	}
	s.record(ctx, user, domain.ActionMFAEnrol, map[string]any{"factor_id": factorID, "kind": "totp"})
	remaining, err := s.store.RecoveryRemaining(ctx, user)
	if err != nil || remaining > 0 {
		return nil, err
	}
	return s.newRecovery(ctx, user)
}

func (s *Service) newRecovery(ctx context.Context, user uuid.UUID) ([]string, error) {
	codes, err := NewRecoveryCodes()
	if err != nil {
		return nil, err
	}
	hashes := make([]string, len(codes))
	for i, c := range codes {
		n, _ := NormaliseRecovery(c)
		hashes[i] = HashRecovery(user, n)
	}
	if err := s.store.ReplaceRecoveryCodes(ctx, user, hashes); err != nil {
		return nil, err
	}
	return codes, nil
}

// RegenerateRecovery voids the recovery codes and returns a new set.
// The caller has checked a fresh step-up.
func (s *Service) RegenerateRecovery(ctx context.Context, user uuid.UUID) ([]string, error) {
	ok, err := s.store.HasFactor(ctx, user)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, domain.ErrMFANoFactor
	}
	codes, err := s.newRecovery(ctx, user)
	if err != nil {
		return nil, err
	}
	s.record(ctx, user, domain.ActionMFARecoveryNew, map[string]any{"count": len(codes)})
	return codes, nil
}

// RemoveFactor deletes one of u's factors. The caller has checked a fresh
// step-up. The last factor cannot go while the policy requires one.
func (s *Service) RemoveFactor(ctx context.Context, u domain.User, factorID uuid.UUID) error {
	f, err := s.store.Factor(ctx, u.ID, factorID)
	if err != nil {
		return err
	}
	req, err := s.RequiredFor(ctx, u)
	if err != nil {
		return err
	}
	found, err := s.store.DeleteFactor(ctx, u.ID, factorID, req)
	if err != nil {
		return err
	}
	if !found {
		return domain.ErrNotFound
	}
	if f.ConfirmedAt != nil {
		s.record(ctx, u.ID, domain.ActionMFARemove, map[string]any{"factor_id": factorID, "kind": f.Kind})
	}
	return nil
}

// ResetFactors removes every factor and recovery code of user and leaves
// the §7.4 notice. The caller (admin API or CLI) ends the user's sessions
// and audits it as itself.
func (s *Service) ResetFactors(ctx context.Context, user uuid.UUID) (int, error) {
	s.DropUserChallenges(user)
	return s.store.ResetUser(ctx, user)
}

// ---- status --------------------------------------------------------------------------

// Status is GET /api/auth/mfa.
type Status struct {
	Factors           []domain.MFAFactor
	RecoveryRemaining int
	Required          bool
	Policy            string
	SecretKey         bool
}

func (s *Service) Status(ctx context.Context, u domain.User) (Status, error) {
	fs, err := s.store.Factors(ctx, u.ID)
	if err != nil {
		return Status{}, err
	}
	n, err := s.store.RecoveryRemaining(ctx, u.ID)
	if err != nil {
		return Status{}, err
	}
	req, err := s.RequiredFor(ctx, u)
	if err != nil {
		return Status{}, err
	}
	return Status{Factors: fs, RecoveryRemaining: n, Required: req, Policy: s.Policy(ctx), SecretKey: s.box.Enabled()}, nil
}

// HasFactor reports a confirmed factor.
func (s *Service) HasFactor(ctx context.Context, user uuid.UUID) (bool, error) {
	return s.store.HasFactor(ctx, user)
}

// Notices lists unseen §7.4 notices.
func (s *Service) Notices(ctx context.Context, user uuid.UUID) ([]domain.AccountNotice, error) {
	return s.store.Notices(ctx, user)
}

// AckNotice marks a notice seen.
func (s *Service) AckNotice(ctx context.Context, user, id uuid.UUID) error {
	ok, err := s.store.AckNotice(ctx, user, id, s.now())
	if err != nil {
		return err
	}
	if !ok {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Service) record(ctx context.Context, user uuid.UUID, action string, payload map[string]any) {
	if s.audit == nil {
		return
	}
	b, _ := json.Marshal(payload)
	uid := user
	if err := s.audit.Record(ctx, domain.AuditEntry{UserID: &uid, Action: action, Payload: b}); err != nil {
		s.log.Error().Err(err).Str("action", action).Msg("mfa: audit record failed")
	}
}

// Export is the account export's mfa.json (§16.3): factor metadata and
// recovery-code counts; never seeds or codes.
func (s *Service) Export(ctx context.Context, user uuid.UUID) (any, error) {
	fs, err := s.store.Factors(ctx, user)
	if err != nil {
		return nil, err
	}
	n, err := s.store.RecoveryRemaining(ctx, user)
	if err != nil {
		return nil, err
	}
	factors := make([]map[string]any, 0, len(fs))
	for _, f := range fs {
		factors = append(factors, map[string]any{"kind": f.Kind, "name": f.Name, "created_at": f.CreatedAt,
			"confirmed_at": f.ConfirmedAt, "last_used_at": f.LastUsedAt})
	}
	return map[string]any{"factors": factors, "recovery_codes_remaining": n}, nil
}

// SessionRestriction is the invites hook: "mfa_enrolment" when the policy
// requires a factor u lacks.
func (s *Service) SessionRestriction(ctx context.Context, u domain.User) (string, error) {
	challenged, _, enrol, err := s.LoginState(ctx, u)
	if err != nil || challenged || !enrol {
		return "", err
	}
	return domain.SessionRestrictedMFAEnrolment, nil
}
