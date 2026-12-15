package domain

import (
	"time"

	"github.com/google/uuid"
)

// Multi-factor authentication (docs/SPEC-ENTERPRISE.md §13, wave E4).

// SessionRestrictedMFAEnrolment marks an enrolment-only session (§13.3):
// it may call /api/users/me, the /api/auth/mfa enrolment routes and
// logout; everything else answers 403 mfa_enrolment_required.
const SessionRestrictedMFAEnrolment = "mfa_enrolment"

// MFA challenge purposes: the public password login, the admin panel's
// password login and an SSO sign-in that still needs a lumi factor
// (§13.3). A token minted for one never finishes another.
const (
	MFAPurposeLogin = "login"
	MFAPurposeAdmin = "admin"
	MFAPurposeSSO   = "sso"
)

// MFA methods.
const (
	MFAMethodTOTP     = "totp"
	MFAMethodRecovery = "recovery"
)

// MFA policy values (§13.2).
const (
	MFAPolicyOff               = "off"
	MFAPolicyOptional          = "optional"
	MFAPolicyRequired          = "required"
	MFAPolicyRequiredForAdmins = "required_for_admins"
)

// Account notice kinds (§7.4): shown at the next sign-in on every client.
const (
	NoticeMFAReset = "mfa_reset"
)

// MFA audit actions (§16.1). Payloads hold ids, kinds and reasons; never
// codes, seeds or tokens.
const (
	ActionMFAEnrol        = "auth.mfa.enrol"
	ActionMFARemove       = "auth.mfa.remove"
	ActionMFAVerifyFailed = "auth.mfa.verify_failed"
	ActionMFAReset        = "auth.mfa.reset"
	ActionMFARecoveryNew  = "auth.mfa.recovery_regenerate"
)

var (
	ErrMFAEnrolmentRequired = &CodedError{Status: 403, Code: "mfa_enrolment_required", Base: ErrForbidden}
	ErrMFAInvalidCode       = &CodedError{Status: 401, Code: "invalid_code", Base: ErrUnauthorized}
	ErrMFATokenInvalid      = &CodedError{Status: 401, Code: "invalid_mfa_token", Base: ErrUnauthorized}
	ErrMFACodeRequired      = &CodedError{Status: 401, Code: "mfa_required", Base: ErrUnauthorized}
	ErrSecretKeyMissing     = &CodedError{Status: 409, Code: "secret_key_missing", Base: ErrConflict}
	ErrMFARequiredByPolicy  = &CodedError{Status: 409, Code: "mfa_required_by_policy", Base: ErrConflict}
	ErrMFANoFactor          = &CodedError{Status: 409, Code: "no_factor", Base: ErrConflict}
	ErrMFATooManyFactors    = &CodedError{Status: 409, Code: "too_many_factors", Base: ErrConflict}
)

// MFARequiredError is a right password on an account with a factor: the
// login continues at POST /api/auth/mfa/verify with Token (§13.3).
type MFARequiredError struct {
	Token     string
	Methods   []string
	ExpiresAt time.Time
	UserID    uuid.UUID
}

func (e *MFARequiredError) Error() string { return "mfa required" }
func (e *MFARequiredError) Unwrap() error { return ErrUnauthorized }

// MFAFactor is a factor's metadata (never the seed).
type MFAFactor struct {
	ID          uuid.UUID
	UserID      uuid.UUID
	Kind        string
	Name        string
	SecretEnc   []byte
	SecretKeyID []byte
	LastStep    int64
	ConfirmedAt *time.Time
	CreatedAt   time.Time
	LastUsedAt  *time.Time
}

// AccountNotice is a §7.4 notice.
type AccountNotice struct {
	ID        uuid.UUID
	Kind      string
	CreatedAt time.Time
}
