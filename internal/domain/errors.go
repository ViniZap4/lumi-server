package domain

import (
	"errors"
	"fmt"
	"math"
	"time"
)

// Sentinel errors. HTTP layer maps these to status codes; service layer wraps
// them with %w. Never return raw infrastructure errors to handlers.
var (
	ErrNotFound           = errors.New("not found")
	ErrConflict           = errors.New("conflict")
	ErrValidation         = errors.New("validation failed")
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrUnauthorized       = errors.New("unauthorized")
	ErrForbidden          = errors.New("forbidden")
	// ErrExchangeRevoked: an exchange session's client, key or provider
	// was revoked before its insert (docs/SPEC-ENTERPRISE.md §9.12.9).
	ErrExchangeRevoked   = errors.New("exchange client revoked")
	ErrCapabilityMissing = errors.New("capability missing")
	ErrConsentRequired   = errors.New("consent required")
	ErrSoleAdminVaults   = errors.New("user is sole admin of one or more vaults")
	ErrTokenExpired      = errors.New("token expired")
	ErrTokenInvalid      = errors.New("token invalid")
	ErrInviteExpired     = errors.New("invite expired")
	ErrInviteExhausted   = errors.New("invite exhausted")
	ErrInviteRevoked     = errors.New("invite revoked")
	ErrPathEscape        = errors.New("path escapes allowed root")
	ErrSeedRoleProtected = errors.New("seed role cannot be modified or deleted")
	ErrRateLimited       = errors.New("rate limited")
	ErrTLSRequired       = errors.New("TLS required")
	ErrResyncRequired    = errors.New("resync required")
	ErrAccountLocked     = errors.New("account locked")
)

// AccountLockedError refuses a login whose password was RIGHT but whose
// account is under the persistent lockout. Only a caller that proved the
// password learns of the lock; a wrong password during a lock stays
// ErrInvalidCredentials (no username or lock oracle). HTTP layers answer
// 423 {"error":"account_locked","retry_after":<s>} with Retry-After.
type AccountLockedError struct {
	RetryAfter time.Duration
}

func (e *AccountLockedError) Error() string { return "account locked" }
func (e *AccountLockedError) Unwrap() error { return ErrAccountLocked }

// RetryAfterSeconds is RetryAfter rounded up, at least 1.
func (e *AccountLockedError) RetryAfterSeconds() int {
	s := int(math.Ceil(e.RetryAfter.Seconds()))
	if s < 1 {
		s = 1
	}
	return s
}

// ErrMirrorReadOnly refuses a write to a vault this server only mirrors
// (docs/SPEC-ESPELHO-SELADO.md §A6). It is an ErrForbidden; HTTP layers
// answer 403 {"error":"mirror_read_only"}.
var ErrMirrorReadOnly = fmt.Errorf("%w: mirror_read_only", ErrForbidden)

// ErrMirrorUnsupported refuses a mirror invite to a follower that cannot
// sign the v2 accept (it would join as a writable replica).
var ErrMirrorUnsupported = fmt.Errorf("%w: mirror_unsupported", ErrConflict)

// ResyncRequiredError is returned by a change-log read whose cursor is
// below the vault's tombstone floor: deletions it would need were pruned.
// Head is the vault head to resume from after a full listing.
type ResyncRequiredError struct {
	Head int64
}

func (e *ResyncRequiredError) Error() string { return "resync required" }
func (e *ResyncRequiredError) Unwrap() error { return ErrResyncRequired }

// CodedError is a refusal with a stable wire code and its HTTP status
// (the enterprise routes of docs/SPEC-ENTERPRISE.md answer
// {"error":"<code>"}). Base is the sentinel it wraps for errors.Is.
type CodedError struct {
	Status int
	Code   string
	Detail string
	Base   error
}

func (e *CodedError) Error() string {
	if e.Detail != "" {
		return e.Code + ": " + e.Detail
	}
	return e.Code
}
func (e *CodedError) Unwrap() error { return e.Base }

// WithDetail returns a copy carrying a human-readable detail.
func (e *CodedError) WithDetail(d string) *CodedError {
	c := *e
	c.Detail = d
	return &c
}

// Enterprise refusals (docs/SPEC-ENTERPRISE.md).
var (
	ErrLastOrgOwner     = &CodedError{Status: 409, Code: "last_org_owner", Base: ErrConflict}
	ErrLastGroupOwner   = &CodedError{Status: 409, Code: "last_group_owner", Base: ErrConflict}
	ErrOrgRequired      = &CodedError{Status: 422, Code: "org_required", Base: ErrValidation}
	ErrOrgExists        = &CodedError{Status: 409, Code: "org_exists", Base: ErrConflict}
	ErrOrgInUse         = &CodedError{Status: 409, Code: "org_in_use", Base: ErrConflict}
	ErrBookKind         = &CodedError{Status: 409, Code: "book_kind", Base: ErrConflict}
	ErrFederatedBook    = &CodedError{Status: 409, Code: "federated", Base: ErrConflict}
	ErrGroupDepth       = &CodedError{Status: 409, Code: "group_depth", Base: ErrConflict}
	ErrGroupCycle       = &CodedError{Status: 409, Code: "group_cycle", Base: ErrConflict}
	ErrGroupHasChildren = &CodedError{Status: 409, Code: "group_has_children", Base: ErrConflict}
	ErrGroupOwnsBooks   = &CodedError{Status: 409, Code: "group_owns_books", Base: ErrConflict}
	ErrGroupExists      = &CodedError{Status: 409, Code: "group_exists", Base: ErrConflict}
	ErrUnknownGroup     = &CodedError{Status: 422, Code: "unknown_group", Base: ErrValidation}
	ErrUnknownRole      = &CodedError{Status: 422, Code: "unknown_role", Base: ErrValidation}
	ErrStepUpRequired   = &CodedError{Status: 428, Code: "step_up_required", Base: ErrForbidden}
	// ErrSessionRequired: the change needs a person, not an API token.
	ErrSessionRequired = &CodedError{Status: 403, Code: "session_required", Base: ErrForbidden}
	ErrSelfAction      = &CodedError{Status: 409, Code: "self_action", Base: ErrConflict}
	ErrVaultArchived   = &CodedError{Status: 423, Code: "vault_archived", Base: ErrConflict}
	ErrOrgForbidden    = &CodedError{Status: 403, Code: "forbidden", Base: ErrForbidden}
	ErrReadOnlyBook    = &CodedError{Status: 403, Code: "read_only_book", Base: ErrForbidden}
)

// Federation v2 refusals (docs/SPEC-ENTERPRISE.md §14, wave E6).
var (
	// ErrFingerprintMismatch: the key a peer presents is not the one the
	// admin compared out of band.
	ErrFingerprintMismatch = &CodedError{Status: 409, Code: "fingerprint_mismatch", Base: ErrConflict}
	// ErrTrustExists: the url already has a live trust (PATCH or revoke it).
	ErrTrustExists = &CodedError{Status: 409, Code: "trust_exists", Base: ErrConflict}
	// ErrTrustRequired: a remote_* subject names a peer without a live
	// trust of the needed level.
	ErrTrustRequired = &CodedError{Status: 422, Code: "trust_required", Base: ErrValidation}
	// ErrSubjectNotAllowed: a remote_* subject outside the trust's
	// allowed_subjects.
	ErrSubjectNotAllowed = &CodedError{Status: 422, Code: "subject_not_allowed", Base: ErrValidation}
	// ErrPeerKeyMismatch: the peer's key is not the pinned one.
	ErrPeerKeyMismatch = &CodedError{Status: 403, Code: "peer_key_mismatch", Base: ErrForbidden}
)
