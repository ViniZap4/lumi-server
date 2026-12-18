// Package webhooks is the outbound side of the durable book event log
// (docs/SPEC-EVENTS.md, LUMI-347): subscriptions, the per-subscription
// fan-out with the visibility filter, at-least-once delivery signed with
// the Standard Webhooks scheme, the SSRF destination guard, and the pull
// API over the same log.
//
// Security rules, all of them named in SPEC-EVENTS §13:
//   - payloads carry ids, key names and op names only (the `ids` scope);
//     no path, title, frontmatter value or body is ever sent, and nothing
//     sent is stored: the payload is rendered at send time;
//   - an event under any restricted folder (its path, its old path or the
//     note's current path) is never delivered;
//   - the subscription owner must still hold note.read and webhook.manage
//     at fan-out and at send, or the subscription is disabled;
//   - destinations are https, public addresses only (vetted once, the
//     vetted IP dialled), no redirects, bounded time and bytes;
//   - URLs and secrets are sealed with LUMI_SECRET_KEY (fail closed);
//   - agent (`lpk_`) tokens never reach a webhook route (hard floor).
package webhooks

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Subscription statuses and disabled reasons (§3).
const (
	StatusActive   = "active"
	StatusPaused   = "paused"
	StatusDisabled = "disabled"

	ReasonFailing         = "failing"
	ReasonOwnerLostAccess = "owner_lost_access"
	ReasonGone            = "gone"
	ReasonAdmin           = "admin"
	ReasonPolicy          = "policy"
)

// Subscription levels.
const (
	LevelBook = "book"
	LevelOrg  = "org"
)

// Delivery states.
const (
	StatePending = "pending"
	StateOK      = "ok"
	StateDead    = "dead"
	StateDropped = "dropped"
)

// ScopeIDs is the only v1 scope (§2.3, §14 Q2).
const ScopeIDs = "ids"

// Limits (§3).
const (
	MaxPerBook   = 10
	MaxPerServer = 500
	MaxURLBytes  = 2048
	// MaxDeliveriesListed is the book UI's delivery list (§11).
	MaxDeliveriesListed = 100
)

// Filter narrows a subscription (§3): a book-relative folder prefix and
// `lumi:` kinds.
type Filter struct {
	Prefix string   `json:"prefix,omitempty"`
	Kinds  []string `json:"kinds,omitempty"`
}

// Subscription is one webhook_subscriptions row. URLEnc and the secrets
// stay sealed; the URL is opened only to send.
type Subscription struct {
	ID              uuid.UUID
	Level           string
	VaultID         *uuid.UUID
	OwnerID         uuid.UUID
	URLEnc          []byte
	URLHost         string
	URLMasked       string
	Types           []string
	Filter          Filter
	Scope           string
	Ordered         bool
	SecretEnc       []byte
	SecretPrevEnc   []byte
	SecretPrevUntil *time.Time
	Status          string
	DisabledReason  string
	SubSeq          int64
	LastEventSeq    int64
	FailingSince    *time.Time
	LastSuccessAt   *time.Time
	CreatedBy       *uuid.UUID
	CreatedAt       time.Time
}

// Delivery is one webhook_deliveries row (no payload, ever).
type Delivery struct {
	ID             int64
	SubscriptionID uuid.UUID
	VaultID        *uuid.UUID
	EventSeq       int64
	EventID        string
	EventType      string
	SubSeq         int64
	State          string
	Attempts       int
	NextAttemptAt  time.Time
	// Retry is the wait before the next attempt of a pending row that
	// failed (FinishDelivery stamps NOW() + Retry on the database clock).
	Retry      time.Duration
	LastStatus *int
	LastError  string
	LatencyMS  *int
	CreatedAt  time.Time
	UpdatedAt  time.Time
	// Host and Owner are the subscription's destination host and owner
	// (ClaimDue fills them, so the slots are tried before a worker is
	// taken).
	Host  string
	Owner uuid.UUID
}

// ClaimCaps bound one claim (§7.4): no host or book past its share of
// the pool, and none already at its cap here.
type ClaimCaps struct {
	PerHost   int
	BusyHosts []string
	PerBook   int
	BusyBooks []uuid.UUID
	// PerOwner caps the subscription owner (the accountable principal):
	// many books of one person never take the pool either.
	PerOwner   int
	BusyOwners []uuid.UUID
}

// PlannedDelivery is a fan-out decision: the event gets the next sub_seq.
type PlannedDelivery struct {
	EventSeq  int64
	EventID   string
	EventType string
}

// Stats are the server-wide counts of the admin view (§11).
type Stats struct {
	Subscriptions map[string]int `json:"subscriptions"`
	Deliveries    map[string]int `json:"deliveries"`
	// OldestPendingSeconds is the age of the oldest pending delivery.
	OldestPendingSeconds int64 `json:"oldest_pending_seconds"`
}

// SubStats are one subscription's counts (the admin row and the book UI).
type SubStats struct {
	Pending     int
	Dead        int
	OK24h       int
	Finished24h int
}

// bookTypes are the event types a book subscription may name (§2.3);
// webhook.ping is always sent (verification and Test), actor.erased is
// always delivered to a subscription (§10).
var bookTypes = []string{
	domain.EventNoteCreated, domain.EventNoteUpdated, domain.EventNoteMoved, domain.EventNoteDeleted,
	domain.EventFilePut, domain.EventFileDeleted,
	domain.EventChangesetApplied, domain.EventChangesetReverted,
	domain.EventCommentAdded, domain.EventIssueChanged,
	domain.EventVaultUpdated, domain.EventVaultDeleted,
}

// orgTypes are the admin-domain metadata types of an org subscription
// (§2.3, §6.2): never a note event.
var orgTypes = []string{"book.created", "book.deleted", "book.kind_changed", "grant.changed", "group.changed", "member.changed"}

// DefaultTypes is a new book subscription's types (§3).
var DefaultTypes = []string{"note.*", domain.EventIssueChanged}

// ValidTypes checks a subscription's types for its level: each entry is a
// known type or a `family.*` glob that names at least one; an org
// subscription takes admin-domain metadata only (W14).
func ValidTypes(level string, types []string) bool {
	if len(types) == 0 || len(types) > 32 {
		return false
	}
	known := bookTypes
	if level == LevelOrg {
		known = orgTypes
	}
	for _, t := range types {
		ok := false
		for _, k := range known {
			if globMatch(t, k) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// globMatch: an exact type, or `family.*` for every type of the family.
func globMatch(pattern, typ string) bool {
	if pattern == typ {
		return true
	}
	fam, ok := strings.CutSuffix(pattern, ".*")
	return ok && fam != "" && !strings.ContainsAny(fam, "*.") && strings.HasPrefix(typ, fam+".")
}

// TypeMatches reports whether a subscription wants an event type.
// actor.erased always matches (receivers must be able to scrub, §10).
func TypeMatches(types []string, typ string) bool {
	if typ == domain.EventActorErased {
		return true
	}
	for _, p := range types {
		if globMatch(p, typ) {
			return true
		}
	}
	return false
}

// NormalizePrefix validates a filter prefix: book-relative, no `..`,
// ending in "/" ("" = none).
func NormalizePrefix(p string) (string, bool) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", true
	}
	p = strings.TrimPrefix(p, "/")
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	if len(p) > 1024 || strings.Contains(p, "\\") || strings.HasPrefix(p, ".") {
		return "", false
	}
	for _, seg := range strings.Split(strings.TrimSuffix(p, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
	}
	return p, true
}

// FilterJSON is the stored form of a filter.
func (f Filter) FilterJSON() []byte {
	b, _ := json.Marshal(f)
	return b
}
