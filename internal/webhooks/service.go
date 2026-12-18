package webhooks

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/secretbox"
	"github.com/ViniZap4/lumi-server/internal/specops/events"
)

// Audit actions (§3, §4, §7.3, §11).
const (
	ActionCreate       = "webhook.create"
	ActionUpdate       = "webhook.update"
	ActionDelete       = "webhook.delete"
	ActionRotate       = "webhook.rotate"
	ActionTest         = "webhook.test"
	ActionRedrive      = "webhook.redrive"
	ActionDisable      = "webhook.disable" // the server disabled it (failing, gone, owner lost access, policy)
	ActionAdminPause   = "webhook.admin.pause"
	ActionAdminResume  = "webhook.admin.resume"
	ActionAdminDisable = "webhook.admin.disable"
	ActionAdminDelete  = "webhook.admin.delete"
	ActionEventLog     = "events.log"
)

// Feed notice reasons.
const (
	NoticeCreated  = "webhook_created"
	NoticeDisabled = "webhook_disabled"
)

// Refusals with stable codes (§3, §5, §8).
var (
	ErrSecretKeyMissing   = &domain.CodedError{Status: 409, Code: "secret_key_missing", Base: domain.ErrConflict}
	ErrLimit              = &domain.CodedError{Status: 409, Code: "webhook_limit", Base: domain.ErrConflict}
	ErrInvalidScope       = &domain.CodedError{Status: 422, Code: "invalid_scope", Base: domain.ErrValidation}
	ErrInvalidTypes       = &domain.CodedError{Status: 422, Code: "invalid_types", Base: domain.ErrValidation}
	ErrInvalidFilter      = &domain.CodedError{Status: 422, Code: "invalid_filter", Base: domain.ErrValidation}
	ErrEndpointUnverified = &domain.CodedError{Status: 422, Code: "endpoint_unverified", Base: domain.ErrValidation}
	ErrDestination        = errBlockedCoded
	ErrEventsDisabled     = &domain.CodedError{Status: 409, Code: "events_disabled", Base: domain.ErrConflict}
	ErrOverlap            = &domain.CodedError{Status: 422, Code: "invalid_overlap", Base: domain.ErrValidation}
	ErrPersonalBook       = &domain.CodedError{Status: 403, Code: "personal_book", Base: domain.ErrForbidden}
)

// ErrDisabled: webhooks are off on this server (LUMI_WEBHOOKS_ENABLED).
var ErrDisabled = domain.ErrNotFound

// ResyncError is a pull below the log floor (410 resync_required).
type ResyncError struct{ Head int64 }

func (e *ResyncError) Error() string { return "resync_required" }

// Store is the persistence of subscriptions, deliveries and the log
// (*pg.WebhookStore).
type Store interface {
	CountSubscriptions(ctx context.Context, vaultID uuid.UUID) (book, server int, err error)
	InsertSubscription(ctx context.Context, s Subscription) error
	GetSubscription(ctx context.Context, id uuid.UUID) (Subscription, error)
	ListSubscriptions(ctx context.Context, vaultID *uuid.UUID, status string) ([]Subscription, error)
	UpdateSubscription(ctx context.Context, s Subscription) error
	// SetStatus changes the status; resume moves the fan-out watermark to
	// the head (no flood of what happened while disabled); dropPending
	// turns pending deliveries into dropped.
	SetStatus(ctx context.Context, id uuid.UUID, status, reason string, resume, dropPending bool) error
	DeleteSubscription(ctx context.Context, id uuid.UUID) error
	SetSecrets(ctx context.Context, id uuid.UUID, cur, prev []byte, prevUntil *time.Time) error
	ExpirePrevSecrets(ctx context.Context, now time.Time) (int64, error)
	SubStats(ctx context.Context, ids []uuid.UUID, since time.Time) (map[uuid.UUID]SubStats, error)

	SetEventLog(ctx context.Context, vaultID uuid.UUID, on bool) error
	EventLogState(ctx context.Context, vaultID uuid.UUID) (log, enabled bool, head, floor int64, err error)
	EventsAfter(ctx context.Context, vaultID uuid.UUID, after int64, limit int) ([]domain.BookEvent, error)
	Event(ctx context.Context, vaultID uuid.UUID, seq int64) (domain.BookEvent, error)
	NotePaths(ctx context.Context, vaultID uuid.UUID, ids []string) (map[string]string, error)
	NoteKinds(ctx context.Context, vaultID uuid.UUID, ids []string) (map[string]string, error)
	VaultInfo(ctx context.Context, vaultID uuid.UUID) (kind string, owner uuid.UUID, err error)
	OrgHosts(ctx context.Context) ([]string, error)

	FanOutCandidates(ctx context.Context, limit int) ([]Subscription, error)
	CommitFanOut(ctx context.Context, subID uuid.UUID, expect, watermark int64, planned []PlannedDelivery) error
	// ClaimDue, FinishDelivery and Postpone read and stamp next_attempt_at
	// on the database clock only (NOW()), never the app's: a skew between
	// replicas never sends early or twice.
	// ClaimDue takes at most caps.PerHost rows of any host and
	// caps.PerBook of any book, and none of the busy hosts or books.
	ClaimDue(ctx context.Context, lease time.Duration, limit int, caps ClaimCaps) ([]Delivery, error)
	FinishDelivery(ctx context.Context, d Delivery) error
	Postpone(ctx context.Context, id int64, wait time.Duration) error
	// OwnerActive reports that the account exists and is not disabled.
	OwnerActive(ctx context.Context, userID uuid.UUID) (bool, error)
	ListDeliveries(ctx context.Context, subID uuid.UUID, limit int) ([]Delivery, error)
	Redeliver(ctx context.Context, subID uuid.UUID, deliveryID int64) error
	Redrive(ctx context.Context, subID uuid.UUID, from, to *int64) (int64, error)
	DeadCount(ctx context.Context, subID uuid.UUID) (int, error)
	MarkSubscriptionResult(ctx context.Context, subID uuid.UUID, ok bool, at time.Time) error
	Prune(ctx context.Context, eventsBefore, deliveriesBefore time.Time) (events, deliveries int64, err error)
	Stats(ctx context.Context, now time.Time) (Stats, error)
}

// Access answers a user's role in a book (capguard.Resolver).
type Access interface {
	RoleForUser(ctx context.Context, vaultID, userID uuid.UUID) (domain.Role, error)
}

// Rules are a book's restricted-folder rules (*folders.Service).
type Rules interface {
	Rules(ctx context.Context, vaultID uuid.UUID) ([]*folders.Rule, error)
}

// Notifier sends feed notices (*feed.Broker and the org service).
type Notifier interface {
	NoticeBookAdmins(ctx context.Context, vaultID, actor uuid.UUID, reason string)
	Notice(vaultID uuid.UUID, users []uuid.UUID, reason string, actor uuid.UUID)
}

// Auditor records audit entries (*pg.AuditStore).
type Auditor interface {
	Record(ctx context.Context, e domain.AuditEntry) error
}

// Config is the server's webhook configuration.
type Config struct {
	// Enabled is LUMI_WEBHOOKS_ENABLED (default false): off, the routes
	// answer 404 and nothing is sent (pending rows stay).
	Enabled bool
	// Workers is LUMI_WEBHOOK_WORKERS (default 8: a book or an owner gets
	// a quarter, 2 sends in flight).
	Workers int
	// Retention is LUMI_EVENTS_RETENTION (7–90 d, default 30 d).
	Retention time.Duration
	// DeliveryRetention keeps ok, dead and dropped rows (14 d).
	DeliveryRetention time.Duration
	Policy            Policy
	// RefKey keys file_ref (derived from LUMI_SECRET_KEY).
	RefKey []byte
}

// Service is the webhook layer.
type Service struct {
	store  Store
	box    *secretbox.Box
	sender *Sender
	access Access
	rules  Rules
	notify Notifier
	audit  Auditor
	cfg    Config
	log    zerolog.Logger
	now    func() time.Time
	rand   func() float64
	wake   chan struct{}
	limits *limiter
	owners ownerQueue
	tests  testGate
	// workers is the send pool (LUMI_WEBHOOK_WORKERS slots); inflight
	// counts the sends started.
	workers  chan struct{}
	inflight sync.WaitGroup
	// sendCtx outlives the dispatcher's context: a shutdown lets sends
	// finish for ShutdownGrace, then stopSends cuts the rest.
	sendCtx   context.Context
	stopSends context.CancelFunc
	grace     time.Duration
}

// testGate spaces the manual pings of one subscription (§3 "test"): one
// per TestEvery, so a test button is not a way to hammer a receiver.
type testGate struct {
	mu   sync.Mutex
	last map[uuid.UUID]time.Time
}

// TestEvery is the least time between two tests of one subscription.
const TestEvery = 10 * time.Second

// ErrTestRateLimited refuses a test inside TestEvery of the last one.
var ErrTestRateLimited = &domain.CodedError{Status: 429, Code: "rate_limited", Base: domain.ErrRateLimited}

func (g *testGate) allow(id uuid.UUID, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.last == nil {
		g.last = map[uuid.UUID]time.Time{}
	}
	if t, ok := g.last[id]; ok && now.Sub(t) < TestEvery {
		return false
	}
	for k, t := range g.last {
		if now.Sub(t) >= TestEvery {
			delete(g.last, k)
		}
	}
	g.last[id] = now
	return true
}

// NewService builds the service.
func NewService(store Store, box *secretbox.Box, access Access, rules Rules, audit Auditor, cfg Config, log zerolog.Logger) *Service {
	if cfg.Workers <= 0 {
		cfg.Workers = DefaultWorkers
	}
	if cfg.Retention <= 0 {
		cfg.Retention = 30 * 24 * time.Hour
	}
	if cfg.DeliveryRetention <= 0 {
		cfg.DeliveryRetention = 14 * 24 * time.Hour
	}
	sendCtx, stopSends := context.WithCancel(context.Background())
	return &Service{
		sendCtx: sendCtx, stopSends: stopSends, grace: shutdownGrace,
		store: store, box: box, sender: NewSender(cfg.Policy), access: access, rules: rules, audit: audit,
		cfg: cfg, log: log, now: time.Now, rand: randFloat, wake: make(chan struct{}, 1), limits: newLimiter(),
		owners:  ownerQueue{books: map[uuid.UUID]bool{}, wake: make(chan struct{}, 1)},
		workers: make(chan struct{}, cfg.Workers),
	}
}

// SetNotifier wires the feed notices.
func (s *Service) SetNotifier(n Notifier) { s.notify = n }

// SetSender replaces the sender (tests).
func (s *Service) SetSender(x *Sender) { s.sender = x }

// DefaultWorkers is the send pool without LUMI_WEBHOOK_WORKERS.
const DefaultWorkers = 8

// shutdownGrace is how long a shutdown waits for sends in flight.
const shutdownGrace = 5 * time.Second

// SetShutdownGrace replaces the shutdown grace (tests).
func (s *Service) SetShutdownGrace(d time.Duration) { s.grace = d }

// SetClock replaces the clock (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// Enabled reports LUMI_WEBHOOKS_ENABLED.
func (s *Service) Enabled() bool { return s.cfg.Enabled }

// Actor is who calls (a session user; agents never reach these routes).
type Actor struct {
	UserID uuid.UUID
	StepUp bool
	IP     string
	UA     string
}

func (s *Service) record(ctx context.Context, a *Actor, vaultID *uuid.UUID, action string, payload map[string]any) {
	if s.audit == nil {
		return
	}
	b, _ := json.Marshal(payload)
	e := domain.AuditEntry{VaultID: vaultID, Action: action, Payload: b}
	if a != nil {
		u := a.UserID
		e.UserID = &u
		if a.IP != "" {
			ip := a.IP
			e.IP = &ip
		}
		if a.UA != "" {
			ua := a.UA
			e.UserAgent = &ua
		}
	}
	if err := s.audit.Record(ctx, e); err != nil {
		s.log.Warn().Err(err).Str("action", action).Msg("webhooks: audit")
	}
}

// ---- secrets ----------------------------------------------------------------------------

const table = "webhook_subscriptions"

func (s *Service) seal(id uuid.UUID, column string, plain []byte) ([]byte, error) {
	sealed, _, err := s.box.Seal(secretbox.AAD{Table: table, Row: id.String(), Column: column}, plain)
	if errors.Is(err, secretbox.ErrNoKey) {
		return nil, ErrSecretKeyMissing
	}
	return sealed, err
}

func (s *Service) open(id uuid.UUID, column string, sealed []byte) ([]byte, error) {
	return s.box.Open(secretbox.AAD{Table: table, Row: id.String(), Column: column}, sealed, nil)
}

// newSecret mints 32 random bytes and their `whsec_` form.
func newSecret() ([]byte, string) {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return k, events.SecretPrefix + base64.StdEncoding.EncodeToString(k)
}

// keys opens the active signing keys, newest first (two during a
// rotation overlap, §4).
func (s *Service) keys(sub Subscription, now time.Time) ([][]byte, error) {
	cur, err := s.open(sub.ID, "secret_enc", sub.SecretEnc)
	if err != nil {
		return nil, err
	}
	out := [][]byte{cur}
	if len(sub.SecretPrevEnc) > 0 && sub.SecretPrevUntil != nil && now.Before(*sub.SecretPrevUntil) {
		if prev, err := s.open(sub.ID, "secret_prev_enc", sub.SecretPrevEnc); err == nil {
			out = append(out, prev)
		}
	}
	return out, nil
}

// ---- subscriptions ------------------------------------------------------------------------

// CreateInput is the body of POST /api/vaults/:vault/webhooks.
type CreateInput struct {
	URL     string   `json:"url"`
	Types   []string `json:"types"`
	Filter  *Filter  `json:"filter"`
	Scope   string   `json:"scope"`
	Ordered bool     `json:"ordered"`
}

// SubView is a subscription as the API shows it: the host and a masked
// path, never the URL or a secret.
type SubView struct {
	ID             uuid.UUID  `json:"id"`
	VaultID        *uuid.UUID `json:"vault_id,omitempty"`
	OwnerID        uuid.UUID  `json:"owner_id"`
	Host           string     `json:"host"`
	URL            string     `json:"url_masked"`
	Types          []string   `json:"types"`
	Filter         Filter     `json:"filter"`
	Scope          string     `json:"scope"`
	Ordered        bool       `json:"ordered"`
	Status         string     `json:"status"`
	DisabledReason string     `json:"disabled_reason,omitempty"`
	SubSeq         int64      `json:"sub_seq"`
	LastSuccessAt  *time.Time `json:"last_success_at,omitempty"`
	FailingSince   *time.Time `json:"failing_since,omitempty"`
	Rotating       bool       `json:"rotating"`
	CreatedAt      time.Time  `json:"created_at"`
	Pending        int        `json:"pending"`
	Dead           int        `json:"dead"`
	// SuccessRate24h is ok / finished over the last 24 h (null: none).
	SuccessRate24h *float64 `json:"success_rate_24h"`
}

func (s *Service) views(ctx context.Context, subs []Subscription) []SubView {
	ids := make([]uuid.UUID, len(subs))
	for i, x := range subs {
		ids[i] = x.ID
	}
	st, _ := s.store.SubStats(ctx, ids, s.now().Add(-24*time.Hour))
	out := make([]SubView, 0, len(subs))
	for _, x := range subs {
		v := SubView{ID: x.ID, VaultID: x.VaultID, OwnerID: x.OwnerID, Host: x.URLHost, URL: x.URLMasked,
			Types: x.Types, Filter: x.Filter, Scope: x.Scope, Ordered: x.Ordered, Status: x.Status,
			DisabledReason: x.DisabledReason, SubSeq: x.SubSeq, LastSuccessAt: x.LastSuccessAt,
			FailingSince: x.FailingSince, CreatedAt: x.CreatedAt,
			Rotating: x.SecretPrevUntil != nil && s.now().Before(*x.SecretPrevUntil)}
		if c, ok := st[x.ID]; ok {
			v.Pending, v.Dead = c.Pending, c.Dead
			if c.Finished24h > 0 {
				r := float64(c.OK24h) / float64(c.Finished24h)
				v.SuccessRate24h = &r
			}
		}
		out = append(out, v)
	}
	return out
}

// Created is the answer of a creation or a rotation: the secret is shown
// once.
type Created struct {
	Subscription SubView `json:"subscription"`
	Secret       string  `json:"secret"`
}

func (s *Service) policy(ctx context.Context) Policy {
	p := s.cfg.Policy
	if hosts, err := s.store.OrgHosts(ctx); err == nil {
		p.OrgHosts = hosts
	}
	return p
}

func (s *Service) checkInput(level string, in *CreateInput) error {
	if in.Scope == "" {
		in.Scope = ScopeIDs
	}
	if in.Scope != ScopeIDs {
		return ErrInvalidScope
	}
	if len(in.Types) == 0 {
		in.Types = append([]string(nil), DefaultTypes...)
	}
	if !ValidTypes(level, in.Types) {
		return ErrInvalidTypes
	}
	if in.Filter != nil {
		p, ok := NormalizePrefix(in.Filter.Prefix)
		if !ok || len(in.Filter.Kinds) > 16 {
			return ErrInvalidFilter
		}
		for _, k := range in.Filter.Kinds {
			if k == "" || len(k) > 64 || strings.ContainsAny(k, " /\\") {
				return ErrInvalidFilter
			}
		}
		in.Filter.Prefix = p
	}
	return nil
}

// mayManage applies the personal-book rule (§6.1): only the owner of a
// personal book may hold its webhooks; no admin can.
func (s *Service) mayManage(ctx context.Context, vaultID, user uuid.UUID) error {
	kind, owner, err := s.store.VaultInfo(ctx, vaultID)
	if err != nil {
		return err
	}
	if kind == domain.KindPersonal && owner != user {
		return ErrPersonalBook
	}
	return nil
}

// verify sends the webhook.ping with a random challenge (§3): a 2xx whose
// body holds the challenge within 10 s, or the endpoint is unverified. A
// destination the guard refuses (address, name, resolution) is
// destination_blocked, with no detail.
func (s *Service) verify(ctx context.Context, sender *Sender, raw string, vaultID uuid.UUID, keys [][]byte) error {
	ch := make([]byte, 16)
	_, _ = rand.Read(ch)
	challenge := hex.EncodeToString(ch)
	now := s.now()
	id := "msg_ping_" + hex.EncodeToString(ch[:8])
	body := PingEnvelope(id, vaultID, challenge, now)
	ts := now.Unix()
	r := sender.Send(ctx, raw, id, ts, events.SignatureHeader(keys, id, ts, body), body, true)
	switch {
	case r.Error == "blocked" || r.Error == "dns":
		return ErrDestination
	case r.Status < 200 || r.Status >= 300 || !strings.Contains(string(r.Body), challenge):
		return ErrEndpointUnverified
	}
	return nil
}

// Create adds a book subscription (§3): webhook.manage and step-up are
// the handler's; the server must be enabled and hold LUMI_SECRET_KEY, the
// destination must pass the guard and answer the challenge.
func (s *Service) Create(ctx context.Context, a Actor, vaultID uuid.UUID, in CreateInput) (Created, error) {
	if !s.cfg.Enabled {
		return Created{}, ErrDisabled
	}
	if !s.box.Enabled() {
		return Created{}, ErrSecretKeyMissing
	}
	if err := s.mayManage(ctx, vaultID, a.UserID); err != nil {
		return Created{}, err
	}
	if err := s.checkInput(LevelBook, &in); err != nil {
		return Created{}, err
	}
	pol := s.policy(ctx)
	dest, err := pol.CheckURL(in.URL)
	if err != nil {
		return Created{}, ErrDestination
	}
	book, server, err := s.store.CountSubscriptions(ctx, vaultID)
	if err != nil {
		return Created{}, err
	}
	if book >= MaxPerBook || server >= MaxPerServer {
		return Created{}, ErrLimit
	}
	key, secret := newSecret()
	sender := *s.sender
	sender.Policy = pol
	if err := s.verify(ctx, &sender, in.URL, vaultID, [][]byte{key}); err != nil {
		return Created{}, err
	}
	id := uuid.New()
	urlEnc, err := s.seal(id, "url_enc", []byte(in.URL))
	if err != nil {
		return Created{}, err
	}
	secEnc, err := s.seal(id, "secret_enc", key)
	if err != nil {
		return Created{}, err
	}
	filter := Filter{}
	if in.Filter != nil {
		filter = *in.Filter
	}
	v := vaultID
	by := a.UserID
	sub := Subscription{ID: id, Level: LevelBook, VaultID: &v, OwnerID: a.UserID, URLEnc: urlEnc, URLHost: dest.Host,
		URLMasked: MaskURL(dest.URL), Types: in.Types, Filter: filter, Scope: in.Scope, Ordered: in.Ordered,
		SecretEnc: secEnc, Status: StatusActive, CreatedBy: &by, CreatedAt: s.now()}
	if err := s.store.InsertSubscription(ctx, sub); err != nil {
		return Created{}, err
	}
	// The responsibility notice (§10) is shown by every client before
	// this call; the audit records that it was part of the creation.
	s.record(ctx, &a, &v, ActionCreate, map[string]any{"webhook_id": id, "host": dest.Host, "types": in.Types,
		"scope": in.Scope, "responsibility_notice": true})
	if s.notify != nil {
		s.notify.NoticeBookAdmins(ctx, vaultID, a.UserID, NoticeCreated)
	}
	got, err := s.store.GetSubscription(ctx, id)
	if err != nil {
		return Created{}, err
	}
	s.Wake()
	return Created{Subscription: s.views(ctx, []Subscription{got})[0], Secret: secret}, nil
}

// bookSub loads a subscription of this book (not found otherwise: ids of
// other books are never confirmed).
func (s *Service) bookSub(ctx context.Context, vaultID, id uuid.UUID) (Subscription, error) {
	sub, err := s.store.GetSubscription(ctx, id)
	if err != nil {
		return Subscription{}, err
	}
	if sub.Level != LevelBook || sub.VaultID == nil || *sub.VaultID != vaultID {
		return Subscription{}, domain.ErrNotFound
	}
	return sub, nil
}

// List is the book's subscriptions.
func (s *Service) List(ctx context.Context, vaultID uuid.UUID) ([]SubView, error) {
	if !s.cfg.Enabled {
		return nil, ErrDisabled
	}
	subs, err := s.store.ListSubscriptions(ctx, &vaultID, "")
	if err != nil {
		return nil, err
	}
	return s.views(ctx, subs), nil
}

// Get is one subscription of the book.
func (s *Service) Get(ctx context.Context, vaultID, id uuid.UUID) (SubView, error) {
	if !s.cfg.Enabled {
		return SubView{}, ErrDisabled
	}
	sub, err := s.bookSub(ctx, vaultID, id)
	if err != nil {
		return SubView{}, err
	}
	return s.views(ctx, []Subscription{sub})[0], nil
}

// UpdateInput is PATCH: pause or resume, and the types and filter.
type UpdateInput struct {
	Status  *string   `json:"status"`
	Types   *[]string `json:"types"`
	Filter  *Filter   `json:"filter"`
	Ordered *bool     `json:"ordered"`
}

// Update pauses, resumes (re-verifying the endpoint, §7.3) or changes the
// types and filter.
func (s *Service) Update(ctx context.Context, a Actor, vaultID, id uuid.UUID, in UpdateInput) (SubView, error) {
	if !s.cfg.Enabled {
		return SubView{}, ErrDisabled
	}
	sub, err := s.bookSub(ctx, vaultID, id)
	if err != nil {
		return SubView{}, err
	}
	if err := s.mayManage(ctx, vaultID, a.UserID); err != nil {
		return SubView{}, err
	}
	changed := []string{}
	if in.Types != nil || in.Filter != nil || in.Ordered != nil {
		ci := CreateInput{Types: sub.Types, Filter: &sub.Filter, Scope: sub.Scope}
		if in.Types != nil {
			ci.Types = *in.Types
			changed = append(changed, "types")
		}
		if in.Filter != nil {
			f := *in.Filter
			ci.Filter = &f
			changed = append(changed, "filter")
		}
		if err := s.checkInput(LevelBook, &ci); err != nil {
			return SubView{}, err
		}
		sub.Types, sub.Filter = ci.Types, *ci.Filter
		if in.Ordered != nil {
			sub.Ordered = *in.Ordered
			changed = append(changed, "ordered")
		}
		if err := s.store.UpdateSubscription(ctx, sub); err != nil {
			return SubView{}, err
		}
	}
	if in.Status != nil && *in.Status != sub.Status {
		switch *in.Status {
		case StatusPaused:
			if sub.Status != StatusActive {
				return SubView{}, fmt.Errorf("%w: only an active subscription pauses", domain.ErrValidation)
			}
			if err := s.store.SetStatus(ctx, id, StatusPaused, "", false, false); err != nil {
				return SubView{}, err
			}
		case StatusActive:
			if err := s.resume(ctx, sub); err != nil {
				return SubView{}, err
			}
		default:
			return SubView{}, fmt.Errorf("%w: status is active or paused", domain.ErrValidation)
		}
		changed = append(changed, "status:"+*in.Status)
	}
	if len(changed) > 0 {
		s.record(ctx, &a, &vaultID, ActionUpdate, map[string]any{"webhook_id": id, "changed": changed})
	}
	return s.Get(ctx, vaultID, id)
}

// resume re-verifies a disabled subscription's endpoint first (§7.3).
func (s *Service) resume(ctx context.Context, sub Subscription) error {
	fromDisabled := sub.Status == StatusDisabled
	if fromDisabled {
		raw, err := s.open(sub.ID, "url_enc", sub.URLEnc)
		if err != nil {
			return err
		}
		keys, err := s.keys(sub, s.now())
		if err != nil {
			return err
		}
		sender := *s.sender
		sender.Policy = s.policy(ctx)
		if err := s.verify(ctx, &sender, string(raw), *sub.VaultID, keys); err != nil {
			return err
		}
	}
	if err := s.store.SetStatus(ctx, sub.ID, StatusActive, "", fromDisabled, false); err != nil {
		return err
	}
	s.Wake()
	return nil
}

// Delete removes a subscription with its secrets and deliveries.
func (s *Service) Delete(ctx context.Context, a Actor, vaultID, id uuid.UUID) error {
	if !s.cfg.Enabled {
		return ErrDisabled
	}
	sub, err := s.bookSub(ctx, vaultID, id)
	if err != nil {
		return err
	}
	if err := s.mayManage(ctx, vaultID, a.UserID); err != nil {
		return err
	}
	if err := s.store.DeleteSubscription(ctx, id); err != nil {
		return err
	}
	s.record(ctx, &a, &vaultID, ActionDelete, map[string]any{"webhook_id": id, "host": sub.URLHost})
	return nil
}

// Overlap bounds of a rotation (§4).
const (
	DefaultOverlap = 24 * time.Hour
	MinOverlap     = time.Hour
	MaxOverlap     = 7 * 24 * time.Hour
)

// Rotate mints a new secret (shown once); the old one stays valid for the
// overlap, and both signatures are sent meanwhile (§4).
func (s *Service) Rotate(ctx context.Context, a Actor, vaultID, id uuid.UUID, overlap time.Duration) (Created, error) {
	if !s.cfg.Enabled {
		return Created{}, ErrDisabled
	}
	if overlap == 0 {
		overlap = DefaultOverlap
	}
	if overlap < MinOverlap || overlap > MaxOverlap {
		return Created{}, ErrOverlap
	}
	sub, err := s.bookSub(ctx, vaultID, id)
	if err != nil {
		return Created{}, err
	}
	if err := s.mayManage(ctx, vaultID, a.UserID); err != nil {
		return Created{}, err
	}
	old, err := s.open(sub.ID, "secret_enc", sub.SecretEnc)
	if err != nil {
		return Created{}, err
	}
	key, secret := newSecret()
	cur, err := s.seal(sub.ID, "secret_enc", key)
	if err != nil {
		return Created{}, err
	}
	prev, err := s.seal(sub.ID, "secret_prev_enc", old)
	if err != nil {
		return Created{}, err
	}
	until := s.now().Add(overlap)
	if err := s.store.SetSecrets(ctx, sub.ID, cur, prev, &until); err != nil {
		return Created{}, err
	}
	s.record(ctx, &a, &vaultID, ActionRotate, map[string]any{"webhook_id": id, "overlap_seconds": int64(overlap / time.Second)})
	v, err := s.Get(ctx, vaultID, id)
	return Created{Subscription: v, Secret: secret}, err
}

// TestResult is the answer of "Testar" / "Test".
type TestResult struct {
	OK        bool   `json:"ok"`
	Status    int    `json:"status,omitempty"`
	Error     string `json:"error,omitempty"`
	LatencyMS int64  `json:"latency_ms"`
}

// Test sends a webhook.ping now (it is not logged and takes no sub_seq).
func (s *Service) Test(ctx context.Context, a Actor, vaultID, id uuid.UUID) (TestResult, error) {
	if !s.cfg.Enabled {
		return TestResult{}, ErrDisabled
	}
	sub, err := s.bookSub(ctx, vaultID, id)
	if err != nil {
		return TestResult{}, err
	}
	if !s.tests.allow(sub.ID, s.now()) {
		return TestResult{}, ErrTestRateLimited
	}
	// the test shares the per-host cap with deliveries, without waiting
	release := s.limits.tryHost(sub.URLHost)
	if release == nil {
		return TestResult{}, ErrTestRateLimited
	}
	defer release()
	raw, err := s.open(sub.ID, "url_enc", sub.URLEnc)
	if err != nil {
		return TestResult{}, err
	}
	keys, err := s.keys(sub, s.now())
	if err != nil {
		return TestResult{}, err
	}
	ch := make([]byte, 16)
	_, _ = rand.Read(ch)
	now := s.now()
	msg := "msg_ping_" + hex.EncodeToString(ch[:8])
	body := PingEnvelope(msg, vaultID, hex.EncodeToString(ch), now)
	sender := *s.sender
	sender.Policy = s.policy(ctx)
	r := sender.Send(ctx, string(raw), msg, now.Unix(), events.SignatureHeader(keys, msg, now.Unix(), body), body, false)
	s.record(ctx, &a, &vaultID, ActionTest, map[string]any{"webhook_id": id, "status": r.Status})
	out := TestResult{OK: r.Status >= 200 && r.Status < 300, Status: r.Status, Error: r.Error, LatencyMS: r.Latency.Milliseconds()}
	if r.Error == "dns" {
		out.Error = "blocked"
	}
	return out, nil
}

// DeliveryView is a delivery as the book UI lists it (never a payload).
type DeliveryView struct {
	ID        int64     `json:"id"`
	EventID   string    `json:"event_id"`
	Type      string    `json:"type"`
	SubSeq    int64     `json:"sub_seq"`
	State     string    `json:"state"`
	Attempts  int       `json:"attempts"`
	Status    *int      `json:"status,omitempty"`
	Error     string    `json:"error,omitempty"`
	LatencyMS *int      `json:"latency_ms,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Deliveries is the subscription's last 100 deliveries.
func (s *Service) Deliveries(ctx context.Context, vaultID, id uuid.UUID) ([]DeliveryView, error) {
	if !s.cfg.Enabled {
		return nil, ErrDisabled
	}
	if _, err := s.bookSub(ctx, vaultID, id); err != nil {
		return nil, err
	}
	ds, err := s.store.ListDeliveries(ctx, id, MaxDeliveriesListed)
	if err != nil {
		return nil, err
	}
	out := make([]DeliveryView, 0, len(ds))
	for _, d := range ds {
		out = append(out, DeliveryView{ID: d.ID, EventID: d.EventID, Type: d.EventType, SubSeq: d.SubSeq, State: d.State,
			Attempts: d.Attempts, Status: d.LastStatus, Error: d.LastError, LatencyMS: d.LatencyMS,
			CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt})
	}
	return out, nil
}

// Redeliver resets one delivery to pending (§7.3); visibility and erasure
// are re-checked at send.
func (s *Service) Redeliver(ctx context.Context, a Actor, vaultID, id uuid.UUID, did int64) error {
	if !s.cfg.Enabled {
		return ErrDisabled
	}
	if _, err := s.bookSub(ctx, vaultID, id); err != nil {
		return err
	}
	if err := s.store.Redeliver(ctx, id, did); err != nil {
		return err
	}
	s.record(ctx, &a, &vaultID, ActionRedrive, map[string]any{"webhook_id": id, "delivery_id": did})
	s.Wake()
	return nil
}

// Redrive resets the dead deliveries (optionally within a sub_seq range).
func (s *Service) Redrive(ctx context.Context, a Actor, vaultID, id uuid.UUID, from, to *int64) (int64, error) {
	if !s.cfg.Enabled {
		return 0, ErrDisabled
	}
	if _, err := s.bookSub(ctx, vaultID, id); err != nil {
		return 0, err
	}
	n, err := s.store.Redrive(ctx, id, from, to)
	if err != nil {
		return 0, err
	}
	s.record(ctx, &a, &vaultID, ActionRedrive, map[string]any{"webhook_id": id, "count": n})
	s.Wake()
	return n, nil
}

// ---- event log and pull API (§2.1, §5) ---------------------------------------------------

// LogState is the Integrations toggle's state.
type LogState struct {
	Log     bool  `json:"log"`
	Enabled bool  `json:"enabled"`
	Head    int64 `json:"head"`
	Floor   int64 `json:"floor"`
}

// EventLog reads the toggle.
func (s *Service) EventLog(ctx context.Context, vaultID uuid.UUID) (LogState, error) {
	l, e, h, f, err := s.store.EventLogState(ctx, vaultID)
	return LogState{Log: l, Enabled: e, Head: h, Floor: f}, err
}

// SetEventLog turns the pull log on or off (it starts from that point).
func (s *Service) SetEventLog(ctx context.Context, a Actor, vaultID uuid.UUID, on bool) (LogState, error) {
	if err := s.mayManage(ctx, vaultID, a.UserID); err != nil {
		return LogState{}, err
	}
	if err := s.store.SetEventLog(ctx, vaultID, on); err != nil {
		return LogState{}, err
	}
	s.record(ctx, &a, &vaultID, ActionEventLog, map[string]any{"on": on})
	return s.EventLog(ctx, vaultID)
}

// PullPage is GET /api/vaults/:vault/events.
type PullPage struct {
	Events []json.RawMessage `json:"events"`
	Head   int64             `json:"head"`
	More   bool              `json:"more"`
}

// Pull limits (§5).
const (
	PullDefault = 500
	PullMax     = 1000
)

// Pull answers the log after a cursor in seq order, filtered by the same
// visibility function as deliveries (restricted folders never appear);
// the envelope carries `seq` (the cursor) and never `sub_seq`.
func (s *Service) Pull(ctx context.Context, vaultID uuid.UUID, after int64, limit int) (PullPage, error) {
	if limit <= 0 {
		limit = PullDefault
	}
	limit = min(limit, PullMax)
	_, enabled, head, floor, err := s.store.EventLogState(ctx, vaultID)
	if err != nil {
		return PullPage{}, err
	}
	if !enabled {
		return PullPage{}, ErrEventsDisabled
	}
	if after < floor {
		return PullPage{}, &ResyncError{Head: head}
	}
	evs, err := s.store.EventsAfter(ctx, vaultID, after, limit+1)
	if err != nil {
		return PullPage{}, err
	}
	more := len(evs) > limit
	if more {
		evs = evs[:limit]
	}
	view, err := s.viewFor(ctx, vaultID, evs)
	if err != nil {
		return PullPage{}, err
	}
	out := PullPage{Events: []json.RawMessage{}, Head: head, More: more}
	for _, ev := range evs {
		dec, ok := Decide(ev, view)
		if !ok {
			continue
		}
		seq := ev.Seq
		out.Events = append(out.Events, Envelope(dec, vaultID, Cursor{Seq: &seq}, s.cfg.RefKey))
	}
	if more && len(evs) > 0 {
		// the page head is the last seq read, so `after=head` continues
		out.Head = evs[len(evs)-1].Seq
	}
	return out, nil
}

// viewFor loads the rules and the current paths and kinds of the notes
// the events name.
func (s *Service) viewFor(ctx context.Context, vaultID uuid.UUID, evs []domain.BookEvent) (View, error) {
	var rules []*folders.Rule
	if s.rules != nil {
		r, err := s.rules.Rules(ctx, vaultID)
		if err != nil {
			return View{}, err
		}
		rules = r
	}
	seen := map[string]bool{}
	var ids []string
	for _, ev := range evs {
		for _, id := range append([]string{ev.NoteID}, ev.NoteIDs...) {
			if id != "" && !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	paths, err := s.store.NotePaths(ctx, vaultID, ids)
	if err != nil {
		return View{}, err
	}
	kinds, err := s.store.NoteKinds(ctx, vaultID, ids)
	if err != nil {
		return View{}, err
	}
	return View{
		Rules:       rules,
		CurrentPath: func(id string) (string, bool) { p, ok := paths[id]; return p, ok },
		KindOf:      func(id string) string { return kinds[id] },
	}, nil
}

// ---- admin (§11) -------------------------------------------------------------------------

// AdminList is every subscription (optionally of one book or status).
func (s *Service) AdminList(ctx context.Context, vaultID *uuid.UUID, status string) ([]SubView, error) {
	subs, err := s.store.ListSubscriptions(ctx, vaultID, status)
	if err != nil {
		return nil, err
	}
	return s.views(ctx, subs), nil
}

// AdminAction is pause, resume or disable from the admin API.
func (s *Service) AdminAction(ctx context.Context, actorUser *uuid.UUID, tokenID *uuid.UUID, ip string, id uuid.UUID, action string) error {
	sub, err := s.store.GetSubscription(ctx, id)
	if err != nil {
		return err
	}
	var audit string
	switch action {
	case "pause":
		if sub.Status != StatusActive {
			return fmt.Errorf("%w: only an active subscription pauses", domain.ErrValidation)
		}
		err, audit = s.store.SetStatus(ctx, id, StatusPaused, "", false, false), ActionAdminPause
	case "resume":
		err, audit = s.resume(ctx, sub), ActionAdminResume
	case "disable":
		// a disabled subscription resumes from the head: its pending rows
		// would never be sent, so they are dropped now
		err, audit = s.store.SetStatus(ctx, id, StatusDisabled, ReasonAdmin, false, true), ActionAdminDisable
	default:
		return fmt.Errorf("%w: unknown action", domain.ErrValidation)
	}
	if err != nil {
		return err
	}
	s.adminAudit(ctx, actorUser, tokenID, ip, sub, audit)
	return nil
}

// AdminDelete removes a subscription from the admin API.
func (s *Service) AdminDelete(ctx context.Context, actorUser *uuid.UUID, tokenID *uuid.UUID, ip string, id uuid.UUID) error {
	sub, err := s.store.GetSubscription(ctx, id)
	if err != nil {
		return err
	}
	if err := s.store.DeleteSubscription(ctx, id); err != nil {
		return err
	}
	s.adminAudit(ctx, actorUser, tokenID, ip, sub, ActionAdminDelete)
	return nil
}

func (s *Service) adminAudit(ctx context.Context, user, token *uuid.UUID, ip string, sub Subscription, action string) {
	payload := map[string]any{"webhook_id": sub.ID, "host": sub.URLHost}
	if token != nil {
		payload["admin_token_id"] = *token
	}
	var a *Actor
	if user != nil {
		a = &Actor{UserID: *user, IP: ip}
	}
	s.record(ctx, a, sub.VaultID, action, payload)
	// the owner and the book Admins are told (§11)
	if s.notify != nil && sub.VaultID != nil {
		actor := uuid.Nil
		if user != nil {
			actor = *user
		}
		s.notify.Notice(*sub.VaultID, []uuid.UUID{sub.OwnerID}, NoticeDisabled, actor)
		s.notify.NoticeBookAdmins(ctx, *sub.VaultID, actor, NoticeDisabled)
	}
}

// AdminStats is the server-wide counts.
func (s *Service) AdminStats(ctx context.Context) (Stats, error) { return s.store.Stats(ctx, s.now()) }
