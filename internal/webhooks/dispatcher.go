package webhooks

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/events"
)

// Dispatcher cadence (§7.1, §7.4).
const (
	fanOutBatch   = 500
	claimBatch    = 32
	claimLease    = 2 * time.Minute
	backstopEvery = 5 * time.Second
	pruneEvery    = time.Hour
	// Per-subscription rate (§7.4): 20 events/s, burst 100; excess waits.
	rateEvery = 50 * time.Millisecond
	rateBurst = 100
	// perHost is the cap of concurrent requests per destination host.
	perHost = 2
)

func randFloat() float64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return float64(binary.BigEndian.Uint64(b[:])>>11) / float64(1<<53)
}

// Wake nudges the dispatcher (a NOTIFY on lumi_events, a create, a
// redrive).
func (s *Service) Wake() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// OwnerCheck answers whether a subscription's owner may still receive
// its book's events (§9): note.read and webhook.manage, and on a personal
// book only its owner.
func (s *Service) OwnerCheck(ctx context.Context, sub Subscription) (bool, error) {
	if sub.VaultID == nil {
		return false, nil
	}
	role, err := s.access.RoleForUser(ctx, *sub.VaultID, sub.OwnerID)
	if errors.Is(err, domain.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !role.Capabilities.Has(domain.CapNoteRead) || !role.Capabilities.Has(domain.CapWebhookManage) {
		return false, nil
	}
	kind, owner, err := s.store.VaultInfo(ctx, *sub.VaultID)
	if errors.Is(err, domain.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return kind != domain.KindPersonal || owner == sub.OwnerID, nil
}

// disable turns a subscription off for a server reason, drops its pending
// deliveries when the owner lost access, audits and tells the owner and
// the book Admins (§7.3, §9).
func (s *Service) disable(ctx context.Context, sub Subscription, reason string) error {
	if err := s.store.SetStatus(ctx, sub.ID, StatusDisabled, reason, false, reason == ReasonOwnerLostAccess); err != nil {
		return err
	}
	s.record(ctx, nil, sub.VaultID, ActionDisable, map[string]any{"webhook_id": sub.ID, "reason": reason})
	if s.notify != nil && sub.VaultID != nil {
		s.notify.Notice(*sub.VaultID, []uuid.UUID{sub.OwnerID}, NoticeDisabled, uuid.Nil)
		s.notify.NoticeBookAdmins(ctx, *sub.VaultID, uuid.Nil, NoticeDisabled)
	}
	return nil
}

// CheckOwners re-checks every live subscription of a book (nil: all) and
// disables those whose owner lost access at once (the access-change
// NOTIFY, within SPEC-ENTERPRISE §6.7's 5 s).
func (s *Service) CheckOwners(ctx context.Context, vaultID *uuid.UUID) error {
	subs, err := s.store.ListSubscriptions(ctx, vaultID, "")
	if err != nil {
		return err
	}
	for _, sub := range subs {
		if sub.Status == StatusDisabled || sub.Level != LevelBook {
			continue
		}
		ok, err := s.OwnerCheck(ctx, sub)
		if err != nil {
			return err
		}
		if !ok {
			if err := s.disable(ctx, sub, ReasonOwnerLostAccess); err != nil {
				return err
			}
		}
	}
	return nil
}

// FanOut assigns deliveries for every subscription behind its book's head
// (§7.1): types and filter, then the visibility filter; events that do
// not pass get no row and no sub_seq, so sub_seq stays gapless (W5).
func (s *Service) FanOut(ctx context.Context) (int, error) {
	subs, err := s.store.FanOutCandidates(ctx, 256)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, sub := range subs {
		n, err := s.fanOutOne(ctx, sub)
		if err != nil {
			s.log.Warn().Err(err).Str("webhook", sub.ID.String()).Msg("webhooks: fan-out")
			continue
		}
		total += n
	}
	return total, nil
}

func (s *Service) fanOutOne(ctx context.Context, sub Subscription) (int, error) {
	if sub.VaultID == nil {
		return 0, nil
	}
	ok, err := s.OwnerCheck(ctx, sub)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, s.disable(ctx, sub, ReasonOwnerLostAccess)
	}
	evs, err := s.store.EventsAfter(ctx, *sub.VaultID, sub.LastEventSeq, fanOutBatch)
	if err != nil || len(evs) == 0 {
		return 0, err
	}
	view, err := s.viewFor(ctx, *sub.VaultID, evs)
	if err != nil {
		return 0, err
	}
	var planned []PlannedDelivery
	for _, ev := range evs {
		if ev.VaultID != *sub.VaultID {
			continue
		}
		dec, ok := Decide(ev, view)
		if !ok || !TypeMatches(sub.Types, dec.Type) || !FilterMatches(sub.Filter, ev, view) {
			continue
		}
		planned = append(planned, PlannedDelivery{EventSeq: ev.Seq, EventID: ev.ID, EventType: dec.Type})
	}
	if err := s.store.CommitFanOut(ctx, sub.ID, sub.LastEventSeq, evs[len(evs)-1].Seq, planned); err != nil {
		return 0, err
	}
	return len(planned), nil
}

// SendDue claims due deliveries and sends them (one round).
func (s *Service) SendDue(ctx context.Context) (int, error) {
	ds, err := s.store.ClaimDue(ctx, s.now(), claimLease, claimBatch)
	if err != nil || len(ds) == 0 {
		return 0, err
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, s.cfg.Workers)
	for _, d := range ds {
		wg.Add(1)
		sem <- struct{}{}
		go func(d Delivery) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := s.deliver(ctx, d); err != nil {
				s.log.Warn().Err(err).Int64("delivery", d.ID).Msg("webhooks: deliver")
			}
		}(d)
	}
	wg.Wait()
	return len(ds), nil
}

// drop finishes a delivery without sending (no reason is ever sent).
func (s *Service) drop(ctx context.Context, d Delivery) error {
	d.State = StateDropped
	return s.store.FinishDelivery(ctx, d)
}

// deliver re-checks and sends one delivery (§7.1 step 2): the
// subscription is active, the delivery, the subscription and the event
// belong to the same book (W18), the owner still has access, the event
// still exists and still passes the visibility filter. The payload is
// rendered now from the log row (an erasure is already applied, W17).
func (s *Service) deliver(ctx context.Context, d Delivery) error {
	sub, err := s.store.GetSubscription(ctx, d.SubscriptionID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if sub.Status != StatusActive {
		// paused or disabled: back to the queue untouched
		return s.store.Postpone(ctx, d.ID, s.now().Add(time.Minute))
	}
	if sub.VaultID == nil || d.VaultID == nil || *d.VaultID != *sub.VaultID {
		return s.drop(ctx, d)
	}
	ok, err := s.OwnerCheck(ctx, sub)
	if err != nil {
		return err
	}
	if !ok {
		return s.disable(ctx, sub, ReasonOwnerLostAccess)
	}
	ev, err := s.store.Event(ctx, *sub.VaultID, d.EventSeq)
	if errors.Is(err, domain.ErrNotFound) {
		return s.drop(ctx, d) // pruned past retention
	}
	if err != nil {
		return err
	}
	if ev.VaultID != *sub.VaultID || ev.ID != d.EventID {
		return s.drop(ctx, d)
	}
	view, err := s.viewFor(ctx, *sub.VaultID, []domain.BookEvent{ev})
	if err != nil {
		return err
	}
	dec, ok := Decide(ev, view)
	if !ok {
		return s.drop(ctx, d)
	}
	if !s.limits.take(sub.ID, s.now()) {
		return s.store.Postpone(ctx, d.ID, s.now().Add(time.Second))
	}
	release := s.limits.host(ctx, sub.URLHost)
	if release == nil {
		return ctx.Err()
	}
	defer release()
	raw, err := s.open(sub.ID, "url_enc", sub.URLEnc)
	if err != nil {
		return err
	}
	keys, err := s.keys(sub, s.now())
	if err != nil {
		return err
	}
	subSeq := d.SubSeq
	body := Envelope(dec, *sub.VaultID, Cursor{SubSeq: &subSeq}, s.cfg.RefKey)
	// a retry keeps webhook-id and gets a fresh timestamp and signature
	ts := s.now().Unix()
	sender := *s.sender
	sender.Policy = s.policy(ctx)
	r := sender.Send(ctx, string(raw), ev.ID, ts, events.SignatureHeader(keys, ev.ID, ts, body), body, false)
	return s.finish(ctx, sub, d, r)
}

// finish records a send's result (§7.1 step 3, §7.2, §7.3).
func (s *Service) finish(ctx context.Context, sub Subscription, d Delivery, r Result) error {
	now := s.now()
	d.Attempts++
	if r.Status != 0 {
		st := r.Status
		d.LastStatus = &st
	}
	ms := int(r.Latency / time.Millisecond)
	d.LatencyMS = &ms
	d.LastError = r.Error
	switch {
	case r.Status != 0 && Classify(r.Status) == OutcomeOK:
		d.State = StateOK
		d.LastError = ""
		if err := s.store.FinishDelivery(ctx, d); err != nil {
			return err
		}
		return s.store.MarkSubscriptionResult(ctx, sub.ID, true, now)
	case r.Status != 0 && Classify(r.Status) == OutcomeGone:
		d.State = StateDead
		if err := s.store.FinishDelivery(ctx, d); err != nil {
			return err
		}
		return s.disable(ctx, sub, ReasonGone)
	}
	if wait, ok := Backoff(d.Attempts, s.rand()); ok {
		if r.HasRetry {
			wait = r.RetryAfter
		}
		d.State = StatePending
		d.NextAttemptAt = now.Add(wait)
	} else {
		d.State = StateDead
	}
	if err := s.store.FinishDelivery(ctx, d); err != nil {
		return err
	}
	if err := s.store.MarkSubscriptionResult(ctx, sub.ID, false, now); err != nil {
		return err
	}
	// every delivery failing for 5 days, or too many dead rows: disabled
	if sub.FailingSince != nil && now.Sub(*sub.FailingSince) >= FailingDisableAfter {
		return s.disable(ctx, sub, ReasonFailing)
	}
	if d.State == StateDead {
		if n, err := s.store.DeadCount(ctx, sub.ID); err == nil && n > DeadDisableCount {
			return s.disable(ctx, sub, ReasonFailing)
		}
	}
	return nil
}

// Prune applies the retention of §10: the log (raising event_floor), and
// finished deliveries and dead letters; and destroys previous secrets
// past their overlap.
func (s *Service) Prune(ctx context.Context) error {
	now := s.now()
	if _, _, err := s.store.Prune(ctx, now.Add(-s.cfg.Retention), now.Add(-s.cfg.DeliveryRetention)); err != nil {
		return err
	}
	_, err := s.store.ExpirePrevSecrets(ctx, now)
	return err
}

// Run drives the dispatcher until ctx ends: fan-out and sends on every
// wake-up and every 5 s, pruning hourly. With webhooks off only the
// retention runs (pending rows are kept, §11 kill switch).
func (s *Service) Run(ctx context.Context, flush func(context.Context) error) {
	tick := time.NewTicker(backstopEvery)
	defer tick.Stop()
	lastPrune := time.Time{}
	for {
		if flush != nil {
			if err := flush(ctx); err != nil && ctx.Err() == nil {
				s.log.Warn().Err(err).Msg("events: content flush")
			}
		}
		if time.Since(lastPrune) >= pruneEvery {
			if err := s.Prune(ctx); err != nil && ctx.Err() == nil {
				s.log.Warn().Err(err).Msg("webhooks: prune")
			}
			lastPrune = time.Now()
		}
		if s.cfg.Enabled {
			if _, err := s.FanOut(ctx); err != nil && ctx.Err() == nil {
				s.log.Warn().Err(err).Msg("webhooks: fan-out")
			}
			for {
				n, err := s.SendDue(ctx)
				if err != nil && ctx.Err() == nil {
					s.log.Warn().Err(err).Msg("webhooks: send")
				}
				if n < claimBatch || err != nil {
					break
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-s.wake:
		}
	}
}

// limiter is the per-subscription token bucket and the per-host cap.
type limiter struct {
	mu     sync.Mutex
	tokens map[uuid.UUID]float64
	at     map[uuid.UUID]time.Time
	hosts  map[string]chan struct{}
}

func newLimiter() *limiter {
	return &limiter{tokens: map[uuid.UUID]float64{}, at: map[uuid.UUID]time.Time{}, hosts: map[string]chan struct{}{}}
}

func (l *limiter) take(id uuid.UUID, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	t, ok := l.tokens[id]
	if !ok {
		t = rateBurst
	} else {
		t = min(rateBurst, t+float64(now.Sub(l.at[id]))/float64(rateEvery))
	}
	l.at[id] = now
	if t < 1 {
		l.tokens[id] = t
		return false
	}
	l.tokens[id] = t - 1
	return true
}

// host waits for one of the host's slots; nil when ctx ended.
func (l *limiter) host(ctx context.Context, h string) func() {
	l.mu.Lock()
	ch, ok := l.hosts[h]
	if !ok {
		ch = make(chan struct{}, perHost)
		l.hosts[h] = ch
	}
	l.mu.Unlock()
	select {
	case ch <- struct{}{}:
		return func() { <-ch }
	case <-ctx.Done():
		return nil
	}
}

// RecheckPolicy runs at start (the operator allow-list is env only, so a
// change takes a restart): a live subscription whose destination no
// longer passes the policy is disabled (policy), §8 "Re-check".
func (s *Service) RecheckPolicy(ctx context.Context) error {
	subs, err := s.store.ListSubscriptions(ctx, nil, "")
	if err != nil {
		return err
	}
	pol := s.policy(ctx)
	for _, sub := range subs {
		if sub.Status == StatusDisabled {
			continue
		}
		raw, err := s.open(sub.ID, "url_enc", sub.URLEnc)
		if err != nil {
			// the key changed or the row was moved: fail closed
			if err := s.disable(ctx, sub, ReasonPolicy); err != nil {
				return err
			}
			continue
		}
		if _, err := pol.CheckURL(string(raw)); err != nil {
			if err := s.disable(ctx, sub, ReasonPolicy); err != nil {
				return err
			}
		}
	}
	return nil
}
