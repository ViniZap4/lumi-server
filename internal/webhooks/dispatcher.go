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
	fanOutBatch = 500
	claimBatch  = 32
	// claimLease outlasts any send: a claimed row is started at once on a
	// free worker and its whole budget is sendBudget, so a row is never
	// leased twice (by this or another replica) while its send runs.
	claimLease = 2 * time.Minute
	// sendBudget bounds one delivery: the re-checks plus the send (10 s).
	sendBudget = 25 * time.Second
	// hostBusyWait postpones a row whose host lost its free slot between
	// the claim and the send (rare: the claim leaves busy hosts out).
	hostBusyWait  = 2 * time.Second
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
	// a disabled account keeps its memberships but receives nothing (§9)
	if active, err := s.store.OwnerActive(ctx, sub.OwnerID); err != nil || !active {
		return false, err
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
// deliveries (whatever the reason: a resume starts from the head, so they
// would never be sent), audits and tells the owner and the book Admins
// (§7.3, §9).
func (s *Service) disable(ctx context.Context, sub Subscription, reason string) error {
	if err := s.store.SetStatus(ctx, sub.ID, StatusDisabled, reason, false, true); err != nil {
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
		if !ok || !TypeMatches(sub.Types, dec.Type) || !FilterMatches(sub.Filter, dec, view) {
			continue
		}
		planned = append(planned, PlannedDelivery{EventSeq: ev.Seq, EventID: ev.ID, EventType: dec.Type})
	}
	if err := s.store.CommitFanOut(ctx, sub.ID, sub.LastEventSeq, evs[len(evs)-1].Seq, planned); err != nil {
		return 0, err
	}
	return len(planned), nil
}

// SendDue claims due deliveries and starts their sends; it never waits
// for a send to end (a hanging receiver never holds a round). The claim
// leaves out hosts with no free slot here and takes at most perHost rows
// of any host, so a host's backlog never fills the batch and every other
// book keeps getting claim slots (§7.4). Workers form one pool for the
// whole service: a claim never takes more rows than there are free
// workers, and a finished send wakes the dispatcher for the next claim.
func (s *Service) SendDue(ctx context.Context) (int, error) {
	free := cap(s.workers) - len(s.workers)
	if free <= 0 {
		return 0, nil
	}
	bookCap := s.bookCap()
	ds, err := s.store.ClaimDue(ctx, claimLease, min(free, claimBatch), ClaimCaps{
		PerHost: perHost, BusyHosts: s.limits.busyHosts(), PerBook: bookCap, BusyBooks: s.limits.busy(s.limits.books, bookCap),
		PerOwner: bookCap, BusyOwners: s.limits.busy(s.limits.owners, bookCap)})
	if err != nil || len(ds) == 0 {
		return 0, err
	}
	for i, d := range ds {
		release := s.limits.trySlots(d.Host, d.VaultID, d.Owner, bookCap)
		if release == nil {
			// a slot was taken between the busy list and now
			if err := s.store.Postpone(ctx, d.ID, hostBusyWait); err != nil {
				s.log.Warn().Err(err).Int64("delivery", d.ID).Msg("webhooks: postpone")
			}
			continue
		}
		select {
		case s.workers <- struct{}{}:
		case <-ctx.Done():
			release()
			// claimed but never started: the leases go back now
			for _, rest := range ds[i:] {
				s.releaseLease(rest.ID)
			}
			return len(ds), ctx.Err()
		}
		s.inflight.Add(1)
		go func(d Delivery) {
			defer s.inflight.Done()
			defer s.Wake()
			defer func() { <-s.workers }()
			defer release()
			// a send runs on the service's send context, not the
			// dispatcher's: a shutdown gives it ShutdownGrace to finish
			dctx, cancel := context.WithTimeout(s.sendCtx, sendBudget)
			defer cancel()
			if err := s.deliver(dctx, d); err != nil && s.sendCtx.Err() == nil {
				s.log.Warn().Err(err).Int64("delivery", d.ID).Msg("webhooks: deliver")
			}
			if s.sendCtx.Err() != nil {
				// cut by the shutdown: give the row back now instead of
				// holding it for the whole lease
				s.releaseLease(d.ID)
			}
		}(d)
	}
	return len(ds), nil
}

// releaseLease makes a claimed, still pending row due again at once.
func (s *Service) releaseLease(id int64) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.store.Postpone(ctx, id, 0); err != nil {
		s.log.Warn().Err(err).Int64("delivery", id).Msg("webhooks: release lease")
	}
}

// shutdown waits for the sends in flight up to the grace, then cuts the
// rest (their leases are released as they return).
func (s *Service) shutdown() {
	done := make(chan struct{})
	go func() { s.inflight.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(s.grace):
		s.stopSends()
		<-done
	}
}

// bookCap is how many sends one book, and one subscription owner, may
// have in flight: a quarter of the pool, at least one, so a book with
// several hanging hosts, or a person with several books, never takes
// every worker (§7.4).
func (s *Service) bookCap() int { return max(1, cap(s.workers)/4) }

// Drain waits for every started send to end (tests, shutdown).
func (s *Service) Drain() { s.inflight.Wait() }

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
		return s.store.Postpone(ctx, d.ID, time.Minute)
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
		return s.store.Postpone(ctx, d.ID, time.Second)
	}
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
		d.Retry = wait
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
				if n == 0 || err != nil || cap(s.workers) == len(s.workers) {
					break
				}
			}
		}
		select {
		case <-ctx.Done():
			s.shutdown()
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
	books  map[uuid.UUID]int // sends in flight per book
	owners map[uuid.UUID]int // sends in flight per subscription owner
}

func newLimiter() *limiter {
	return &limiter{tokens: map[uuid.UUID]float64{}, at: map[uuid.UUID]time.Time{}, hosts: map[string]chan struct{}{},
		books: map[uuid.UUID]int{}, owners: map[uuid.UUID]int{}}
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

// busyHosts are the hosts whose every slot is in use here.
func (l *limiter) busyHosts() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for h, ch := range l.hosts {
		if len(ch) >= cap(ch) {
			out = append(out, h)
		}
	}
	return out
}

// busy lists the keys of counts (books or owners) at their cap here.
func (l *limiter) busy(counts map[uuid.UUID]int, limit int) []uuid.UUID {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []uuid.UUID
	for id, n := range counts {
		if n >= limit {
			out = append(out, id)
		}
	}
	return out
}

// trySlots takes a host slot, a book slot and an owner slot together,
// without waiting; nil when any is full. The release frees all three.
func (l *limiter) trySlots(host string, book *uuid.UUID, owner uuid.UUID, limit int) func() {
	releaseHost := l.tryHost(host)
	if releaseHost == nil {
		return nil
	}
	l.mu.Lock()
	if (book != nil && l.books[*book] >= limit) || l.owners[owner] >= limit {
		l.mu.Unlock()
		releaseHost()
		return nil
	}
	var bookID *uuid.UUID
	if book != nil {
		id := *book
		bookID = &id
		l.books[id]++
	}
	l.owners[owner]++
	l.mu.Unlock()
	return func() {
		l.mu.Lock()
		if bookID != nil {
			if l.books[*bookID]--; l.books[*bookID] <= 0 {
				delete(l.books, *bookID)
			}
		}
		if l.owners[owner]--; l.owners[owner] <= 0 {
			delete(l.owners, owner)
		}
		l.mu.Unlock()
		releaseHost()
	}
}

// tryHost takes one of the host's slots without waiting; nil when every
// slot is in use.
func (l *limiter) tryHost(h string) func() {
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
	default:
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
