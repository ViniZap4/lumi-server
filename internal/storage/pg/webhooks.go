package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/webhooks"
)

// WebhookStore persists webhook subscriptions, deliveries and reads the
// book event log (migration 0029, docs/SPEC-EVENTS.md). No payload is
// ever stored: deliveries hold state, status code, latency and an error
// code only.
type WebhookStore struct {
	pool *pgxpool.Pool
}

// NewWebhookStore builds the store.
func NewWebhookStore(pool *pgxpool.Pool) *WebhookStore { return &WebhookStore{pool: pool} }

var _ webhooks.Store = (*WebhookStore)(nil)

const subCols = `id, level, vault_id, owner_user_id, url_enc, url_host, url_masked, types, filter, scope, ordered,
 secret_enc, secret_prev_enc, secret_prev_until, status, COALESCE(disabled_reason, ''), sub_seq, last_event_seq,
 failing_since, last_success_at, created_by, created_at`

func scanSub(row pgx.Row) (webhooks.Subscription, error) {
	var s webhooks.Subscription
	var filter []byte
	err := row.Scan(&s.ID, &s.Level, &s.VaultID, &s.OwnerID, &s.URLEnc, &s.URLHost, &s.URLMasked, &s.Types, &filter,
		&s.Scope, &s.Ordered, &s.SecretEnc, &s.SecretPrevEnc, &s.SecretPrevUntil, &s.Status, &s.DisabledReason,
		&s.SubSeq, &s.LastEventSeq, &s.FailingSince, &s.LastSuccessAt, &s.CreatedBy, &s.CreatedAt)
	if err != nil {
		return s, errMap(err)
	}
	_ = json.Unmarshal(filter, &s.Filter)
	return s, nil
}

func collectSubs(rows pgx.Rows) ([]webhooks.Subscription, error) {
	defer rows.Close()
	var out []webhooks.Subscription
	for rows.Next() {
		s, err := scanSub(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// recomputeEventsTx sets vaults.events_enabled: the pull log toggle, or a
// subscription that is not disabled (§2.1).
func recomputeEventsTx(ctx context.Context, tx pgx.Tx, vaultID uuid.UUID) error {
	_, err := tx.Exec(ctx, `
UPDATE vaults SET events_enabled = events_log OR EXISTS (
  SELECT 1 FROM webhook_subscriptions WHERE vault_id = $1 AND status <> 'disabled')
 WHERE id = $1`, vaultID)
	if err == nil {
		InvalidateEventsEnabled(&vaultID)
	}
	return err
}

// startWatermarkTx is the book's current event head: a subscription
// starts from it (no history is replayed).
func startWatermarkTx(ctx context.Context, tx pgx.Tx, vaultID uuid.UUID) (int64, error) {
	var h int64
	err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT event_seq FROM vault_heads WHERE vault_id = $1), 0)`, vaultID).Scan(&h)
	return h, err
}

func (s *WebhookStore) CountSubscriptions(ctx context.Context, vaultID uuid.UUID) (int, int, error) {
	var book, server int
	err := s.pool.QueryRow(ctx, `
SELECT COUNT(*) FILTER (WHERE vault_id = $1), COUNT(*) FROM webhook_subscriptions`, vaultID).Scan(&book, &server)
	return book, server, errMap(err)
}

func (s *WebhookStore) InsertSubscription(ctx context.Context, sub webhooks.Subscription) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		var wm int64
		if sub.VaultID != nil {
			var err error
			if wm, err = startWatermarkTx(ctx, tx, *sub.VaultID); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `
INSERT INTO webhook_subscriptions (id, level, vault_id, owner_user_id, url_enc, url_host, url_masked, types, filter, scope,
                                   ordered, secret_enc, status, last_event_seq, created_by, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
			sub.ID, sub.Level, sub.VaultID, sub.OwnerID, sub.URLEnc, sub.URLHost, sub.URLMasked, sub.Types,
			sub.Filter.FilterJSON(), sub.Scope, sub.Ordered, sub.SecretEnc, sub.Status, wm, sub.CreatedBy, sub.CreatedAt)
		if err != nil {
			return errMap(err)
		}
		if sub.VaultID != nil {
			return recomputeEventsTx(ctx, tx, *sub.VaultID)
		}
		return nil
	})
}

func (s *WebhookStore) GetSubscription(ctx context.Context, id uuid.UUID) (webhooks.Subscription, error) {
	return scanSub(s.pool.QueryRow(ctx, `SELECT `+subCols+` FROM webhook_subscriptions WHERE id = $1`, id))
}

func (s *WebhookStore) ListSubscriptions(ctx context.Context, vaultID *uuid.UUID, status string) ([]webhooks.Subscription, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+subCols+` FROM webhook_subscriptions
 WHERE ($1::uuid IS NULL OR vault_id = $1) AND ($2 = '' OR status = $2)
 ORDER BY created_at, id`, vaultID, status)
	if err != nil {
		return nil, errMap(err)
	}
	return collectSubs(rows)
}

func (s *WebhookStore) UpdateSubscription(ctx context.Context, sub webhooks.Subscription) error {
	tag, err := s.pool.Exec(ctx, `UPDATE webhook_subscriptions SET types = $2, filter = $3, ordered = $4 WHERE id = $1`,
		sub.ID, sub.Types, sub.Filter.FilterJSON(), sub.Ordered)
	if err != nil {
		return errMap(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *WebhookStore) SetStatus(ctx context.Context, id uuid.UUID, status, reason string, resume, dropPending bool) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		var vaultID *uuid.UUID
		var r any
		if reason != "" {
			r = reason
		}
		err := tx.QueryRow(ctx, `
UPDATE webhook_subscriptions SET status = $2, disabled_reason = $3,
       failing_since = CASE WHEN $2 = 'active' THEN NULL ELSE failing_since END
 WHERE id = $1 RETURNING vault_id`, id, status, r).Scan(&vaultID)
		if err != nil {
			return errMap(err)
		}
		if resume && vaultID != nil {
			wm, err := startWatermarkTx(ctx, tx, *vaultID)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE webhook_subscriptions SET last_event_seq = GREATEST(last_event_seq, $2) WHERE id = $1`, id, wm); err != nil {
				return err
			}
		}
		if dropPending {
			if _, err := tx.Exec(ctx, `UPDATE webhook_deliveries SET state = 'dropped', updated_at = NOW()
 WHERE subscription_id = $1 AND state = 'pending'`, id); err != nil {
				return err
			}
		}
		if vaultID != nil {
			return recomputeEventsTx(ctx, tx, *vaultID)
		}
		return nil
	})
}

func (s *WebhookStore) DeleteSubscription(ctx context.Context, id uuid.UUID) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		var vaultID *uuid.UUID
		if err := tx.QueryRow(ctx, `DELETE FROM webhook_subscriptions WHERE id = $1 RETURNING vault_id`, id).Scan(&vaultID); err != nil {
			return errMap(err)
		}
		if vaultID != nil {
			return recomputeEventsTx(ctx, tx, *vaultID)
		}
		return nil
	})
}

func (s *WebhookStore) SetSecrets(ctx context.Context, id uuid.UUID, cur, prev []byte, prevUntil *time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE webhook_subscriptions SET secret_enc = $2, secret_prev_enc = $3, secret_prev_until = $4 WHERE id = $1`,
		id, cur, prev, prevUntil)
	if err != nil {
		return errMap(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// ExpirePrevSecrets destroys previous secrets past their overlap (§10).
func (s *WebhookStore) ExpirePrevSecrets(ctx context.Context, now time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE webhook_subscriptions SET secret_prev_enc = NULL, secret_prev_until = NULL
 WHERE secret_prev_until IS NOT NULL AND secret_prev_until <= $1`, now)
	if err != nil {
		return 0, errMap(err)
	}
	return tag.RowsAffected(), nil
}

func (s *WebhookStore) SubStats(ctx context.Context, ids []uuid.UUID, since time.Time) (map[uuid.UUID]webhooks.SubStats, error) {
	out := map[uuid.UUID]webhooks.SubStats{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `
SELECT subscription_id,
       COUNT(*) FILTER (WHERE state = 'pending'),
       COUNT(*) FILTER (WHERE state = 'dead'),
       COUNT(*) FILTER (WHERE state = 'ok' AND updated_at >= $2),
       COUNT(*) FILTER (WHERE state IN ('ok', 'dead') AND updated_at >= $2)
  FROM webhook_deliveries WHERE subscription_id = ANY($1) GROUP BY subscription_id`, ids, since)
	if err != nil {
		return nil, errMap(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var st webhooks.SubStats
		if err := rows.Scan(&id, &st.Pending, &st.Dead, &st.OK24h, &st.Finished24h); err != nil {
			return nil, err
		}
		out[id] = st
	}
	return out, rows.Err()
}

// ---- the log --------------------------------------------------------------------------------

func (s *WebhookStore) SetEventLog(ctx context.Context, vaultID uuid.UUID, on bool) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE vaults SET events_log = $2 WHERE id = $1`, vaultID, on)
		if err != nil {
			return errMap(err)
		}
		if tag.RowsAffected() == 0 {
			return domain.ErrNotFound
		}
		return recomputeEventsTx(ctx, tx, vaultID)
	})
}

func (s *WebhookStore) EventLogState(ctx context.Context, vaultID uuid.UUID) (bool, bool, int64, int64, error) {
	var log, enabled bool
	var head, floor int64
	err := s.pool.QueryRow(ctx, `
SELECT v.events_log, v.events_enabled, COALESCE(h.event_seq, 0), COALESCE(h.event_floor, 0)
  FROM vaults v LEFT JOIN vault_heads h ON h.vault_id = v.id WHERE v.id = $1`, vaultID).Scan(&log, &enabled, &head, &floor)
	return log, enabled, head, floor, errMap(err)
}

const eventCols = `vault_id, seq, id, type, COALESCE(note_id, ''), COALESCE(new_note_id, ''), COALESCE(path_at, ''),
 COALESCE(old_path_at, ''), COALESCE(kind, ''), COALESCE(reason, ''), COALESCE(change_seq, 0), actor_id, subject_id,
 COALESCE(origin, ''), COALESCE(changeset_id, ''), fields, ops, note_ids, note_paths, size, created_at`

func scanEvent(row pgx.Row) (domain.BookEvent, error) {
	var e domain.BookEvent
	err := row.Scan(&e.VaultID, &e.Seq, &e.ID, &e.Type, &e.NoteID, &e.NewNoteID, &e.PathAt, &e.OldPathAt, &e.Kind,
		&e.Reason, &e.ChangeSeq, &e.ActorID, &e.SubjectID, &e.Origin, &e.ChangesetID, &e.Fields, &e.Ops, &e.NoteIDs,
		&e.NotePaths, &e.Size, &e.CreatedAt)
	return e, errMap(err)
}

func (s *WebhookStore) EventsAfter(ctx context.Context, vaultID uuid.UUID, after int64, limit int) ([]domain.BookEvent, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+eventCols+` FROM book_events WHERE vault_id = $1 AND seq > $2 ORDER BY seq LIMIT $3`,
		vaultID, after, limit)
	if err != nil {
		return nil, errMap(err)
	}
	defer rows.Close()
	var out []domain.BookEvent
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *WebhookStore) Event(ctx context.Context, vaultID uuid.UUID, seq int64) (domain.BookEvent, error) {
	return scanEvent(s.pool.QueryRow(ctx, `SELECT `+eventCols+` FROM book_events WHERE vault_id = $1 AND seq = $2`, vaultID, seq))
}

func (s *WebhookStore) NotePaths(ctx context.Context, vaultID uuid.UUID, ids []string) (map[string]string, error) {
	out := map[string]string{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT id, path FROM notes WHERE vault_id = $1 AND id = ANY($2)`, vaultID, ids)
	if err != nil {
		return nil, errMap(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, p string
		if err := rows.Scan(&id, &p); err != nil {
			return nil, err
		}
		out[id] = p
	}
	return out, rows.Err()
}

func (s *WebhookStore) NoteKinds(ctx context.Context, vaultID uuid.UUID, ids []string) (map[string]string, error) {
	out := map[string]string{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT note_id, kind FROM issue_index_rows WHERE vault_id = $1 AND note_id = ANY($2)`, vaultID, ids)
	if err != nil {
		return nil, errMap(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, k string
		if err := rows.Scan(&id, &k); err != nil {
			return nil, err
		}
		out[id] = k
	}
	return out, rows.Err()
}

func (s *WebhookStore) VaultInfo(ctx context.Context, vaultID uuid.UUID) (string, uuid.UUID, error) {
	var kind string
	var owner uuid.UUID
	err := s.pool.QueryRow(ctx, `SELECT COALESCE(kind, 'standard'), owner_user_id FROM vaults WHERE id = $1`, vaultID).Scan(&kind, &owner)
	return kind, owner, errMap(err)
}

func (s *WebhookStore) OrgHosts(ctx context.Context) ([]string, error) {
	var hosts []string
	err := s.pool.QueryRow(ctx, `SELECT COALESCE((SELECT webhook_destinations FROM organizations LIMIT 1), '{}')`).Scan(&hosts)
	return hosts, errMap(err)
}

// ---- fan-out and delivery ----------------------------------------------------------------------

// FanOutCandidates are the live book subscriptions behind their book's
// event head (paused ones keep fanning out: resuming sends what waited).
// FanOutCandidates are the active subscriptions behind their book's head.
// A paused subscription is not fanned out: its watermark waits, and a
// resume catches up from the log (within the retention), so no pending
// rows pile up while it is paused.
func (s *WebhookStore) FanOutCandidates(ctx context.Context, limit int) ([]webhooks.Subscription, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+prefixed("s.", subCols)+` FROM webhook_subscriptions s
  JOIN vault_heads h ON h.vault_id = s.vault_id
 WHERE s.level = 'book' AND s.status = 'active' AND s.last_event_seq < h.event_seq
 ORDER BY s.last_event_seq LIMIT $1`, limit)
	if err != nil {
		return nil, errMap(err)
	}
	return collectSubs(rows)
}

// CommitFanOut moves the watermark from expect to watermark and inserts
// the planned deliveries with the next sub_seq values, in one
// transaction; a concurrent fan-out (the watermark moved) is a no-op.
func (s *WebhookStore) CommitFanOut(ctx context.Context, subID uuid.UUID, expect, watermark int64, planned []webhooks.PlannedDelivery) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		var base int64
		var vaultID *uuid.UUID
		err := tx.QueryRow(ctx, `
UPDATE webhook_subscriptions SET last_event_seq = $3, sub_seq = sub_seq + $4
 WHERE id = $1 AND last_event_seq = $2 RETURNING sub_seq - $4, vault_id`, subID, expect, watermark, len(planned)).Scan(&base, &vaultID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		for i, p := range planned {
			if _, err := tx.Exec(ctx, `
INSERT INTO webhook_deliveries (subscription_id, vault_id, event_seq, event_id, event_type, sub_seq, state)
VALUES ($1, $2, $3, $4, $5, $6, 'pending')`, subID, vaultID, p.EventSeq, p.EventID, p.EventType, base+int64(i)+1); err != nil {
				return err
			}
		}
		return nil
	})
}

const deliveryCols = `id, subscription_id, vault_id, event_seq, event_id, event_type, sub_seq, state, attempts, next_attempt_at,
 last_status, COALESCE(last_error, ''), latency_ms, created_at, updated_at`

func scanDelivery(row pgx.Row) (webhooks.Delivery, error) {
	var d webhooks.Delivery
	err := row.Scan(&d.ID, &d.SubscriptionID, &d.VaultID, &d.EventSeq, &d.EventID, &d.EventType, &d.SubSeq, &d.State,
		&d.Attempts, &d.NextAttemptAt, &d.LastStatus, &d.LastError, &d.LatencyMS, &d.CreatedAt, &d.UpdatedAt)
	return d, errMap(err)
}

func collectDeliveries(rows pgx.Rows) ([]webhooks.Delivery, error) {
	defer rows.Close()
	var out []webhooks.Delivery
	for rows.Next() {
		d, err := scanDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ClaimDue leases due pending deliveries of active subscriptions: the
// lease moves next_attempt_at so no other worker or replica takes them.
// At most caps.PerHost rows of any host, caps.PerBook of any book and
// caps.PerOwner of any subscription owner are taken, and none of the busy
// ones, so no host's, book's or person's backlog fills a claim or the
// pool. Two replicas never
// claim a row twice: the UPDATE re-checks state and due on the locked
// row (READ COMMITTED re-evaluation), and a row leased by the other
// commit is no longer due. An ordered subscription only gives its lowest
// pending sub_seq (one in flight, §7.4); a failing delivery never blocks
// later ones of an unordered subscription. Due and the lease are on the
// database clock only, as every other next_attempt_at stamp.
func (s *WebhookStore) ClaimDue(ctx context.Context, lease time.Duration, limit int, caps webhooks.ClaimCaps) ([]webhooks.Delivery, error) {
	busyHosts, busyBooks := caps.BusyHosts, caps.BusyBooks
	if busyHosts == nil {
		busyHosts = []string{}
	}
	if busyBooks == nil {
		busyBooks = []uuid.UUID{}
	}
	busyOwners := caps.BusyOwners
	if busyOwners == nil {
		busyOwners = []uuid.UUID{}
	}
	rows, err := s.pool.Query(ctx, `
UPDATE webhook_deliveries d SET next_attempt_at = NOW() + $2::interval, updated_at = NOW()
  FROM webhook_subscriptions s
 WHERE s.id = d.subscription_id AND d.id IN (
   SELECT id FROM (
     SELECT d.id, d.next_attempt_at,
            row_number() OVER (PARTITION BY s.url_host ORDER BY d.next_attempt_at, d.id) AS host_rank,
            row_number() OVER (PARTITION BY d.vault_id ORDER BY d.next_attempt_at, d.id) AS book_rank,
            row_number() OVER (PARTITION BY s.owner_user_id ORDER BY d.next_attempt_at, d.id) AS owner_rank
       FROM webhook_deliveries d JOIN webhook_subscriptions s ON s.id = d.subscription_id
      WHERE d.state = 'pending' AND d.next_attempt_at <= NOW() AND s.status = 'active'
        AND s.url_host <> ALL ($4::text[]) AND d.vault_id <> ALL ($6::uuid[]) AND s.owner_user_id <> ALL ($8::uuid[])
        AND (NOT s.ordered OR NOT EXISTS (
              SELECT 1 FROM webhook_deliveries e
               WHERE e.subscription_id = d.subscription_id AND e.state = 'pending' AND e.sub_seq < d.sub_seq))
   ) due
   WHERE host_rank <= $3 AND book_rank <= $5 AND owner_rank <= $7
   ORDER BY next_attempt_at, id
   LIMIT $1)
   AND d.state = 'pending' AND d.next_attempt_at <= NOW()
RETURNING `+prefixed("d.", deliveryCols)+`, s.url_host, s.owner_user_id`, limit, fmt.Sprintf("%d seconds", int(lease/time.Second)), caps.PerHost, busyHosts, caps.PerBook, busyBooks, caps.PerOwner, busyOwners)
	if err != nil {
		return nil, errMap(err)
	}
	defer rows.Close()
	var out []webhooks.Delivery
	for rows.Next() {
		var d webhooks.Delivery
		if err := rows.Scan(&d.ID, &d.SubscriptionID, &d.VaultID, &d.EventSeq, &d.EventID, &d.EventType, &d.SubSeq, &d.State,
			&d.Attempts, &d.NextAttemptAt, &d.LastStatus, &d.LastError, &d.LatencyMS, &d.CreatedAt, &d.UpdatedAt, &d.Host, &d.Owner); err != nil {
			return nil, errMap(err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// FinishDelivery records an attempt; a pending row waits d.Retry from
// NOW() (the database clock).
func (s *WebhookStore) FinishDelivery(ctx context.Context, d webhooks.Delivery) error {
	var errCode any
	if d.LastError != "" {
		errCode = d.LastError
	}
	_, err := s.pool.Exec(ctx, `
UPDATE webhook_deliveries SET state = $2, attempts = $3, next_attempt_at = NOW() + $4::interval, last_status = $5, last_error = $6,
       latency_ms = $7, updated_at = NOW() WHERE id = $1`,
		d.ID, d.State, d.Attempts, interval(d.Retry), d.LastStatus, errCode, d.LatencyMS)
	return errMap(err)
}

// Postpone moves a pending row wait from NOW().
func (s *WebhookStore) Postpone(ctx context.Context, id int64, wait time.Duration) error {
	_, err := s.pool.Exec(ctx, `UPDATE webhook_deliveries SET next_attempt_at = NOW() + $2::interval, updated_at = NOW() WHERE id = $1 AND state = 'pending'`, id, interval(wait))
	return errMap(err)
}

// OwnerActive: the account exists and is not disabled.
func (s *WebhookStore) OwnerActive(ctx context.Context, userID uuid.UUID) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND disabled_at IS NULL)`, userID).Scan(&ok)
	return ok, errMap(err)
}

func interval(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	return fmt.Sprintf("%d milliseconds", d.Milliseconds())
}

func (s *WebhookStore) ListDeliveries(ctx context.Context, subID uuid.UUID, limit int) ([]webhooks.Delivery, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+deliveryCols+` FROM webhook_deliveries WHERE subscription_id = $1 ORDER BY id DESC LIMIT $2`, subID, limit)
	if err != nil {
		return nil, errMap(err)
	}
	return collectDeliveries(rows)
}

func (s *WebhookStore) Redeliver(ctx context.Context, subID uuid.UUID, deliveryID int64) error {
	tag, err := s.pool.Exec(ctx, `
UPDATE webhook_deliveries SET state = 'pending', attempts = 0, next_attempt_at = NOW(), updated_at = NOW()
 WHERE id = $1 AND subscription_id = $2 AND state IN ('ok', 'dead')`, deliveryID, subID)
	if err != nil {
		return errMap(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *WebhookStore) Redrive(ctx context.Context, subID uuid.UUID, from, to *int64) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
UPDATE webhook_deliveries SET state = 'pending', attempts = 0, next_attempt_at = NOW(), updated_at = NOW()
 WHERE subscription_id = $1 AND state = 'dead'
   AND ($2::bigint IS NULL OR sub_seq >= $2) AND ($3::bigint IS NULL OR sub_seq <= $3)`, subID, from, to)
	if err != nil {
		return 0, errMap(err)
	}
	return tag.RowsAffected(), nil
}

func (s *WebhookStore) DeadCount(ctx context.Context, subID uuid.UUID) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM webhook_deliveries WHERE subscription_id = $1 AND state = 'dead'`, subID).Scan(&n)
	return n, errMap(err)
}

// MarkSubscriptionResult keeps last_success_at and failing_since (the
// start of an unbroken run of failures).
func (s *WebhookStore) MarkSubscriptionResult(ctx context.Context, subID uuid.UUID, ok bool, at time.Time) error {
	q := `UPDATE webhook_subscriptions SET failing_since = COALESCE(failing_since, $2) WHERE id = $1`
	if ok {
		q = `UPDATE webhook_subscriptions SET failing_since = NULL, last_success_at = $2 WHERE id = $1`
	}
	_, err := s.pool.Exec(ctx, q, subID, at)
	return errMap(err)
}

// Prune deletes log rows before eventsBefore, raising each book's
// event_floor to the highest pruned seq (a pull below it is 410), and
// finished deliveries before deliveriesBefore (§10).
func (s *WebhookStore) Prune(ctx context.Context, eventsBefore, deliveriesBefore time.Time) (int64, int64, error) {
	var evs int64
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
WITH gone AS (
  DELETE FROM book_events WHERE created_at < $1 RETURNING vault_id, seq
), floors AS (
  SELECT vault_id, MAX(seq) AS seq, COUNT(*) AS n FROM gone GROUP BY vault_id
), up AS (
  UPDATE vault_heads h SET event_floor = GREATEST(h.event_floor, f.seq)
    FROM floors f WHERE h.vault_id = f.vault_id RETURNING 1
)
SELECT COALESCE(SUM(n), 0)::bigint FROM floors`, eventsBefore).Scan(&evs)
	})
	if err != nil {
		return 0, 0, errMap(err)
	}
	// a pending row older than the log it points at can never be sent
	// (its event is gone): dropped, then pruned with the finished rows
	if _, err := s.pool.Exec(ctx, `UPDATE webhook_deliveries SET state = 'dropped', updated_at = NOW()
 WHERE state = 'pending' AND created_at < $1`, eventsBefore); err != nil {
		return evs, 0, errMap(err)
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM webhook_deliveries WHERE state IN ('ok', 'dead', 'dropped') AND updated_at < $1`, deliveriesBefore)
	if err != nil {
		return evs, 0, errMap(err)
	}
	return evs, tag.RowsAffected(), nil
}

func (s *WebhookStore) Stats(ctx context.Context, now time.Time) (webhooks.Stats, error) {
	st := webhooks.Stats{Subscriptions: map[string]int{}, Deliveries: map[string]int{}}
	rows, err := s.pool.Query(ctx, `SELECT status, COUNT(*) FROM webhook_subscriptions GROUP BY status`)
	if err != nil {
		return st, errMap(err)
	}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			rows.Close()
			return st, err
		}
		st.Subscriptions[k] = n
	}
	rows.Close()
	rows, err = s.pool.Query(ctx, `SELECT state, COUNT(*) FROM webhook_deliveries GROUP BY state`)
	if err != nil {
		return st, errMap(err)
	}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			rows.Close()
			return st, err
		}
		st.Deliveries[k] = n
	}
	rows.Close()
	var oldest *time.Time
	if err := s.pool.QueryRow(ctx, `SELECT MIN(created_at) FROM webhook_deliveries WHERE state = 'pending'`).Scan(&oldest); err != nil {
		return st, errMap(err)
	}
	if oldest != nil {
		st.OldestPendingSeconds = int64(now.Sub(*oldest) / time.Second)
	}
	return st, nil
}

// prefixed qualifies a column list with a table alias.
func prefixed(alias, cols string) string {
	out := ""
	for i, c := range splitCols(cols) {
		if i > 0 {
			out += ", "
		}
		if len(c) > 9 && c[:9] == "COALESCE(" {
			out += "COALESCE(" + alias + c[9:]
			continue
		}
		out += alias + c
	}
	return out
}

func splitCols(cols string) []string {
	var out []string
	depth, start := 0, 0
	for i, r := range cols {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, trimSpaceNL(cols[start:i]))
				start = i + 1
			}
		}
	}
	return append(out, trimSpaceNL(cols[start:]))
}

func trimSpaceNL(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\n') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\n') {
		s = s[:len(s)-1]
	}
	return s
}

// ListenEvents holds a LISTEN on lumi_events until ctx ends and calls
// wake on every notification (and on every reconnect).
func ListenEvents(ctx context.Context, pool *pgxpool.Pool, wake func(), log zerolog.Logger) {
	backoff := 250 * time.Millisecond
	for ctx.Err() == nil {
		err := func() error {
			pc, err := pool.Acquire(ctx)
			if err != nil {
				return err
			}
			conn := pc.Hijack()
			defer func() {
				cctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = conn.Close(cctx)
			}()
			if _, err := conn.Exec(ctx, "LISTEN "+EventsChannel); err != nil {
				return err
			}
			wake()
			for {
				wctx, cancel := context.WithTimeout(ctx, listenHeartbeat)
				_, err := conn.WaitForNotification(wctx)
				cancel()
				if err == nil {
					wake()
					continue
				}
				if ctx.Err() != nil {
					return nil
				}
				if errors.Is(err, context.DeadlineExceeded) {
					if _, perr := conn.Exec(ctx, "SELECT 1"); perr != nil {
						return perr
					}
					continue
				}
				return err
			}
		}()
		if ctx.Err() != nil {
			return
		}
		log.Warn().Err(err).Dur("retry_in", backoff).Msg("events listener: connection lost; the 5 s poll covers it")
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 10*time.Second {
			backoff *= 2
		}
	}
}
