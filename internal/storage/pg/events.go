package pg

// The durable book event log (docs/SPEC-EVENTS.md §2, migration 0029):
// a transactional outbox written in the transaction of the change, only
// while vaults.events_enabled is true. Every logged event takes
// vault_heads.event_seq + 1 under the head row lock the note writes
// already hold, so commit order equals event_seq order and there is no
// new contention point. A book with logging off pays one cached map
// lookup per write.

import (
	"context"
	"crypto/rand"
	"fmt"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// EventsChannel is the NOTIFY channel a logged event wakes the webhook
// dispatcher on (payload: the vault id).
const EventsChannel = "lumi_events"

// eventsCacheTTL bounds how long a cached events_enabled answer lives (a
// toggle in this process invalidates it at once; the TTL covers another
// process, such as a CLI, that changed it).
const eventsCacheTTL = 30 * time.Second

type eventsCacheEntry struct {
	on bool
	at time.Time
}

// eventsCache is the per-book "logging on" flag (§2.1 "a cached
// boolean"), shared by every store of this process.
var eventsCache = struct {
	sync.RWMutex
	m map[uuid.UUID]eventsCacheEntry
}{m: map[uuid.UUID]eventsCacheEntry{}}

// InvalidateEventsEnabled drops the cached flag of a book (nil: every
// book).
func InvalidateEventsEnabled(vaultID *uuid.UUID) {
	eventsCache.Lock()
	defer eventsCache.Unlock()
	if vaultID == nil {
		eventsCache.m = map[uuid.UUID]eventsCacheEntry{}
		return
	}
	delete(eventsCache.m, *vaultID)
}

func eventsEnabledTx(ctx context.Context, tx pgx.Tx, vaultID uuid.UUID) (bool, error) {
	now := time.Now()
	eventsCache.RLock()
	e, ok := eventsCache.m[vaultID]
	eventsCache.RUnlock()
	if ok && now.Sub(e.at) < eventsCacheTTL {
		return e.on, nil
	}
	var on bool
	if err := tx.QueryRow(ctx, `SELECT events_enabled FROM vaults WHERE id = $1`, vaultID).Scan(&on); err != nil {
		if err == pgx.ErrNoRows {
			return false, nil
		}
		return false, err
	}
	eventsCache.Lock()
	if len(eventsCache.m) > 65536 {
		eventsCache.m = map[uuid.UUID]eventsCacheEntry{}
	}
	eventsCache.m[vaultID] = eventsCacheEntry{on: on, at: now}
	eventsCache.Unlock()
	return on, nil
}

// crockfordUpper is the ULID alphabet.
const crockfordUpper = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// NewEventID is "evt_" + a ULID (48-bit milliseconds, 80 random bits).
func NewEventID(at time.Time) string {
	var b [16]byte
	ms := uint64(at.UnixMilli())
	for i := 5; i >= 0; i-- {
		b[i] = byte(ms)
		ms >>= 8
	}
	_, _ = rand.Read(b[6:])
	// 128 bits → 26 base32 characters (the first carries 3 bits).
	var out [26]byte
	var acc uint64
	bits := 0
	pos := 25
	for i := 15; i >= 0; i-- {
		acc |= uint64(b[i]) << bits
		bits += 8
		for bits >= 5 && pos >= 0 {
			out[pos] = crockfordUpper[acc&31]
			acc >>= 5
			bits -= 5
			pos--
		}
	}
	if pos >= 0 {
		out[pos] = crockfordUpper[acc&31]
	}
	return "evt_" + string(out[:])
}

// logEventTx appends one event to the book's log inside tx when logging
// is on (a no-op otherwise). The actor comes from ctx unless set.
func logEventTx(ctx context.Context, tx pgx.Tx, ev domain.BookEvent) error {
	on, err := eventsEnabledTx(ctx, tx, ev.VaultID)
	if err != nil || !on {
		return err
	}
	if ev.Type == domain.EventActorErased {
		ev.ActorID = nil
	} else if ev.ActorID == nil && ev.Origin == "" {
		ev.ActorID, ev.Origin = domain.EventActorFrom(ctx)
	}
	if ev.Origin == "" {
		ev.Origin = "user"
	}
	var seq int64
	if err := tx.QueryRow(ctx, `
INSERT INTO vault_heads (vault_id, seq, event_seq) VALUES ($1, 0, 1)
ON CONFLICT (vault_id) DO UPDATE SET event_seq = vault_heads.event_seq + 1
RETURNING event_seq`, ev.VaultID).Scan(&seq); err != nil {
		return fmt.Errorf("event seq: %w", err)
	}
	now := time.Now()
	nz := func(s string) any {
		if s == "" {
			return nil
		}
		return s
	}
	arr := func(xs []string) []string {
		if xs == nil {
			return []string{}
		}
		return xs
	}
	var changeSeq any
	if ev.ChangeSeq > 0 {
		changeSeq = ev.ChangeSeq
	}
	if _, err := tx.Exec(ctx, `
INSERT INTO book_events (vault_id, seq, id, type, note_id, new_note_id, path_at, old_path_at, kind, reason,
                         change_seq, actor_id, subject_id, origin, changeset_id, fields, ops, note_ids, note_paths, size, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)`,
		ev.VaultID, seq, NewEventID(now), ev.Type, nz(ev.NoteID), nz(ev.NewNoteID), nz(ev.PathAt), nz(ev.OldPathAt),
		nz(ev.Kind), nz(ev.Reason), changeSeq, ev.ActorID, ev.SubjectID, ev.Origin, nz(ev.ChangesetID),
		arr(ev.Fields), arr(ev.Ops), arr(ev.NoteIDs), arr(ev.NotePaths), ev.Size, now); err != nil {
		return fmt.Errorf("log event: %w", err)
	}
	_, err = tx.Exec(ctx, `SELECT pg_notify($1, $2)`, EventsChannel, ev.VaultID.String())
	return err
}

// noteKindTx is a note's kind for the log: canvas by extension, the
// issue index's `lumi:` kind when it has one, else note.
func noteKindTx(ctx context.Context, tx pgx.Tx, vaultID uuid.UUID, noteID, p string) string {
	if strings.EqualFold(path.Ext(p), ".canvas") {
		return "canvas"
	}
	var k string
	_ = tx.QueryRow(ctx, `SELECT kind FROM issue_index_rows WHERE vault_id = $1 AND note_id = $2`, vaultID, noteID).Scan(&k)
	if k == "" || strings.HasPrefix(k, "~") {
		return "note"
	}
	return k
}

// ---- content coalescing (§2.1) ------------------------------------------------------

// contentCoalesce is the note.updated window per note
// (LUMI_EVENTS_CONTENT_COALESCE, 10 s – 5 min, default 30 s).
var contentCoalesce = struct {
	sync.Mutex
	window time.Duration
	last   map[string]time.Time // vault|note → last logged
	dirty  map[string]bool      // bumped since, not yet logged
	now    func() time.Time
}{window: 30 * time.Second, last: map[string]time.Time{}, dirty: map[string]bool{}, now: time.Now}

// SetContentCoalesce sets the note.updated window (clamped to 10 s – 5 min).
func SetContentCoalesce(d time.Duration) {
	d = max(10*time.Second, min(d, 5*time.Minute))
	contentCoalesce.Lock()
	contentCoalesce.window = d
	contentCoalesce.Unlock()
}

func coalesceKey(vaultID uuid.UUID, id string) string { return vaultID.String() + "|" + id }

// takeContentSlot reports whether a content bump logs now (the first in
// its window); otherwise it marks the note for the trailing flush.
func takeContentSlot(vaultID uuid.UUID, id string) bool {
	k := coalesceKey(vaultID, id)
	contentCoalesce.Lock()
	defer contentCoalesce.Unlock()
	now := contentCoalesce.now()
	if at, ok := contentCoalesce.last[k]; ok && now.Sub(at) < contentCoalesce.window {
		contentCoalesce.dirty[k] = true
		return false
	}
	contentCoalesce.last[k] = now
	delete(contentCoalesce.dirty, k)
	return true
}

// dueContent lists the notes whose window ended with a bump not yet
// logged, and forgets quiet ones.
func dueContent() []string {
	contentCoalesce.Lock()
	defer contentCoalesce.Unlock()
	now := contentCoalesce.now()
	var out []string
	for k, at := range contentCoalesce.last {
		if now.Sub(at) < contentCoalesce.window {
			continue
		}
		if contentCoalesce.dirty[k] {
			out = append(out, k)
			contentCoalesce.last[k] = now
			delete(contentCoalesce.dirty, k)
			continue
		}
		delete(contentCoalesce.last, k)
	}
	return out
}

// EventLog is the event log's own writer: the trailing content flush and
// the user-erasure events.
type EventLog struct {
	pool *pgxpool.Pool
}

// NewEventLog builds the writer.
func NewEventLog(pool *pgxpool.Pool) *EventLog { return &EventLog{pool: pool} }

// FlushContent logs the trailing note.updated of every note whose
// coalesce window ended with an unlogged bump: a burst of typing gives one
// event per window, and the last edit of a burst is never lost.
func (l *EventLog) FlushContent(ctx context.Context) error {
	for _, k := range dueContent() {
		vs, id, ok := strings.Cut(k, "|")
		if !ok {
			continue
		}
		vaultID, err := uuid.Parse(vs)
		if err != nil {
			continue
		}
		err = runTx(ctx, l.pool, func(tx pgx.Tx) error {
			var p string
			var cs int64
			err := tx.QueryRow(ctx, `SELECT path, change_seq FROM notes WHERE vault_id = $1 AND id = $2`, vaultID, id).Scan(&p, &cs)
			if err == pgx.ErrNoRows {
				return nil
			}
			if err != nil {
				return err
			}
			return logEventTx(ctx, tx, domain.BookEvent{VaultID: vaultID, Type: domain.EventNoteUpdated, NoteID: id,
				PathAt: p, ChangeSeq: cs, Fields: []string{"body"}, Origin: "user"})
		})
		if err != nil {
			return fmt.Errorf("event log: flush content: %w", errMap(err))
		}
	}
	return nil
}

// noteDeletedEventTx logs a note.deleted.
func noteDeletedEventTx(ctx context.Context, tx pgx.Tx, vaultID uuid.UUID, id, p, reason, newID string) error {
	return logEventTx(ctx, tx, domain.BookEvent{VaultID: vaultID, Type: domain.EventNoteDeleted, NoteID: id,
		NewNoteID: newID, PathAt: p, Reason: reason})
}

// actorErasedTx logs actor.erased on every book with logging on where the
// user acted (§10), before the user row goes (and actor_id turns NULL).
func actorErasedTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID) error {
	rows, err := tx.Query(ctx, `
SELECT DISTINCT e.vault_id FROM book_events e JOIN vaults v ON v.id = e.vault_id
 WHERE e.actor_id = $1 AND v.events_enabled`, userID)
	if err != nil {
		return err
	}
	var vaults []uuid.UUID
	for rows.Next() {
		var v uuid.UUID
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return err
		}
		vaults = append(vaults, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, v := range vaults {
		u := userID
		if err := logEventTx(ctx, tx, domain.BookEvent{VaultID: v, Type: domain.EventActorErased, SubjectID: &u, Origin: "system"}); err != nil {
			return err
		}
	}
	return nil
}
