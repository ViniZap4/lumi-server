package pg

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/retention"
)

// RetentionStore holds the audit retention policy, its prune and the
// access-history reads (docs/SPEC-ENTERPRISE.md §16.2, migration 0023).
type RetentionStore struct {
	pool *pgxpool.Pool
}

func NewRetentionStore(pool *pgxpool.Pool) *RetentionStore { return &RetentionStore{pool: pool} }

// retentionLock serialises prunes (two server replicas, or a prune and
// a policy change).
const retentionLock = 0x6c756d69_72657465 // "lumirete"

func (s *RetentionStore) OrgRetentionDays(ctx context.Context) (int, bool, error) {
	var days int
	err := s.pool.QueryRow(ctx, `SELECT audit_retention_days FROM organizations`).Scan(&days)
	if err == pgx.ErrNoRows {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("retention store: org days: %w", errMap(err))
	}
	return days, true, nil
}

// SetOrgRetention changes the organization's retention with its
// policy.set row in one transaction. ErrNotFound without an organization.
func (s *RetentionStore) SetOrgRetention(ctx context.Context, days int, entry func(old int) domain.AuditEntry) (int, error) {
	var old int
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(retentionLock)); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT audit_retention_days FROM organizations FOR UPDATE`).Scan(&old); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE organizations SET audit_retention_days = $1`, days); err != nil {
			return err
		}
		return insertAudit(ctx, tx, entry(old))
	})
	if err != nil {
		return 0, fmt.Errorf("retention store: set: %w", errMap(err))
	}
	return old, nil
}

// pruneBatch bounds each delete transaction (row locks, WAL bursts).
const pruneBatch = 10_000

// batchedPrune runs first (once) and then deletes in batches of
// pruneBatch rows, each batch in its own transaction together with the
// update of the summary row's count. The summary row is written in the
// first transaction, so at every commit it states exactly how many rows
// were deleted so far: an interrupted prune never leaves a silent gap.
func (s *RetentionStore) batchedPrune(ctx context.Context, first func(pgx.Tx) error, del string, before time.Time,
	entry func(int64) domain.AuditEntry) (int64, error) {
	var total int64
	var summaryID int64
	for {
		var n int64
		err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(retentionLock)); err != nil {
				return err
			}
			if summaryID == 0 && first != nil {
				if err := first(tx); err != nil {
					return err
				}
			}
			tag, err := tx.Exec(ctx, del, before, pruneBatch)
			if err != nil {
				return err
			}
			n = tag.RowsAffected()
			if summaryID == 0 {
				e := entry(total + n)
				return tx.QueryRow(ctx, `
INSERT INTO audit_log (user_id, vault_id, action, payload, ip, user_agent, created_at)
VALUES (NULL, NULL, $1, $2::jsonb, NULL, NULL, NOW()) RETURNING id`, e.Action, string(e.Payload)).Scan(&summaryID)
			}
			if n == 0 {
				return nil
			}
			e := entry(total + n)
			_, err = tx.Exec(ctx, `UPDATE audit_log SET payload = $2::jsonb WHERE id = $1`, summaryID, string(e.Payload))
			return err
		})
		if err != nil {
			return total, err
		}
		total += n
		if n < pruneBatch {
			return total, nil
		}
	}
}

func (s *RetentionStore) PruneAudit(ctx context.Context, before time.Time, entry func(int64) domain.AuditEntry) (int64, error) {
	n, err := s.batchedPrune(ctx, nil, `
DELETE FROM audit_log WHERE id IN (
  SELECT id FROM audit_log WHERE created_at < $1 ORDER BY id LIMIT $2)`, before, entry)
	if err != nil {
		return n, fmt.Errorf("retention store: prune audit: %w", errMap(err))
	}
	return n, nil
}

// PruneAccessHistory compacts the rows older than before: the last state
// of every access fact that still held at the cutoff becomes one
// 'baseline' row just before it (first transaction), then the older rows
// are deleted in batches. The replay answers the same for every instant
// after the cutoff. An interrupted pass is safe to resume: the next one
// compacts the remaining rows together with the baselines already
// written. Rows of erased accounts (subject NULL) are not carried over.
func (s *RetentionStore) PruneAccessHistory(ctx context.Context, before time.Time, entry func(int64) domain.AuditEntry) (int64, error) {
	compact := func(tx pgx.Tx) error {
		// One microsecond before the cutoff, so a real change stamped
		// exactly at the cutoff still orders after its baseline.
		_, err := tx.Exec(ctx, `
INSERT INTO access_history (at, actor_id, vault_id, subject_kind, subject_id, role_name, change, via)
SELECT $1::timestamptz - INTERVAL '1 microsecond', NULL, l.vault_id, l.subject_kind, l.subject_id, l.role_name, 'baseline', l.via
  FROM (SELECT DISTINCT ON (vault_id, subject_kind, subject_id, CASE WHEN subject_kind = 'user' THEN via END)
               vault_id, subject_kind, subject_id, role_name, change, via
          FROM access_history
         WHERE at < $1
           AND NOT (at = $1::timestamptz - INTERVAL '1 microsecond' AND change = 'baseline')
         ORDER BY vault_id, subject_kind, subject_id, CASE WHEN subject_kind = 'user' THEN via END, at DESC, id DESC) l
 WHERE l.change NOT IN ('remove', 'delete')
   AND (l.subject_id IS NOT NULL OR l.subject_kind IN ('org', 'book'))`, before)
		return err
	}
	n, err := s.batchedPrune(ctx, compact, `
DELETE FROM access_history WHERE id IN (
  SELECT id FROM access_history
   WHERE at < $1::timestamptz - INTERVAL '1 microsecond'
      OR (at = $1::timestamptz - INTERVAL '1 microsecond' AND change <> 'baseline')
   ORDER BY id LIMIT $2)`, before, entry)
	if err != nil {
		return n, fmt.Errorf("retention store: prune access history: %w", errMap(err))
	}
	return n, nil
}

// BookKind answers a book's kind; ok is false when the book no longer
// exists (its history stays readable).
func (s *RetentionStore) BookKind(ctx context.Context, vault uuid.UUID) (string, bool, error) {
	var kind string
	err := s.pool.QueryRow(ctx, `SELECT kind FROM vaults WHERE id = $1`, vault).Scan(&kind)
	if err == pgx.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("retention store: book kind: %w", errMap(err))
	}
	return kind, true, nil
}

// HistoryRows reads every row up to `to` that names the book or no book,
// in replay order, plus the earliest row time of the whole table.
// Now is the database clock, which stamps access_history rows.
func (s *RetentionStore) Now(ctx context.Context) (time.Time, error) {
	var t time.Time
	if err := s.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&t); err != nil {
		return time.Time{}, fmt.Errorf("retention store: now: %w", errMap(err))
	}
	return t, nil
}

func (s *RetentionStore) HistoryRows(ctx context.Context, vault uuid.UUID, to time.Time) ([]retention.Row, *time.Time, error) {
	var first *time.Time
	if err := s.pool.QueryRow(ctx, `SELECT MIN(at) FROM access_history`).Scan(&first); err != nil {
		return nil, nil, fmt.Errorf("retention store: history start: %w", errMap(err))
	}
	rows, err := s.pool.Query(ctx, `
SELECT id, at, vault_id, subject_kind, subject_id, COALESCE(role_name, ''), change, COALESCE(via, '')
  FROM access_history
 WHERE at <= $2 AND (vault_id = $1 OR vault_id IS NULL)
 ORDER BY at, id`, vault, to)
	if err != nil {
		return nil, nil, fmt.Errorf("retention store: history: %w", errMap(err))
	}
	defer rows.Close()
	var out []retention.Row
	for rows.Next() {
		var r retention.Row
		if err := rows.Scan(&r.ID, &r.At, &r.VaultID, &r.SubjectKind, &r.SubjectID, &r.RoleName, &r.Change, &r.Via); err != nil {
			return nil, nil, fmt.Errorf("retention store: history scan: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("retention store: history rows: %w", errMap(err))
	}
	return out, first, nil
}

// Usernames maps ids to current usernames (erased accounts are absent).
func (s *RetentionStore) Usernames(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]string, error) {
	out := map[uuid.UUID]string{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT id, username FROM users WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, fmt.Errorf("retention store: usernames: %w", errMap(err))
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[id] = name
	}
	return out, rows.Err()
}

// RecordAudit writes one audit row.
func (s *RetentionStore) RecordAudit(ctx context.Context, e domain.AuditEntry) error {
	return insertAudit(ctx, s.pool, e)
}

// ---- LGPD (§16.3) ------------------------------------------------------------------------

// ExportEnterprise is the enterprise part of a user's data export: org
// role, group memberships with their source, book memberships with who
// invited them, invites addressed to them and the access-history rows
// about them. Ids, names and timestamps only; never note data.
func (s *RetentionStore) ExportEnterprise(ctx context.Context, user uuid.UUID) (map[string]any, error) {
	out := map[string]any{}
	var role string
	var added time.Time
	switch err := s.pool.QueryRow(ctx, `SELECT role, added_at FROM org_members WHERE user_id = $1`, user).Scan(&role, &added); err {
	case nil:
		out["org_role"] = map[string]any{"role": role, "added_at": added}
	case pgx.ErrNoRows:
		out["org_role"] = nil
	default:
		return nil, fmt.Errorf("export org role: %w", errMap(err))
	}
	type q struct {
		key, sql string
	}
	for _, x := range []q{
		{"groups", `SELECT g.id::text AS group_id, g.slug, g.name, gm.role, CASE WHEN gm.manual THEN 'manual' ELSE 'idp' END AS source, gm.added_by::text AS added_by, gm.added_at
		              FROM group_members gm JOIN groups g ON g.id = gm.group_id WHERE gm.user_id = $1 ORDER BY g.slug`},
		{"book_memberships", `SELECT v.id::text AS vault_id, v.slug, v.name, r.name AS role, m.invited_by::text AS invited_by, m.joined_at
		              FROM vault_members m JOIN vaults v ON v.id = m.vault_id JOIN vault_roles r ON r.id = m.role_id
		             WHERE m.user_id = $1 ORDER BY v.slug`},
		{"invites_received", `SELECT i.vault_id::text AS vault_id, i.inviter_user_id::text AS invited_by, i.created_at, i.expires_at, i.revoked_at
		              FROM invites i WHERE i.invitee_user_id = $1 ORDER BY i.created_at`},
		{"access_history", `SELECT h.at, h.vault_id::text AS vault_id, h.subject_kind, h.role_name, h.change, h.via,
		                           COALESCE(h.actor_id = $1, false) AS by_self
		              FROM access_history h
		             WHERE (h.subject_kind = 'user' AND h.subject_id = $1) OR h.actor_id = $1
		             ORDER BY h.at, h.id`},
	} {
		rows, err := s.pool.Query(ctx, x.sql, user)
		if err != nil {
			return nil, fmt.Errorf("export %s: %w", x.key, errMap(err))
		}
		list, err := pgx.CollectRows(rows, pgx.RowToMap)
		if err != nil {
			return nil, fmt.Errorf("export %s: %w", x.key, errMap(err))
		}
		if list == nil {
			list = []map[string]any{}
		}
		out[x.key] = list
	}
	return out, nil
}
