package pg

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ViniZap4/lumi-server/internal/deviceflow"
)

// DeviceCodeStore implements deviceflow.Store (docs/SPEC-ENTERPRISE.md
// §11). Device and user codes are stored only as SHA-256.
type DeviceCodeStore struct {
	pool *pgxpool.Pool
}

func NewDeviceCodeStore(pool *pgxpool.Pool) *DeviceCodeStore { return &DeviceCodeStore{pool: pool} }

var _ deviceflow.Store = (*DeviceCodeStore)(nil)

// deviceCodeGrace keeps expired rows long enough for a late poll to get
// expired_token instead of invalid_grant.
const deviceCodeGrace = time.Hour

func (s *DeviceCodeStore) Create(ctx context.Context, r deviceflow.Row) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM device_codes WHERE expires_at <= $1`, r.CreatedAt.Add(-deviceCodeGrace)); err != nil {
			return fmt.Errorf("device codes: purge: %w", errMap(err))
		}
		// Expire live rows that ran out, so the live user-code index only
		// holds codes that can still be approved.
		if _, err := tx.Exec(ctx, `UPDATE device_codes SET state = 'expired'
WHERE expires_at <= $1 AND state IN ('pending', 'approved', 'denied')`, r.CreatedAt); err != nil {
			return fmt.Errorf("device codes: expire: %w", errMap(err))
		}
		_, err := tx.Exec(ctx, `
INSERT INTO device_codes (device_code_hash, user_code_hash, client, label, requester_ip, state, interval_s, created_at, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			r.DeviceCodeHash, r.UserCodeHash, r.Client, r.Label, r.RequesterIP, r.State, r.Interval, r.CreatedAt, r.ExpiresAt)
		if err != nil {
			return fmt.Errorf("device codes: create: %w", errMap(err))
		}
		return nil
	})
}

func (s *DeviceCodeStore) CountLive(ctx context.Context, ip string, now time.Time) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM device_codes
WHERE requester_ip = $1 AND expires_at > $2 AND state IN ('pending', 'approved', 'denied')`, ip, now).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("device codes: count: %w", errMap(err))
	}
	return n, nil
}

const deviceCodeCols = `device_code_hash, user_code_hash, client, label, requester_ip, state, interval_s,
last_poll_at, user_id, COALESCE(approver_ref, ''), COALESCE(root_auth_method, ''), root_expires_at, root_authenticated_at, created_at, expires_at`

func scanDeviceCode(row pgx.Row) (deviceflow.Row, error) {
	var r deviceflow.Row
	err := row.Scan(&r.DeviceCodeHash, &r.UserCodeHash, &r.Client, &r.Label, &r.RequesterIP, &r.State, &r.Interval,
		&r.LastPollAt, &r.UserID, &r.ApproverRef, &r.RootAuthMethod, &r.RootExpiresAt, &r.RootAuthenticatedAt, &r.CreatedAt, &r.ExpiresAt)
	if err != nil {
		return deviceflow.Row{}, fmt.Errorf("device codes: get: %w", errMap(err))
	}
	return r, nil
}

func (s *DeviceCodeStore) GetByDevice(ctx context.Context, h string) (deviceflow.Row, error) {
	return scanDeviceCode(s.pool.QueryRow(ctx, `SELECT `+deviceCodeCols+` FROM device_codes WHERE device_code_hash = $1`, h))
}

func (s *DeviceCodeStore) GetLiveByUserCode(ctx context.Context, h string) (deviceflow.Row, error) {
	return scanDeviceCode(s.pool.QueryRow(ctx, `SELECT `+deviceCodeCols+` FROM device_codes
WHERE user_code_hash = $1 AND state IN ('pending', 'approved', 'denied')`, h))
}

// Transition is a compare-and-swap on (state, interval, last poll), so a
// code moves once: two polls of an approved code cannot both get a token.
func (s *DeviceCodeStore) Transition(ctx context.Context, old, next deviceflow.Row) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
UPDATE device_codes
   SET state = $2, interval_s = $3, last_poll_at = $4, user_id = $5,
       approver_ref = NULLIF($6, ''), root_auth_method = NULLIF($7, ''), root_expires_at = $8,
       root_authenticated_at = $12
 WHERE device_code_hash = $1
   AND state = $9 AND interval_s = $10 AND last_poll_at IS NOT DISTINCT FROM $11`,
		old.DeviceCodeHash, next.State, next.Interval, next.LastPollAt, next.UserID,
		next.ApproverRef, next.RootAuthMethod, next.RootExpiresAt,
		old.State, old.Interval, old.LastPollAt, next.RootAuthenticatedAt)
	if err != nil {
		return false, fmt.Errorf("device codes: transition: %w", errMap(err))
	}
	return tag.RowsAffected() == 1, nil
}
