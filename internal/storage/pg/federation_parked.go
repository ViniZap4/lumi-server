package pg

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ParkedNoteStore keeps the unsent edits (a CRDT delta) of notes a follower hid
// (federation.ParkStore, E6 §14.5). Read by no API surface.
type ParkedNoteStore struct {
	pool *pgxpool.Pool
}

func NewParkedNoteStore(pool *pgxpool.Pool) *ParkedNoteStore { return &ParkedNoteStore{pool: pool} }

// Park stores (or replaces) a note's history.
func (s *ParkedNoteStore) Park(ctx context.Context, vaultID uuid.UUID, noteID, epoch string, state []byte) error {
	const q = `
INSERT INTO federation_parked_notes (vault_id, note_id, crdt_epoch, state, parked_at)
VALUES ($1, $2, $3, $4, now())
ON CONFLICT (vault_id, note_id) DO UPDATE
   SET crdt_epoch = EXCLUDED.crdt_epoch, state = EXCLUDED.state, parked_at = now()`
	if _, err := s.pool.Exec(ctx, q, vaultID, noteID, epoch, state); err != nil {
		return fmt.Errorf("parked notes: park: %w", errMap(err))
	}
	return nil
}

// Unpark returns and removes the history parked under epoch; nil when
// none (a history under another epoch stays).
func (s *ParkedNoteStore) Unpark(ctx context.Context, vaultID uuid.UUID, noteID, epoch string) ([]byte, error) {
	var state []byte
	err := s.pool.QueryRow(ctx, `
DELETE FROM federation_parked_notes WHERE vault_id = $1 AND note_id = $2 AND crdt_epoch = $3
RETURNING state`, vaultID, noteID, epoch).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("parked notes: unpark: %w", errMap(err))
	}
	return state, nil
}

// DropParked erases a note's parked history (home deleted it).
func (s *ParkedNoteStore) DropParked(ctx context.Context, vaultID uuid.UUID, noteID string) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM federation_parked_notes WHERE vault_id = $1 AND note_id = $2`, vaultID, noteID); err != nil {
		return fmt.Errorf("parked notes: drop: %w", errMap(err))
	}
	return nil
}

// DropParkedVault erases every delta parked for a book (a sever).
func (s *ParkedNoteStore) DropParkedVault(ctx context.Context, vaultID uuid.UUID) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM federation_parked_notes WHERE vault_id = $1`, vaultID); err != nil {
		return fmt.Errorf("parked notes: drop vault: %w", errMap(err))
	}
	return nil
}

// PurgeParked erases histories parked before cutoff.
func (s *ParkedNoteStore) PurgeParked(ctx context.Context, cutoff time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM federation_parked_notes WHERE parked_at < $1`, cutoff)
	if err != nil {
		return 0, fmt.Errorf("parked notes: purge: %w", errMap(err))
	}
	return tag.RowsAffected(), nil
}
