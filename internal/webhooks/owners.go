package webhooks

import (
	"context"
	"sync"

	"github.com/google/uuid"
)

// ownerQueue coalesces owner re-checks: every access invalidation and
// every disabled account asks for one, and a single worker runs them, so
// a burst of invalidations is one pass per book, never one goroutine
// each.
type ownerQueue struct {
	mu    sync.Mutex
	all   bool
	books map[uuid.UUID]bool
	wake  chan struct{}
}

// RequestOwnerCheck queues a re-check of a book's subscription owners
// (nil: every book, e.g. an account was disabled). It never blocks.
func (s *Service) RequestOwnerCheck(vaultID *uuid.UUID) {
	q := &s.owners
	q.mu.Lock()
	if vaultID == nil {
		q.all = true
	} else if !q.all {
		q.books[*vaultID] = true
	}
	q.mu.Unlock()
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// take empties the queue: all, or the books asked for.
func (q *ownerQueue) take() (bool, []uuid.UUID) {
	q.mu.Lock()
	defer q.mu.Unlock()
	all := q.all
	var books []uuid.UUID
	if !all {
		for id := range q.books {
			books = append(books, id)
		}
	}
	q.all = false
	q.books = map[uuid.UUID]bool{}
	return all, books
}

// RunOwnerChecks is the single owner-check worker; it returns when ctx
// ends.
func (s *Service) RunOwnerChecks(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.owners.wake:
		}
		s.drainOwnerChecks(ctx)
	}
}

func (s *Service) drainOwnerChecks(ctx context.Context) {
	all, books := s.owners.take()
	if all {
		if err := s.CheckOwners(ctx, nil); err != nil && ctx.Err() == nil {
			s.log.Warn().Err(err).Msg("webhooks: owner check")
		}
		return
	}
	for _, id := range books {
		id := id
		if err := s.CheckOwners(ctx, &id); err != nil && ctx.Err() == nil {
			s.log.Warn().Err(err).Msg("webhooks: owner check")
		}
	}
}
