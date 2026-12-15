package orgs

import (
	"context"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// StepUpTTL is how long a step-up mark lasts (docs/SPEC-ENTERPRISE.md
// §13.4).
const StepUpTTL = auth.StepUpTTL

// StepUpStore persists step-up marks on the session row
// (sessions.step_up_at, migration 0022; *pg.SessionStore).
type StepUpStore interface {
	MarkStepUp(ctx context.Context, token string, at time.Time) error
}

// stepUpFailLimit bounds wrong passwords per user per window (the login
// lockout does not count step-up attempts).
const (
	stepUpFailLimit  = 5
	stepUpFailWindow = 15 * time.Minute
)

// StepUps holds the 5-minute step-up marks per session and the
// wrong-password budget. With a store (E4) the marks live in
// sessions.step_up_at and survive restarts; without one (unit tests)
// they stay in memory.
type StepUps struct {
	mu    sync.Mutex
	marks map[string]time.Time // session key → marked at (no store)
	fails map[uuid.UUID][]time.Time
	now   func() time.Time
	store StepUpStore
}

// WithStore persists marks in the session rows.
func (s *StepUps) WithStore(st StepUpStore) *StepUps {
	s.store = st
	return s
}

// MarkSession records a fresh step-up for sess.
func (s *StepUps) MarkSession(ctx context.Context, sess *domain.Session) (time.Time, error) {
	now := s.now()
	if s.store != nil {
		return now, s.store.MarkStepUp(ctx, sess.Token, now)
	}
	s.Mark(SessionKey(sess.Token))
	return now, nil
}

// FreshSession reports a step-up on sess within StepUpTTL.
func (s *StepUps) FreshSession(sess *domain.Session) bool {
	if sess == nil || sess.Restricted != "" {
		return false
	}
	if s.store != nil {
		return auth.StepUpFresh(sess, s.now())
	}
	return s.Fresh(SessionKey(sess.Token))
}

func NewStepUps() *StepUps {
	return &StepUps{marks: map[string]time.Time{}, fails: map[uuid.UUID][]time.Time{}, now: time.Now}
}

// Mark records a fresh step-up for the session.
func (s *StepUps) Mark(sessionKey string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.marks[sessionKey] = now
	if len(s.marks) > 4096 {
		for k, at := range s.marks {
			if now.Sub(at) >= StepUpTTL {
				delete(s.marks, k)
			}
		}
	}
}

// Fresh reports a step-up within the last StepUpTTL.
func (s *StepUps) Fresh(sessionKey string) bool {
	if sessionKey == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at, ok := s.marks[sessionKey]
	return ok && s.now().Sub(at) < StepUpTTL
}

// Allow reports whether the user may try a password now.
func (s *StepUps) Allow(user uuid.UUID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.recentLocked(user)) < stepUpFailLimit
}

// Fail records a wrong password.
func (s *StepUps) Fail(user uuid.UUID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fails[user] = append(s.recentLocked(user), s.now())
}

func (s *StepUps) recentLocked(user uuid.UUID) []time.Time {
	now := s.now()
	var keep []time.Time
	for _, t := range s.fails[user] {
		if now.Sub(t) < stepUpFailWindow {
			keep = append(keep, t)
		}
	}
	if keep == nil {
		delete(s.fails, user)
	} else {
		s.fails[user] = keep
	}
	return keep
}
