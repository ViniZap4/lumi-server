package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// countedSessions counts the writes Validate asks for and applies them.
type countedSessions struct {
	*memSessions
	writes int
}

func (s *countedSessions) TouchSession(_ context.Context, t string, used, expires time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes++
	x := s.m[t]
	x.LastUsedAt, x.ExpiresAt = used, expires
	s.m[t] = x
	return nil
}

func (s *countedSessions) put(x domain.Session) { s.m[x.Token] = x }

// TestValidate_TouchesOncePerMinute: requests inside a minute reach the
// store for the check only, and the checks refuse at once all the same.
func TestValidate_TouchesOncePerMinute(t *testing.T) {
	svc, _, mem, u := newLockoutService(t)
	st := &countedSessions{memSessions: mem}
	svc.sessions = st
	ctx, now := context.Background(), time.Now().UTC()
	ttl := svc.cfg.SessionTTL
	validate := func(want error, writes int, what string) {
		t.Helper()
		if _, _, err := svc.Validate(ctx, "t"); !errors.Is(err, want) || st.writes != writes {
			t.Fatalf("%s: %v, %d writes, want %v, %d", what, err, st.writes, want, writes)
		}
	}
	st.put(domain.Session{Token: "t", UserID: u.ID, LastUsedAt: now.Add(-50 * time.Second), ExpiresAt: now.Add(ttl - 50*time.Second)})
	for range 20 {
		validate(nil, 0, "inside the minute")
	}
	st.put(domain.Session{Token: "t", UserID: u.ID, LastUsedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)})
	for range 20 {
		validate(nil, 1, "a minute later")
	}
	if got := st.m["t"].ExpiresAt; got.Before(now.Add(ttl)) {
		t.Fatalf("expiry %v did not slide", got)
	}
	// A lifted restriction leaves a short expiry: it slides at once.
	st.put(domain.Session{Token: "t", UserID: u.ID, LastUsedAt: now, ExpiresAt: now.Add(10 * time.Minute)})
	validate(nil, 2, "short expiry")

	st.put(domain.Session{Token: "t", UserID: u.ID, LastUsedAt: now, ExpiresAt: now.Add(-time.Second)})
	validate(domain.ErrTokenExpired, 2, "expired")
	root := now.Add(-time.Second)
	st.put(domain.Session{Token: "t", UserID: u.ID, LastUsedAt: now, ExpiresAt: now.Add(ttl), RootExpiresAt: &root})
	validate(domain.ErrTokenExpired, 2, "past the root")
	st.put(domain.Session{Token: "t", UserID: u.ID, LastUsedAt: now, ExpiresAt: now.Add(ttl)})
	validate(nil, 2, "live")
	delete(st.m, "t")
	validate(domain.ErrTokenInvalid, 2, "revoked")
	st.put(domain.Session{Token: "t", UserID: u.ID, LastUsedAt: now, ExpiresAt: now.Add(ttl)})
	u.DisabledAt = &now
	validate(domain.ErrTokenInvalid, 2, "disabled")
}
