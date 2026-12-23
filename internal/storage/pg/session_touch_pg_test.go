package pg

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

type touchEnv struct {
	*ssoEnv
	user domain.User
	svcs []*auth.Service // servers sharing the database
}

// newTouchEnv counts the row writes on the user's sessions.
func newTouchEnv(t *testing.T) *touchEnv {
	pool := ssoPool(t)
	e := &touchEnv{ssoEnv: &ssoEnv{ctx: context.Background(), pool: pool, users: NewUserStore(pool)}}
	for range 3 {
		p := ssoPool(t)
		svc, err := auth.NewService(authUsers{NewUserStore(p)}, NewSessionStore(p), NewConsentStore(p), NewAuditStore(p), auth.Config{})
		if err != nil {
			t.Fatal(err)
		}
		e.svcs = append(e.svcs, svc)
	}
	e.auth = e.svcs[0]
	e.user = e.localUser(t, "")
	id := strings.ReplaceAll(e.user.ID.String(), "-", "")
	for _, q := range []string{
		`CREATE TABLE touched_` + id + ` (n INT)`,
		`CREATE FUNCTION touched_fn_` + id + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN INSERT INTO touched_` + id + ` VALUES (1); RETURN NULL; END $$`,
		`CREATE TRIGGER touched_` + id + ` AFTER UPDATE ON sessions FOR EACH ROW WHEN (NEW.user_id = '` + e.user.ID.String() + `') EXECUTE FUNCTION touched_fn_` + id + `()`,
	} {
		if _, err := pool.Exec(e.ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(e.ctx, `DROP FUNCTION touched_fn_`+id+`() CASCADE`)
		_, _ = pool.Exec(e.ctx, `DROP TABLE touched_`+id)
	})
	return e
}

func (e *touchEnv) writes(t *testing.T) (n int) {
	t.Helper()
	if err := e.pool.QueryRow(e.ctx, `SELECT count(*) FROM touched_`+strings.ReplaceAll(e.user.ID.String(), "-", "")).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// session stores a session last used `ago`, with ttl left then.
func (e *touchEnv) session(t *testing.T, ago, ttl time.Duration, mod func(*domain.Session)) string {
	t.Helper()
	tok, err := auth.IssueToken()
	if err != nil {
		t.Fatal(err)
	}
	used := time.Now().UTC().Add(-ago)
	s := domain.Session{Token: tok, UserID: e.user.ID, CreatedAt: used, LastUsedAt: used, ExpiresAt: used.Add(ttl), Client: "web"}
	if mod != nil {
		mod(&s)
	}
	if err := NewSessionStore(e.pool).Create(e.ctx, s); err != nil {
		t.Fatal(err)
	}
	return tok
}

func (e *touchEnv) row(t *testing.T, tok string) domain.Session {
	t.Helper()
	s, err := NewSessionStore(e.pool).GetSession(e.ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const month = 30 * 24 * time.Hour // auth's default session TTL

// TestSessionTouch_OneWritePerMinuteAcrossServers: three servers, many
// requests at once.
func TestSessionTouch_OneWritePerMinuteAcrossServers(t *testing.T) {
	e := newTouchEnv(t)
	burst := func(tok string) {
		var wg sync.WaitGroup
		for i := range 60 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, _, err := e.svcs[i%3].Validate(e.ctx, tok); err != nil {
					t.Errorf("request %d: %v", i, err)
				}
			}()
		}
		wg.Wait()
	}
	burst(e.session(t, 30*time.Second, month, nil))
	if n := e.writes(t); n != 0 {
		t.Fatalf("%d writes inside the minute", n)
	}
	tok := e.session(t, 2*time.Hour, month, nil)
	start := time.Now()
	burst(tok)
	if n := e.writes(t); n != 1 {
		t.Fatalf("%d writes for one minute", n)
	}
	if left := e.row(t, tok).ExpiresAt.Sub(start); left < month-time.Second {
		t.Fatalf("expiry slid to %v from the request", left)
	}
	burst(tok)
	if n := e.writes(t); n != 1 {
		t.Fatalf("%d writes after a second burst", n)
	}
}

// TestSessionTouch_ExpiryAtMostAMinuteEarlier: whatever the age of the
// last write, after a request the stored expiry is less than a minute
// short of the full TTL.
func TestSessionTouch_ExpiryAtMostAMinuteEarlier(t *testing.T) {
	e := newTouchEnv(t)
	for _, ago := range []time.Duration{0, time.Second, 58 * time.Second, time.Minute, 5 * time.Minute, month - time.Minute} {
		tok := e.session(t, ago, month, nil)
		at := time.Now()
		if _, _, err := e.auth.Validate(e.ctx, tok); err != nil {
			t.Fatal(err)
		}
		if short := at.Add(month).Sub(e.row(t, tok).ExpiresAt); short > time.Minute {
			t.Errorf("last used %v ago: expires %v early", ago, short)
		}
	}
	// Restriction just lifted: the short expiry slides on the next request.
	tok := e.session(t, 0, 10*time.Minute, nil)
	if _, _, err := e.auth.Validate(e.ctx, tok); err != nil {
		t.Fatal(err)
	}
	if left := time.Until(e.row(t, tok).ExpiresAt); left < month-time.Minute {
		t.Errorf("a short expiry stayed: %v", left)
	}
	// Never past the root of the session.
	root := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
	tok = e.session(t, 5*time.Minute, 30*time.Minute, func(s *domain.Session) { s.RootExpiresAt = &root })
	if _, _, err := e.auth.Validate(e.ctx, tok); err != nil {
		t.Fatal(err)
	}
	if got := e.row(t, tok).ExpiresAt; !got.Equal(root) {
		t.Errorf("expiry %v, root %v", got, root)
	}
}

// TestSessionTouch_RefusedAtOnce: another server refuses right after the
// session is revoked, expired or its user disabled, also inside the
// minute without writes; a late touch brings nothing back.
func TestSessionTouch_RefusedAtOnce(t *testing.T) {
	e := newTouchEnv(t)
	store := NewSessionStore(e.pool)
	for name, c := range map[string]struct {
		end  func(tok string) error
		want error
	}{
		"revoked": {func(tok string) error { return store.DeleteSession(e.ctx, tok) }, domain.ErrTokenInvalid},
		"expired": {func(tok string) error {
			_, err := e.pool.Exec(e.ctx, `UPDATE sessions SET expires_at = NOW() - INTERVAL '1 second' WHERE token_hash = $1`, hashSessionToken(tok))
			return err
		}, domain.ErrTokenExpired},
		"disabled": {func(string) error {
			_, err := e.pool.Exec(e.ctx, `UPDATE users SET disabled_at = NOW() WHERE id = $1`, e.user.ID)
			return err
		}, domain.ErrTokenInvalid},
	} {
		tok := e.session(t, 0, month, nil)
		if _, _, err := e.svcs[0].Validate(e.ctx, tok); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := c.end(tok); err != nil {
			t.Fatal(err)
		}
		for i, svc := range e.svcs {
			want := c.want
			if i > 0 {
				want = domain.ErrTokenInvalid // the first refusal deleted the row
			}
			if _, _, err := svc.Validate(e.ctx, tok); !errors.Is(err, want) {
				t.Errorf("%s, server %d: %v", name, i, err)
			}
		}
		now := time.Now()
		if err := store.TouchSession(e.ctx, tok, now, now.Add(month)); err != nil {
			t.Fatal(err)
		}
		if _, err := store.GetSession(e.ctx, tok); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("%s: back after a touch: %v", name, err)
		}
		if _, err := e.pool.Exec(e.ctx, `UPDATE users SET disabled_at = NULL WHERE id = $1`, e.user.ID); err != nil {
			t.Fatal(err)
		}
	}
}

// TestSessionTouch_ExchangeAndRestrictedNeverSlide: their use is recorded,
// their expiry is not moved.
func TestSessionTouch_ExchangeAndRestrictedNeverSlide(t *testing.T) {
	e := newTouchEnv(t)
	slug := "t" + uuid.NewString()[:8]
	var pid, cid uuid.UUID
	if err := e.pool.QueryRow(e.ctx, `INSERT INTO identity_providers (slug, display_name, kind, issuer, client_id, enabled)
VALUES ($1, 'T', 'oidc', 'https://idp.example', 'lumi', TRUE) RETURNING id`, slug).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.pool.Exec(e.ctx, `DELETE FROM identity_providers WHERE id = $1`, pid) })
	if err := e.pool.QueryRow(e.ctx, `INSERT INTO exchange_clients (slug, provider_id, display_name, allowed_azp, required_scope, jwks)
VALUES ($1, $2, 'T', '{app}', 'lumi.exchange', '{"keys":[]}') RETURNING id`, slug, pid).Scan(&cid); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*domain.Session){
		"exchange": func(s *domain.Session) {
			exp := s.ExpiresAt
			s.Client, s.AuthMethod, s.RootExpiresAt, s.ExchangeClientID = domain.ClientExchange, "exchange:"+slug, &exp, &cid
		},
		"restricted": func(s *domain.Session) { s.Restricted = domain.SessionRestrictedMFAEnrolment },
	} {
		before := e.writes(t)
		tok := e.session(t, 10*time.Minute, time.Hour, mod)
		was := e.row(t, tok)
		for range 10 {
			if _, _, err := e.auth.Validate(e.ctx, tok); err != nil && !errors.Is(err, domain.ErrMFAEnrolmentRequired) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		now := e.row(t, tok)
		if !now.ExpiresAt.Equal(was.ExpiresAt) || !now.LastUsedAt.After(was.LastUsedAt) || e.writes(t) != before+1 {
			t.Errorf("%s: expiry %v -> %v, used %v -> %v, %d writes", name, was.ExpiresAt, now.ExpiresAt, was.LastUsedAt, now.LastUsedAt, e.writes(t)-before)
		}
	}
}
