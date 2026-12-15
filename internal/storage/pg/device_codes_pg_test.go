package pg

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/deviceflow"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// authUsers adapts *UserStore to auth.UserRepo for these tests.
type authUsers struct{ *UserStore }

func (a authUsers) CreateUser(ctx context.Context, in auth.CreateUserInput) (domain.User, error) {
	return a.UserStore.CreateUser(ctx, CreateUserInput{Username: in.Username, PasswordHash: in.PasswordHash, DisplayName: in.DisplayName})
}

// TestDeviceFlowAgainstPostgres runs code → verify → approve → token on
// migration 0021 and checks the session's lineage (§9.8, T28): auth_method
// device, the approver's root method, its parent, and an expiry capped by
// the approver's SSO root. Also TestSessions_DerivedCappedByParent's
// device-flow half. Needs LUMI_TEST_DATABASE_URL.
func TestDeviceFlowAgainstPostgres(t *testing.T) {
	dsn := os.Getenv("LUMI_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LUMI_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	if err := Migrate(ctx, dsn, "../../../migrations"); err != nil {
		t.Fatal(err)
	}
	pool, err := New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	users, sessions := NewUserStore(pool), NewSessionStore(pool)
	authSvc, err := auth.NewService(authUsers{users}, sessions, NewConsentStore(pool), NewAuditStore(pool), auth.Config{Logger: zerolog.Nop()})
	if err != nil {
		t.Fatal(err)
	}
	ana, err := users.CreateUser(ctx, CreateUserInput{Username: "df-" + uuid.NewString()[:8], PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	rootDeadline := time.Now().Add(time.Hour).UTC().Truncate(time.Microsecond)
	parent, err := authSvc.IssueSessionWithLineage(ctx, ana.ID, "web", auth.Lineage{AuthMethod: "sso:acme", RootExpiresAt: &rootDeadline})
	if err != nil {
		t.Fatal(err)
	}
	svc := deviceflow.NewService(deviceflow.Config{
		Store: NewDeviceCodeStore(pool), Sessions: authSvc, Users: users, Audit: NewAuditStore(pool),
		Logger: zerolog.Nop(), VerificationURI: "https://lumi.example/#/dispositivo",
	})
	g, err := svc.Code(ctx, "tui", "laptop", "203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Token(ctx, g.DeviceCode, ""); err == nil || err.(*deviceflow.Error).Code != "authorization_pending" {
		t.Fatalf("pending poll: %v", err)
	}
	req, err := svc.Verify(ctx, parent, g.UserCode)
	if err != nil || req.Client != "tui" || req.Label != "laptop" || req.Requester != "203.0.113.x" {
		t.Fatalf("verify: %+v %v", req, err)
	}
	if err := svc.Approve(ctx, parent, g.UserCode, ""); err != nil {
		t.Fatal(err)
	}
	// Respect the interval, then two concurrent polls: exactly one token.
	time.Sleep(5100 * time.Millisecond)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var tokens []domain.Session
	var refusals []string
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := svc.Token(ctx, g.DeviceCode, "")
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				tokens = append(tokens, s)
			} else {
				refusals = append(refusals, err.Error())
			}
		}()
	}
	wg.Wait()
	if len(tokens) != 1 {
		t.Fatalf("tokens %d, refusals %v", len(tokens), refusals)
	}
	got, err := sessions.GetSession(ctx, tokens[0].Token)
	if err != nil {
		t.Fatal(err)
	}
	if got.AuthMethod != "device" || got.RootAuthMethod != "sso:acme" || got.ParentRef != auth.SessionRef(parent.Token) || got.Client != "tui" {
		t.Fatalf("lineage: %+v", got)
	}
	if got.RootExpiresAt == nil || !got.RootExpiresAt.Equal(rootDeadline) || got.ExpiresAt.After(rootDeadline) {
		t.Fatalf("expiry not capped by the root: expires %v root %v", got.ExpiresAt, got.RootExpiresAt)
	}
	// Sliding renewal never passes the root either.
	vs, _, err := authSvc.Validate(ctx, tokens[0].Token)
	if err != nil || vs.ExpiresAt.After(rootDeadline) {
		t.Fatalf("validate: %v %v", vs.ExpiresAt, err)
	}
	if _, err := svc.Token(ctx, g.DeviceCode, ""); err == nil || err.(*deviceflow.Error).Code != "invalid_grant" {
		t.Fatalf("consumed: %v", err)
	}
	// The stored row holds only hashes.
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM device_codes WHERE device_code_hash = $1 OR user_code_hash = $2`,
		g.DeviceCode, deviceflow.NormalizeUserCode(g.UserCode)).Scan(&n); err != nil || n != 0 {
		t.Fatalf("raw codes stored: %d %v", n, err)
	}
}
