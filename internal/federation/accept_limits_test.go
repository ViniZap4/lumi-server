package federation

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

type stuckInvites struct{ *fakeInviteRepo }

func (stuckInvites) Accept(ctx context.Context, _ string, _ domain.Federation, _ func(context.Context) (bool, error)) error {
	<-ctx.Done()
	return ctx.Err()
}

// Nobody signs in to accept, so an accept has an end of its own, answered
// 503, and one address has a budget like on the other public routes.
func TestAccept_EndsByItself(t *testing.T) {
	defer func(d time.Duration) { acceptTimeout = d }(acceptTimeout)
	acceptTimeout = 30 * time.Millisecond
	fx := newFedFixture(t, "https://home.example.com")
	inv := fx.mintInvite(t, "")
	req, _ := signedAccept(t, inv.Token, "https://follower.example.com")
	fx.svc.invites = stuckInvites{fx.invites}
	_, err := fx.svc.Accept(context.Background(), req)
	var coded *domain.CodedError
	if !errors.As(err, &coded) || coded.Status != 503 || coded.Code != "unavailable" {
		t.Fatalf("a stuck accept: %v", err)
	}
	fx.svc.invites = fx.invites
	if _, err := fx.svc.Accept(context.Background(), req); err != nil {
		t.Fatalf("again: %v", err)
	}
}

func TestAccept_RateLimited(t *testing.T) {
	fx := newFedFixture(t, "https://home.example.com")
	app := fiber.New(fiber.Config{Immutable: true})
	NewHandlers(fx.svc, nil).RegisterPublic(app)
	last := 0
	for range 61 {
		r := httptest.NewRequest("POST", "/api/federation/accept", strings.NewReader(`{}`))
		r.Header.Set("Content-Type", "application/json")
		resp, err := app.Test(r, -1)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode == 429 && last == 0 {
			t.Fatal("limited at the first request")
		}
		last = resp.StatusCode
		_ = resp.Body.Close()
	}
	if last != 429 {
		t.Fatalf("request 61 answered %d", last)
	}
}
