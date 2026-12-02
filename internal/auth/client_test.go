package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// The client kind declared at sign-in is stored with the session (the
// executor derives op:<client> from it); an unknown kind is refused, and
// a sign-in that does not say is cli.
func TestLoginRecordsClientKind(t *testing.T) {
	svc, _, sessions, _ := newLockoutService(t)
	ctx := context.Background()
	for in, want := range map[string]string{"tui": "tui", "Apple": "apple", "web": "web", "": "cli"} {
		s, err := svc.Login(ctx, LoginInput{Username: "alice", Password: "correct horse 9", Client: in})
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		stored, err := sessions.GetSession(ctx, s.Token)
		if err != nil || stored.ClientOf() != want {
			t.Fatalf("%q: stored %+v %v", in, stored, err)
		}
		if _, u, err := svc.Validate(ctx, s.Token); err != nil || u.Username != "alice" {
			t.Fatalf("validate: %v", err)
		}
	}
	if _, err := svc.Login(ctx, LoginInput{Username: "alice", Password: "correct horse 9", Client: "ai:mcp"}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("bogus client: %v", err)
	}
}

func TestRedeemDeviceLinkClientKind(t *testing.T) {
	svc, sessions, _, _, _ := newLinkService(t)
	issuer := login(t, svc)
	code, _, err := svc.IssueDeviceLink(context.Background(), issuer, rfcChallenge, "Lumi")
	if err != nil {
		t.Fatal(err)
	}
	s, err := svc.RedeemDeviceLinkAs(context.Background(), code, rfcVerifier, "lumi tui", "tui", "198.51.100.1", "")
	if err != nil {
		t.Fatal(err)
	}
	if stored, _ := sessions.GetSession(context.Background(), s.Token); stored.Client != "tui" {
		t.Fatalf("client %q", stored.Client)
	}
}
