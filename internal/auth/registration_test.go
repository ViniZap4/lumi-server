package auth

import (
	"context"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
)

// Registration policy on POST /api/auth/register (docs/SPEC-ADMIN.md
// §3.9). memRepo.CreateUser always fails, so 500 means the signup got as
// far as the insert and 403 that the policy refused it.

func postRegister(t *testing.T, svc *Service) (int, string) {
	t.Helper()
	app := fiber.New(fiber.Config{Immutable: true})
	NewHandlers(svc).Register(app)
	req := httptest.NewRequest("POST", "/api/auth/register", strings.NewReader(`{"username":"newbie","password":"correct horse 9"}`))
	req.Header.Set("Content-Type", "application/json")
	res, err := app.Test(req, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestRegistration_PolicyInForce(t *testing.T) {
	reader := func(p RegistrationPolicy) func(context.Context) RegistrationPolicy {
		return func(context.Context) RegistrationPolicy { return p }
	}
	for _, c := range []struct {
		name string
		env  RegistrationPolicy
		hook func(context.Context) RegistrationPolicy
		open bool
	}{
		{"env closed", PolicyInviteOnly, nil, false},
		{"env open", PolicyOpen, nil, true},
		{"reader closes an open env", PolicyOpen, reader(PolicyInviteOnly), false},
		{"reader opens a closed env", PolicyInviteOnly, reader(PolicyOpen), true},
		{"unknown value is closed", PolicyOpen, reader("OPEN"), false},
		{"empty value is closed", PolicyOpen, reader(""), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			svc, _, _, _ := newLockoutService(t)
			svc.cfg.RegistrationPolicy = c.env
			svc.SetRegistrationPolicy(c.hook)
			code, body := postRegister(t, svc)
			if c.open && code != 500 || !c.open && (code != 403 || !strings.Contains(body, `"registration_closed"`)) {
				t.Fatalf("%d %s", code, body)
			}
		})
	}
}

// TestRegistration_ClosedWhileInFlight: a signup that passed the first
// check while registration was open is refused when an admin closes it
// before the account is inserted.
func TestRegistration_ClosedWhileInFlight(t *testing.T) {
	svc, _, _, _ := newLockoutService(t)
	reads := 0
	svc.SetRegistrationPolicy(func(context.Context) RegistrationPolicy {
		if reads++; reads == 1 {
			return PolicyOpen
		}
		return PolicyInviteOnly
	})
	if code, body := postRegister(t, svc); code != 403 || !strings.Contains(body, `"registration_closed"`) || reads != 2 {
		t.Fatalf("%d %s (%d reads)", code, body, reads)
	}
}
