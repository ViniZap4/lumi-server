package webhooks

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/secretbox"
)

type roleResolver map[uuid.UUID]domain.CapabilitySet

func (r roleResolver) RoleForUser(_ context.Context, _ uuid.UUID, u uuid.UUID) (domain.Role, error) {
	caps, ok := r[u]
	if !ok {
		return domain.Role{}, domain.ErrNotFound
	}
	return domain.Role{Capabilities: caps}, nil
}

type noStepUp struct{}

func (noStepUp) FreshSession(*domain.Session) bool { return false }

func gateApp(t *testing.T, enabled bool, res roleResolver, user uuid.UUID, agent bool) *fiber.App {
	t.Helper()
	box, _ := secretbox.New(make([]byte, 32), nil)
	svc := NewService(nil, box, nil, nil, nil, Config{Enabled: enabled}, zerolog.Nop())
	app := fiber.New()
	api := app.Group("/api", func(c *fiber.Ctx) error {
		c.Locals("lumi.user_id", user)
		if agent {
			c.Locals("lumi.agent", &domain.AgentContext{VaultID: uuid.Nil})
		}
		return c.Next()
	})
	NewHandlers(svc, res, noStepUp{}).Register(api)
	return app
}

func call(t *testing.T, app *fiber.App, method, path, body string) (int, string) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, r)
	req.Header.Set("Content-Type", "application/json")
	res, err := app.Test(req, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

// §3, §6.3: every /webhooks and /event-log route needs webhook.manage on
// the book, refuses agent tokens (session only) and answers 404 while the
// server runs no webhooks; creating and rotating need a fresh step-up.
// The pull API needs note.read.
func TestWebhooks_RoutesCheckCapabilities(t *testing.T) {
	vault := uuid.New()
	editor, admin, outsider := uuid.New(), uuid.New(), uuid.New()
	res := roleResolver{editor: domain.SeedRoles()["Editor"], admin: domain.SeedRoles()["Admin"]}
	if !res[admin].Has(domain.CapWebhookManage) || res[editor].Has(domain.CapWebhookManage) {
		t.Fatal("seed roles: webhook.manage must be Admin only")
	}
	base := "/api/vaults/" + vault.String()
	id := uuid.NewString()
	routes := [][3]string{
		{"GET", base + "/webhooks", ""}, {"POST", base + "/webhooks", `{"url":"https://example.com/x"}`},
		{"GET", base + "/webhooks/" + id, ""}, {"PATCH", base + "/webhooks/" + id, `{"status":"paused"}`},
		{"DELETE", base + "/webhooks/" + id, ""}, {"POST", base + "/webhooks/" + id + "/rotate", ""},
		{"POST", base + "/webhooks/" + id + "/test", ""}, {"GET", base + "/webhooks/" + id + "/deliveries", ""},
		{"POST", base + "/webhooks/" + id + "/deliveries/1/redeliver", ""}, {"POST", base + "/webhooks/" + id + "/redrive", ""},
		{"GET", base + "/event-log", ""}, {"PUT", base + "/event-log", `{"log":true}`},
	}
	for _, who := range []uuid.UUID{editor, outsider} {
		app := gateApp(t, true, res, who, false)
		for _, r := range routes {
			if st, body := call(t, app, r[0], r[1], r[2]); st != http.StatusForbidden {
				t.Errorf("%s %s without webhook.manage: %d %s", r[0], r[1], st, body)
			}
		}
	}
	agentApp := gateApp(t, true, roleResolver{admin: domain.SeedRoles()["Admin"]}, admin, true)
	for _, r := range routes {
		if st, body := call(t, agentApp, r[0], r[1], r[2]); st != http.StatusForbidden || !strings.Contains(body, "agent_forbidden") {
			t.Errorf("%s %s as an agent: %d %s", r[0], r[1], st, body)
		}
	}
	off := gateApp(t, false, res, admin, false)
	if st, _ := call(t, gateApp(t, false, res, editor, false), "GET", base+"/webhooks", ""); st != http.StatusForbidden {
		t.Errorf("webhooks off answers a non-manager %d, want 403 (no config leak)", st)
	}
	for _, r := range routes[:10] {
		if st, _ := call(t, off, r[0], r[1], r[2]); st != http.StatusNotFound {
			t.Errorf("%s %s with webhooks off: %d", r[0], r[1], st)
		}
	}
	on := gateApp(t, true, res, admin, false)
	for _, r := range [][3]string{routes[1], routes[5], {"PATCH", base + "/webhooks/" + id, `{"status":"active"}`}} {
		if st, _ := call(t, on, r[0], r[1], r[2]); st != http.StatusPreconditionRequired {
			t.Errorf("%s %s without step-up: %d", r[0], r[1], st)
		}
	}
	if st, _ := call(t, gateApp(t, true, res, outsider, false), "GET", base+"/events", ""); st != http.StatusForbidden {
		t.Errorf("pull without note.read: %d", st)
	}
	if st, _ := call(t, on, "GET", base+"/events?after=-1", ""); st != http.StatusBadRequest {
		t.Errorf("bad cursor: %d", st)
	}
}
