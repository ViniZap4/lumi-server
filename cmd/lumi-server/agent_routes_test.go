package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/agent"
	"github.com/ViniZap4/lumi-server/internal/agent/agenttest"
	"github.com/ViniZap4/lumi-server/internal/audit"
	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/favicons"
	"github.com/ViniZap4/lumi-server/internal/federation"
	"github.com/ViniZap4/lumi-server/internal/feed"
	"github.com/ViniZap4/lumi-server/internal/invites"
	"github.com/ViniZap4/lumi-server/internal/members"
	"github.com/ViniZap4/lumi-server/internal/notes"
	"github.com/ViniZap4/lumi-server/internal/publish"
	"github.com/ViniZap4/lumi-server/internal/roles"
	"github.com/ViniZap4/lumi-server/internal/users"
	"github.com/ViniZap4/lumi-server/internal/vaults"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

type agUsers struct{ u domain.User }

func (a agUsers) GetByUsername(context.Context, string) (domain.User, error) {
	return domain.User{}, domain.ErrNotFound
}
func (a agUsers) GetByID(_ context.Context, id uuid.UUID) (domain.User, error) {
	if id == a.u.ID {
		return a.u, nil
	}
	return domain.User{}, domain.ErrNotFound
}
func (agUsers) CreateUser(context.Context, auth.CreateUserInput) (domain.User, error) {
	return domain.User{}, domain.ErrValidation
}
func (agUsers) UpdateDisplayName(context.Context, uuid.UUID, string) error  { return nil }
func (agUsers) UpdatePasswordHash(context.Context, uuid.UUID, string) error { return nil }

type agSessions struct{}

func (agSessions) CreateSession(context.Context, domain.Session) error { return nil }
func (agSessions) GetSession(context.Context, string) (domain.Session, error) {
	return domain.Session{}, domain.ErrNotFound
}
func (agSessions) TouchSession(context.Context, string, time.Time, time.Time) error { return nil }
func (agSessions) DeleteSession(context.Context, string) error                      { return nil }
func (agSessions) DeleteSessionsForUser(context.Context, uuid.UUID) (int, error)    { return 0, nil }

type agConsents struct{}

func (agConsents) RecordConsent(context.Context, domain.Consent) error { return nil }

type agAudit struct{}

func (agAudit) Record(context.Context, domain.AuditEntry) error { return nil }

// agentAllowed mirrors docs/SPEC-AI.md §3.4: the only (method, route)
// pairs an lpk_ token may reach.
var agentAllowed = map[string]bool{
	"GET /api/vaults":                            true,
	"GET /api/vaults/:vault":                     true,
	"GET /api/vaults/:vault/notes":               true,
	"GET /api/vaults/:vault/notes/:id":           true,
	"GET /api/vaults/:vault/notes/:id/content":   true,
	"GET /api/vaults/:vault/notes/:id/outline":   true,
	"GET /api/vaults/:vault/notes/:id/structure": true,
	"GET /api/vaults/:vault/changes":             true,
	"GET /api/vaults/:vault/ai-policy":           true,
	"POST /api/vaults/:vault/ops":                true,
	"POST /api/changesets/:id/revert":            true,
	"GET /api/agent-tokens/self":                 true,
	"GET /api/ai/confirmations/:id":              true,
}

// TestAgentToken_EveryRouteOfTheAPI mounts the server's route table (real
// handler structs, nil services) behind the real auth middleware with the
// agent gate, and sends a valid, fully scoped lpk_ token (destructive
// scope, the user Admin of the book, consent given) to every registered
// route. Everything outside the allowlist must be 403 agent_forbidden or
// refused as a non-session (401), never reach its handler; members, roles,
// invites, vault management, federation, audit, account and session
// routes are all in that set (the hard floor).
func TestAgentToken_EveryRouteOfTheAPI(t *testing.T) {
	user := domain.User{ID: uuid.New(), Username: "ana"}
	vault := uuid.New()
	store := agenttest.New()
	store.AddVault(vault, false)
	res := agenttest.NewResolver()
	res.Set(vault, user.ID, domain.CapAll)
	agentSvc := agent.NewService(store, res, nil, nil, nil)
	authSvc, err := auth.NewService(agUsers{user}, agSessions{}, agConsents{}, agAudit{}, auth.Config{BcryptCost: 4})
	if err != nil {
		t.Fatal(err)
	}
	authSvc.SetAgentGate(agentSvc)
	ctx := context.Background()
	if _, err := agentSvc.SetConsent(ctx, user.ID, "anthropic", nil, "always"); err != nil {
		t.Fatal(err)
	}
	secret, _, err := agentSvc.Mint(ctx, user.ID, agent.MintInput{Name: "cc", Runtime: "mcp", AllBooks: true, Scope: []string{"destructive"}})
	if err != nil {
		t.Fatal(err)
	}

	app := fiber.New()
	app.Use(recover.New())
	reached := map[string]bool{}
	app.Use(func(c *fiber.Ctx) error {
		err := c.Next()
		// A handler that ran with nil services panics (500) or answers
		// something other than the gate's refusals.
		reached[c.Method()+" "+c.Route().Path] = true
		return err
	})
	notesH := notes.NewHandlers(new(notes.Service))
	ws := wsync.NewHandler(new(wsync.Hub), res, nil, func(ctx context.Context, token string) (uuid.UUID, error) {
		_, u, err := authSvc.Validate(ctx, token)
		return u.ID, err
	}, nil)
	registerRoutes(app, auth.Required(authSvc),
		[]func(fiber.Router){
			auth.NewHandlers(authSvc).Register,
			invites.NewHandlers(nil).RegisterPublic,
			federation.NewHandlers(nil, nil).RegisterPublic,
			federation.NewRelayHandlers(nil, nil, zerolog.Nop()).Register,
			publish.NewHandlers(&publish.Service{}).Register,
			func(r fiber.Router) { ws.Register(r.Group("/api")) },
		},
		[]func(fiber.Router){
			users.NewHandlers(&users.Service{}, authSvc).Register,
			vaults.NewHandlers(new(vaults.Service)).Register,
			roles.NewHandlers(nil, res).Register,
			members.NewHandlers(nil, res).Register,
			audit.NewHandlers(nil, res).Register,
			notesH.Register,
			notesH.RegisterOps,
			favicons.NewHandlers(nil).Register,
			agent.NewHandlers(agentSvc, res).Register,
			feed.NewHandler(nil).Register,
			func(r fiber.Router) { invites.NewHandlers(nil).RegisterAuthed(r, nil) },
			federation.NewHandlers(nil, nil).RegisterAuthed,
			ws.RegisterTicket,
		},
	)

	seen := 0
	found := map[string]bool{}
	for _, rt := range app.GetRoutes(true) {
		if rt.Method == http.MethodHead || rt.Method == "USE" || !strings.HasPrefix(rt.Path, "/api/") {
			continue
		}
		key := rt.Method + " " + rt.Path
		path := strings.NewReplacer(":vault", vault.String(), ":id", "n1", ":user", uuid.NewString(), ":role", uuid.NewString(), ":slug", "s", ":token", "t", ":host", "example.com").Replace(rt.Path)
		req := httptest.NewRequest(rt.Method, path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+secret)
		req.Header.Set(agent.HeaderRun, "run-1")
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		body, _ := io.ReadAll(resp.Body)
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		seen++
		found[key] = true
		if agentAllowed[key] {
			if m["error"] == "agent_forbidden" || resp.StatusCode == http.StatusUnauthorized {
				t.Errorf("%s: allowed route refused: %d %s", key, resp.StatusCode, body)
			}
			continue
		}
		// Public routes (login, invites, federation, publish, WS) never
		// accept an lpk_ as a session: they answer as for an anonymous
		// caller, which is not a capability. Authenticated routes must
		// be refused by the agent gate.
		if resp.StatusCode == http.StatusForbidden && m["error"] == "agent_forbidden" {
			continue
		}
		if isPublicRoute(rt.Path) {
			continue
		}
		t.Errorf("%s: an lpk_ token got %d %s", key, resp.StatusCode, body)
	}
	if seen < 60 {
		t.Fatalf("only %d routes enumerated", seen)
	}
	for k := range agentAllowed {
		if !found[k] {
			t.Errorf("allow-listed %s is not a route of the server", k)
		}
	}
	t.Logf("%d routes checked", seen)
}

// isPublicRoute: routes outside the authenticated group (they guard
// themselves; an lpk_ never validates as their session).
func isPublicRoute(p string) bool {
	for _, pre := range []string{"/api/auth/", "/api/invites/", "/api/federation/", "/api/public/", "/api/info"} {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return strings.HasSuffix(p, "/sync")
}
