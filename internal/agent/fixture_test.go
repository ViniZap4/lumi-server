package agent_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/agent"
	"github.com/ViniZap4/lumi-server/internal/agent/agenttest"
	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// ---- auth fakes ------------------------------------------------------------------

type users struct{ m map[uuid.UUID]domain.User }

func (u *users) GetByUsername(context.Context, string) (domain.User, error) {
	return domain.User{}, domain.ErrNotFound
}
func (u *users) GetByID(_ context.Context, id uuid.UUID) (domain.User, error) {
	x, ok := u.m[id]
	if !ok {
		return domain.User{}, domain.ErrNotFound
	}
	return x, nil
}
func (u *users) CreateUser(context.Context, auth.CreateUserInput) (domain.User, error) {
	return domain.User{}, domain.ErrValidation
}
func (u *users) UpdateDisplayName(context.Context, uuid.UUID, string) error  { return nil }
func (u *users) UpdatePasswordHash(context.Context, uuid.UUID, string) error { return nil }

type sessions struct {
	mu sync.Mutex
	m  map[string]domain.Session
}

func (s *sessions) CreateSession(_ context.Context, x domain.Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[x.Token] = x
	return nil
}
func (s *sessions) GetSession(_ context.Context, t string) (domain.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, ok := s.m[t]
	if !ok {
		return domain.Session{}, domain.ErrNotFound
	}
	return x, nil
}
func (s *sessions) TouchSession(context.Context, string, time.Time, time.Time) error { return nil }
func (s *sessions) DeleteSession(context.Context, string) error                      { return nil }
func (s *sessions) DeleteSessionsForUser(context.Context, uuid.UUID) (int, error)    { return 0, nil }

type consents struct{}

func (consents) RecordConsent(context.Context, domain.Consent) error { return nil }

type auditLog struct {
	mu      sync.Mutex
	entries []domain.AuditEntry
}

func (a *auditLog) Record(_ context.Context, e domain.AuditEntry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries = append(a.entries, e)
	return nil
}

func (a *auditLog) actions() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []string{}
	for _, e := range a.entries {
		out = append(out, e.Action)
	}
	return out
}

type feedRec struct {
	mu       sync.Mutex
	confirms []map[string]any
	updated  []string
}

func (f *feedRec) AIConfirm(_ uuid.UUID, data any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.confirms = append(f.confirms, data.(map[string]any))
}
func (f *feedRec) VaultUpdated(_ uuid.UUID, fields ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updated = append(f.updated, fields...)
}

// ---- fixture ------------------------------------------------------------------------

type fixture struct {
	t        *testing.T
	app      *fiber.App
	svc      *agent.Service
	store    *agenttest.MemStore
	roles    *agenttest.Resolver
	audit    *auditLog
	feed     *feedRec
	sessions *sessions
	user     uuid.UUID
	other    uuid.UUID
	personal uuid.UUID // the user's own book (Admin, not shared)
	shared   uuid.UUID // a shared book where the user is Editor
	foreign  uuid.UUID // a book the user is not in
	now      time.Time
	mu       sync.Mutex
	// handled records which dummy handler ran (the gate let it through).
	handled []string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, store: agenttest.New(), roles: agenttest.NewResolver(), audit: &auditLog{}, feed: &feedRec{},
		sessions: &sessions{m: map[string]domain.Session{}}, user: uuid.New(), other: uuid.New(),
		personal: uuid.New(), shared: uuid.New(), foreign: uuid.New(), now: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)}
	f.store.AddVault(f.personal, false)
	f.store.AddVault(f.shared, true)
	f.store.AddVault(f.foreign, false)
	f.roles.Set(f.personal, f.user, domain.CapAll)
	f.roles.Set(f.shared, f.user, domain.SeedRoles()["Editor"]...)
	f.roles.Set(f.shared, f.other, domain.CapAll)
	f.roles.Set(f.foreign, f.other, domain.CapAll)

	f.svc = agent.NewService(f.store, f.roles, f.audit, f.feed, nil)
	f.svc.SetClock(func() time.Time { return f.now })
	f.svc.SetBookLister(func(_ context.Context, u uuid.UUID) ([]uuid.UUID, error) {
		if u == f.user {
			return []uuid.UUID{f.personal, f.shared}, nil
		}
		return nil, nil
	})
	authSvc, err := auth.NewService(&users{m: map[uuid.UUID]domain.User{
		f.user: {ID: f.user, Username: "ana"}, f.other: {ID: f.other, Username: "bia"},
	}}, f.sessions, consents{}, f.audit, auth.Config{BcryptCost: 4})
	if err != nil {
		t.Fatal(err)
	}
	authSvc.SetAgentGate(f.svc)
	for _, c := range []string{"web", "tui", "apple", "cli"} {
		_ = f.sessions.CreateSession(context.Background(), domain.Session{Token: "sess-" + c, UserID: f.user, Client: c, ExpiresAt: time.Now().Add(time.Hour)})
	}
	_ = f.sessions.CreateSession(context.Background(), domain.Session{Token: "sess-other", UserID: f.other, Client: "web", ExpiresAt: time.Now().Add(time.Hour)})

	app := fiber.New()
	api := app.Group("/api", auth.Required(authSvc))
	agent.NewHandlers(f.svc, f.roles).Register(api)
	mark := func(name string) fiber.Handler {
		return func(c *fiber.Ctx) error {
			f.mu.Lock()
			f.handled = append(f.handled, name)
			f.mu.Unlock()
			return c.JSON(fiber.Map{"ok": name})
		}
	}
	// Stand-ins for the real routes with their real guards.
	api.Get("/vaults/:vault/notes/:id", capguard.RequireCapability(f.roles, domain.CapNoteRead), mark("note.get"))
	api.Post("/vaults/:vault/ops", capguard.RequireCapability(f.roles, domain.CapNoteRead), func(c *fiber.Ctx) error {
		vid, _ := capguard.WithVaultID(c)
		// What the executor checks for a write op: note.edit in role ∩ ceiling.
		if err := capguard.Require(c, f.roles, vid, domain.CapNoteEdit); err != nil {
			return nil
		}
		return mark("ops")(c)
	})
	api.Patch("/vaults/:vault/members/:user", capguard.RequireCapability(f.roles, domain.CapMembersManage), mark("members.patch"))
	api.Get("/vaults/:vault/members", mark("members.list"))
	api.Post("/vaults/:vault/roles", capguard.RequireCapability(f.roles, domain.CapRolesManage), mark("roles.create"))
	api.Post("/vaults/:vault/invites", capguard.RequireCapability(f.roles, domain.CapMembersInvite), mark("invites.create"))
	api.Patch("/vaults/:vault", capguard.RequireCapability(f.roles, domain.CapVaultManage), mark("vault.patch"))
	api.Delete("/vaults/:vault", mark("vault.delete"))
	api.Get("/vaults/:vault/audit", capguard.RequireCapability(f.roles, domain.CapAuditRead), mark("audit"))
	api.Post("/vaults/:vault/notes/:id/ws-ticket", mark("ws-ticket"))
	api.Get("/events", mark("events"))
	api.Delete("/users/me", mark("users.delete"))
	api.Post("/auth/logout", mark("logout"))
	api.Post("/auth/device-links", mark("device-links"))
	f.app = app
	return f
}

// mint creates a token through the service (as the user's session would).
func (f *fixture) mint(in agent.MintInput) (string, domain.AgentToken) {
	f.t.Helper()
	if in.Name == "" {
		in.Name = "Claude Code"
	}
	if in.Runtime == "" {
		in.Runtime = "mcp"
	}
	secret, tok, err := f.svc.Mint(context.Background(), f.user, in)
	if err != nil {
		f.t.Fatal(err)
	}
	return secret, tok
}

// consent records an always consent for all books.
func (f *fixture) consentAll(provider string) {
	f.t.Helper()
	if _, err := f.svc.SetConsent(context.Background(), f.user, provider, nil, "always"); err != nil {
		f.t.Fatal(err)
	}
}

type resp struct {
	status int
	body   map[string]any
}

func (r resp) code() string {
	s, _ := r.body["error"].(string)
	return s
}

func (r resp) reason() string {
	d, _ := r.body["details"].(map[string]any)
	s, _ := d["reason"].(string)
	return s
}

func (f *fixture) req(method, path string, body any, hdr map[string]string) resp {
	f.t.Helper()
	var rd *bytes.Reader
	if body == nil {
		rd = bytes.NewReader(nil)
	} else {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	r := httptest.NewRequest(method, path, rd)
	r.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	res, err := f.app.Test(r, -1)
	if err != nil {
		f.t.Fatal(err)
	}
	out := resp{status: res.StatusCode}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(res.Body)
	_ = json.Unmarshal(buf.Bytes(), &out.body)
	return out
}

// agentHdr is a Bearer lpk_ with a run id.
func agentHdr(secret, run string) map[string]string {
	h := map[string]string{"Authorization": "Bearer " + secret}
	if run != "" {
		h[agent.HeaderRun] = run
	}
	return h
}

func sessHdr(client string) map[string]string {
	return map[string]string{"X-Lumi-Token": "sess-" + client}
}

func (f *fixture) ran(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, h := range f.handled {
		if h == name {
			return true
		}
	}
	return false
}

func (f *fixture) resetRan() {
	f.mu.Lock()
	f.handled = nil
	f.mu.Unlock()
}
