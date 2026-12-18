package agent

// The `lpk_` side of the auth middleware (docs/SPEC-AI.md §2.3, §3.4):
// default deny by route, then the run header, then the per-book gate.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Request headers of agent runs.
const (
	HeaderRun   = "Lumi-Agent-Run"
	HeaderTaint = "Lumi-Agent-Taint"
)

// route is one allow-listed agent route. Segments are literal (matched
// case-insensitively, like Fiber's router) except ":vault" and ":any".
type route struct {
	method string
	segs   []string
	// noRun: the route works without Lumi-Agent-Run (introspection,
	// confirmation status).
	noRun bool
}

// allowlist is every route an `lpk_` token may reach (SPEC-AI §3.4).
// Adding a route here is a security decision: SPEC-AI must list it too.
var allowlist = []route{
	{method: http.MethodGet, segs: []string{"api", "vaults"}},
	{method: http.MethodGet, segs: []string{"api", "vaults", ":vault"}},
	{method: http.MethodGet, segs: []string{"api", "vaults", ":vault", "notes"}},
	{method: http.MethodGet, segs: []string{"api", "vaults", ":vault", "notes", ":any"}},
	{method: http.MethodGet, segs: []string{"api", "vaults", ":vault", "notes", ":any", "content"}},
	{method: http.MethodGet, segs: []string{"api", "vaults", ":vault", "notes", ":any", "outline"}},
	{method: http.MethodGet, segs: []string{"api", "vaults", ":vault", "notes", ":any", "structure"}},
	{method: http.MethodGet, segs: []string{"api", "vaults", ":vault", "changes"}},
	// the durable event log (docs/SPEC-EVENTS.md §5): a read under the
	// token's scope. The /webhooks and /event-log routes are never here
	// (§6.3: a webhook is a standing channel; webhook.manage is hard floor).
	{method: http.MethodGet, segs: []string{"api", "vaults", ":vault", "events"}},
	{method: http.MethodGet, segs: []string{"api", "vaults", ":vault", "ai-policy"}},
	{method: http.MethodPost, segs: []string{"api", "vaults", ":vault", "ops"}},
	{method: http.MethodPost, segs: []string{"api", "changesets", ":any", "revert"}},
	{method: http.MethodGet, segs: []string{"api", "agent-tokens", "self"}, noRun: true},
	{method: http.MethodGet, segs: []string{"api", "ai", "confirmations", ":any"}, noRun: true},
}

// matchRoute finds the allow-listed route for method and path and the
// raw :vault segment ("" when the route has none).
func matchRoute(method, path string) (route, string, bool) {
	p := strings.TrimSuffix(path, "/")
	p = strings.TrimPrefix(p, "/")
	segs := strings.Split(p, "/")
	for _, r := range allowlist {
		if r.method != method && !(method == http.MethodHead && r.method == http.MethodGet) {
			continue
		}
		if len(r.segs) != len(segs) {
			continue
		}
		vault, ok := "", true
		for i, want := range r.segs {
			got := segs[i]
			if got == "" {
				ok = false
				break
			}
			switch want {
			case ":vault":
				vault = got
			case ":any":
			default:
				if !strings.EqualFold(want, got) {
					ok = false
				}
			}
			if !ok {
				break
			}
		}
		if ok {
			return r, vault, true
		}
	}
	return route{}, "", false
}

func deny(c *fiber.Ctx, d *domain.AgentDenied) {
	body := fiber.Map{"error": d.Code}
	if d.Details != nil {
		body["details"] = d.Details
	}
	_ = c.Status(d.Status).JSON(body)
}

// Begin authenticates an `lpk_` request: token, route allowlist, run
// header and (for a book route) the book gate. It writes the refusal and
// returns ok = false when the request may not proceed. On success the
// agent context is in capguard locals and the owning user id returned.
func (s *Service) Begin(c *fiber.Ctx, raw string) (uuid.UUID, bool) {
	ctx, cancel := context.WithTimeout(c.UserContext(), 5*time.Second)
	defer cancel()
	tok, err := s.Authenticate(ctx, raw)
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrTokenExpired):
			deny(c, denied(http.StatusUnauthorized, "token_expired", nil))
		case errors.Is(err, domain.ErrTokenInvalid):
			deny(c, denied(http.StatusUnauthorized, "unauthorized", nil))
		default:
			deny(c, denied(http.StatusInternalServerError, "internal", nil))
		}
		return uuid.Nil, false
	}
	r, rawVault, ok := matchRoute(c.Method(), c.Path())
	if !ok {
		deny(c, denied(http.StatusForbidden, "agent_forbidden", map[string]any{"reason": "route"}))
		return uuid.Nil, false
	}
	a := &domain.AgentContext{Token: tok}
	run := c.Get(HeaderRun)
	switch {
	case domain.ValidRunID(run):
		tainted, err := s.BeginRun(ctx, tok, run, strings.EqualFold(strings.TrimSpace(c.Get(HeaderTaint)), domain.TaintExternal))
		if err != nil {
			deny(c, denied(http.StatusInternalServerError, "internal", nil))
			return uuid.Nil, false
		}
		a.RunID, a.Tainted = run, tainted
	case !r.noRun:
		deny(c, denied(http.StatusBadRequest, "agent_run_required", nil))
		return uuid.Nil, false
	}
	if rawVault != "" {
		// An unparseable id is left to the handler (400 invalid_vault_id);
		// capguard still refuses it for lack of a matching gate.
		if vid, err := uuid.Parse(rawVault); err == nil {
			scoped, d := s.GateVault(ctx, a, vid)
			if d != nil {
				deny(c, d)
				return uuid.Nil, false
			}
			a = scoped
		}
	}
	capguard.SetAgent(c, a)
	return tok.UserID, true
}

// End runs after the handler: a run that got content from a shared book
// is tainted from now on (SPEC-AI §6.2). A refusal carries no content; a
// conflict carries a fresh read, so it counts.
func (s *Service) End(c *fiber.Ctx) {
	a := capguard.AgentFrom(c)
	if a == nil || !a.Shared || a.Tainted || a.RunID == "" {
		return
	}
	st := c.Response().StatusCode()
	if (st >= 200 && st < 300) || st == http.StatusConflict {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.TaintSharedRead(ctx, a)
	}
}
