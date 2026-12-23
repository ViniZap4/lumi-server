package auth

// Token-exchange sessions (docs/SPEC-ENTERPRISE.md §9.12.5): a trusted
// backend acts as a person for book work only. Every public route is
// denied to client = exchange unless it is listed here, with
// 403 {"error":"exchange_forbidden"}; a route added later stays denied
// until someone lists it (TestExchange_RouteAllowlistLint).

import (
	"net/http"
	"strings"

	"github.com/gofiber/fiber/v2"
)

// ExchangeAllowedRoutes is the allow-list, as "METHOD /pattern" in the
// router's own syntax (":x" one segment, "*" the rest). Adding a route
// is a security decision: SPEC-ENTERPRISE §9.12.5 must list it too.
var ExchangeAllowedRoutes = []string{
	"GET /api/users/me",
	"POST /api/auth/logout", // its own session only (scope device refused)
	"GET /api/events",
	"GET /api/me/groups",
	"GET /api/org",

	"GET /api/vaults",
	"GET /api/vaults/:vault",
	"GET /api/vaults/:vault/changes",
	"GET /api/vaults/:vault/settings",
	"GET /api/vaults/:vault/folders", // the rules the person sees; writing them stays denied

	"GET /api/vaults/:vault/notes",
	"POST /api/vaults/:vault/notes",
	"GET /api/vaults/:vault/notes/:id",
	"PATCH /api/vaults/:vault/notes/:id",
	"DELETE /api/vaults/:vault/notes/:id",
	"GET /api/vaults/:vault/notes/:id/content",
	"POST /api/vaults/:vault/notes/:id/diff",
	"GET /api/vaults/:vault/notes/:id/outline",
	"GET /api/vaults/:vault/notes/:id/snapshot",
	"GET /api/vaults/:vault/notes/:id/state-vector",
	"GET /api/vaults/:vault/notes/:id/structure",
	"POST /api/vaults/:vault/notes/:id/ws-ticket",
	"POST /api/vaults/:vault/ops",
	"POST /api/changesets/:id/revert",

	"GET /api/vaults/:vault/files",
	"GET /api/vaults/:vault/files/*",
	"PUT /api/vaults/:vault/files/*",
	"DELETE /api/vaults/:vault/files/*",

	// Members, roles and invites of a book, under the same capability
	// checks as any session (acting as the person).
	"GET /api/vaults/:vault/members",
	"PATCH /api/vaults/:vault/members/:user",
	"DELETE /api/vaults/:vault/members/:user",
	"GET /api/vaults/:vault/roles",
	"POST /api/vaults/:vault/roles",
	"PATCH /api/vaults/:vault/roles/:role",
	"DELETE /api/vaults/:vault/roles/:role",
	"GET /api/vaults/:vault/invites",
	"POST /api/vaults/:vault/invites",
	"DELETE /api/vaults/:vault/invites/:token",
}

type exRoute struct {
	method string
	segs   []string
}

var exchangeRoutes = func() []exRoute {
	out := make([]exRoute, 0, len(ExchangeAllowedRoutes))
	for _, r := range ExchangeAllowedRoutes {
		m, p, _ := strings.Cut(r, " ")
		out = append(out, exRoute{method: m, segs: strings.Split(strings.Trim(p, "/"), "/")})
	}
	return out
}()

// ExchangeAllowed reports whether an exchange session may call method
// path. Paths with dot segments, encoded bytes or empty segments are
// refused outright.
func ExchangeAllowed(method, path string) bool {
	if strings.Contains(path, "..") || strings.Contains(path, "%") || strings.Contains(path, "//") {
		return false
	}
	if method == http.MethodHead {
		method = http.MethodGet
	}
	segs := strings.Split(strings.Trim(path, "/"), "/")
	for _, r := range exchangeRoutes {
		if r.method != method {
			continue
		}
		if matchSegs(r.segs, segs) {
			return true
		}
	}
	return false
}

func matchSegs(pat, segs []string) bool {
	for i, want := range pat {
		if want == "*" {
			return len(segs) > i && segs[i] != ""
		}
		if i >= len(segs) || segs[i] == "" {
			return false
		}
		if strings.HasPrefix(want, ":") {
			continue
		}
		if !strings.EqualFold(want, segs[i]) {
			return false
		}
	}
	return len(pat) == len(segs)
}

// exchangeForbidden is the refusal of §9.12.5 (never 428: an exchange
// session cannot step up, so a backend must not try).
func exchangeForbidden(c *fiber.Ctx) error {
	return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "exchange_forbidden"})
}
