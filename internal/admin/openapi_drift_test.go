package admin

import (
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/groups"
	"github.com/ViniZap4/lumi-server/internal/openapi"
	"github.com/ViniZap4/lumi-server/internal/orgs"
	"github.com/ViniZap4/lumi-server/internal/sso"
	"github.com/ViniZap4/lumi-server/internal/webhooks"
)

// The OpenAPI description of the admin API and of the public organization
// routes an admin client uses (LUMI-346). The drift test walks the Fiber
// route tables; nothing here lists routes by hand.

func specPath(t testing.TB) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "docs", "openapi", "admin-v1.yaml")
}

func loadSpec(t testing.TB) *openapi.Doc {
	t.Helper()
	d, err := openapi.Load(specPath(t))
	if err != nil {
		t.Fatalf("docs/openapi/admin-v1.yaml: %v", err)
	}
	return d
}

type noFolders struct{}

func (noFolders) LoadRules(context.Context, uuid.UUID) ([]*folders.Rule, error) { return nil, nil }
func (noFolders) CountUnder(context.Context, uuid.UUID, []*folders.Rule) ([]int, error) {
	return nil, nil
}

// fullAdminApp mounts every optional admin route group, the way the
// server does with an organization, SSO, retention and folders wired.
func fullAdminApp() *fiber.App {
	h := &HTTP{
		Service:     &Service{},
		Enterprise:  &Enterprise{},
		Providers:   &sso.Service{},
		Retention:   &Retention{},
		Folders:     noFolders{},
		FolderRules: &fakeFolderRules{},
		Trust:       newFakeTrust(),
		Webhooks:    &webhooks.Service{},
	}
	return h.App()
}

// publicOrgApp mounts the public organization, group and folder routes
// on /api, like registerRoutes in cmd/lumi-server does on the authed
// group.
func publicOrgApp() *fiber.App {
	app := fiber.New()
	api := app.Group("/api")
	orgs.NewHandlers(nil, nil, nil).Register(api)
	groups.NewHandlers(nil, nil).Register(api)
	folders.NewHandlers(nil, nil, nil, nil, nil).Register(api)
	return app
}

func registered(app *fiber.App) map[openapi.Route]bool {
	out := map[openapi.Route]bool{}
	for _, r := range app.GetRoutes(true) {
		// Fiber adds HEAD to every GET; the 404 catch-all is middleware.
		if r.Method == fiber.MethodHead || r.Method == "USE" {
			continue
		}
		out[openapi.Route{Method: r.Method, Path: openapi.FromFiber(r.Path)}] = true
	}
	return out
}

func TestOpenAPI_SpecIsWellFormed(t *testing.T) {
	d := loadSpec(t)
	if bad := d.CheckRefs(); len(bad) > 0 {
		t.Errorf("unresolved $ref:\n  %s", strings.Join(bad, "\n  "))
	}
	if bad := d.CheckKeywords(); len(bad) > 0 {
		t.Errorf("schema keywords the validator does not check:\n  %s", strings.Join(bad, "\n  "))
	}
	ids := map[string]string{}
	for _, r := range d.Operations() {
		op, _ := d.Operation(r.Method, r.Path)
		id, _ := op["operationId"].(string)
		if id == "" {
			t.Errorf("%s: no operationId", r)
		} else if prev, dup := ids[id]; dup {
			t.Errorf("%s: operationId %q also used by %s", r, id, prev)
		}
		ids[id] = r.String()
		rs, _ := op["responses"].(map[string]any)
		if len(rs) == 0 {
			t.Errorf("%s: no responses", r)
		}
		// Every authenticated route documents the 401 of its guard and
		// every route the 500 of the error handler.
		_, open := op["security"]
		if !open {
			if _, ok := rs["401"]; !ok {
				t.Errorf("%s: no 401", r)
			}
		}
		if _, ok := rs["500"]; !ok && r.Path != "/admin/healthz" {
			t.Errorf("%s: no 500", r)
		}
		// A step-up gated operation documents its 428.
		if su, _ := op["x-lumi-step-up"].(bool); su {
			if _, ok := rs["428"]; !ok {
				t.Errorf("%s: x-lumi-step-up without a 428", r)
			}
		}
		if _, ok := rs["428"]; ok {
			if su, _ := op["x-lumi-step-up"].(bool); !su {
				t.Errorf("%s: 428 without x-lumi-step-up", r)
			}
		}
	}
}

// TestOpenAPI_NoDrift fails when a route is registered but not
// documented, or documented but not registered.
func TestOpenAPI_NoDrift(t *testing.T) {
	d := loadSpec(t)
	admin := registered(fullAdminApp())
	public := registered(publicOrgApp())
	if len(admin) < 50 || len(public) < 10 {
		t.Fatalf("route tables look empty: admin %d, public %d", len(admin), len(public))
	}
	documented := map[openapi.Route]bool{}
	for _, r := range d.Operations() {
		documented[r] = true
	}
	var missing, stale []string
	for r := range admin {
		if !documented[r] {
			missing = append(missing, r.String())
		}
	}
	for r := range public {
		if !documented[r] {
			missing = append(missing, r.String())
		}
	}
	pending := 0
	for r := range documented {
		if admin[r] || public[r] {
			continue
		}
		// An operation documented ahead of a merge carries
		// x-lumi-pending-merge; it may be absent from this tree only.
		op, _ := d.Operation(r.Method, r.Path)
		if tag, _ := op["x-lumi-pending-merge"].(string); tag != "" {
			pending++
			continue
		}
		stale = append(stale, r.String())
	}
	if pending > 0 {
		t.Logf("%d operations documented ahead of a merge (x-lumi-pending-merge)", pending)
	}
	if len(missing) > 0 {
		t.Errorf("registered but missing from docs/openapi/admin-v1.yaml:\n  %s", strings.Join(sorted(missing), "\n  "))
	}
	if len(stale) > 0 {
		t.Errorf("documented but not registered:\n  %s", strings.Join(sorted(stale), "\n  "))
	}
	t.Logf("documented operations: %d (admin listener %d, public %d)", len(documented), len(admin), len(public))
}

func sorted(s []string) []string {
	out := append([]string(nil), s...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
