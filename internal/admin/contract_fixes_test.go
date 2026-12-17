package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/sso"
)

// Bugs the OpenAPI contract found (LUMI-346).

// TestRetentionPolicyPutNotShadowedBySSO: with SSO wired, PUT
// /policies/audit_retention_days used to reach the providers' PUT
// /policies/:key and answer 400/404.
func TestRetentionPolicyPutNotShadowedBySSO(t *testing.T) {
	h := newHarness(t)
	ret := &sampleRetention{hasOrg: true, orgDays: 100}
	h.api.Retention = &Retention{Store: ret, EnvDays: 90}
	h.api.Providers = &sso.Service{}
	r := h.do(t, http.MethodPut, "/admin/v1/policies/audit_retention_days", h.token, `{"value":400}`)
	if r.status != http.StatusOK || !strings.Contains(r.body, `"value":400`) {
		t.Fatalf("status %d: %s", r.status, r.body)
	}
	if ret.orgDays != 400 {
		t.Fatalf("retention not saved: %d", ret.orgDays)
	}
}

// TestFailMapsMirrorReadOnly: a write on a mirror book refused by a
// domain service is the public API's 403 mirror_read_only, not a 500.
func TestFailMapsMirrorReadOnly(t *testing.T) {
	h := &HTTP{}
	app := fiber.New()
	app.Get("/", func(c *fiber.Ctx) error {
		return h.fail(c, fmt.Errorf("put grant: %w", domain.ErrMirrorReadOnly))
	})
	res, err := app.Test(httptest.NewRequest(http.MethodGet, "/", nil), -1)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d, want 403", res.StatusCode)
	}
	var b strings.Builder
	buf := make([]byte, 256)
	n, _ := res.Body.Read(buf)
	b.Write(buf[:n])
	if !strings.Contains(b.String(), `"error":"mirror_read_only"`) {
		t.Fatalf("body %s", b.String())
	}
}

// TestGetUserOwnedVaultIDsAlwaysPresent: owned_vault_ids is [] for a user
// who owns no book (it used to be omitted).
func TestGetUserOwnedVaultIDsAlwaysPresent(t *testing.T) {
	h := newHarness(t)
	u := h.addUser("nobooks")
	r := h.do(t, http.MethodGet, "/admin/v1/users/"+u.ID.String(), h.token, "")
	if r.status != http.StatusOK || !strings.Contains(r.body, `"owned_vault_ids":[]`) {
		t.Fatalf("status %d: %s", r.status, r.body)
	}
	owner := h.addUser("owner")
	v := uuid.New()
	h.store.owned[owner.ID] = []uuid.UUID{v}
	r = h.do(t, http.MethodGet, "/admin/v1/users/"+owner.ID.String(), h.token, "")
	if !strings.Contains(r.body, `"owned_vault_ids":["`+v.String()+`"]`) {
		t.Fatalf("body %s", r.body)
	}
}
