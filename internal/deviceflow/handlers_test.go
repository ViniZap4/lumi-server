package deviceflow

import (
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
)

// TestDeviceFlow_Handlers: the public routes answer no-store JSON, the
// token route uses the RFC 8628 codes with 400, the session routes need
// the session middleware, and limits answer 429 with Retry-After.
func TestDeviceFlow_Handlers(t *testing.T) {
	h := newHarness()
	app := fiber.New(fiber.Config{Immutable: true})
	deny := func(c *fiber.Ctx) error { return c.Status(401).JSON(fiber.Map{"error": "unauthorized"}) }
	NewHandlers(h.svc, func(*fiber.Ctx) string { return "192.0.2.50" }).Register(app, deny)
	post := func(path, body string) (int, map[string]any, *httptest.ResponseRecorder) {
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		if resp.Header.Get("Cache-Control") != "no-store" && resp.StatusCode != 401 {
			t.Errorf("%s: Cache-Control %q", path, resp.Header.Get("Cache-Control"))
		}
		rec := httptest.NewRecorder()
		rec.Header().Set("Retry-After", resp.Header.Get("Retry-After"))
		return resp.StatusCode, m, rec
	}
	st, m, _ := post("/api/auth/device/code", `{"client":"tui","label":"lab"}`)
	if st != 200 || m["interval"].(float64) != 5 || m["expires_in"].(float64) != 600 ||
		!strings.HasPrefix(m["verification_uri_complete"].(string), "https://lumi.example/#/dispositivo?code=") {
		t.Fatalf("code: %d %v", st, m)
	}
	if st, m, _ := post("/api/auth/device/token", `{"device_code":"`+m["device_code"].(string)+`"}`); st != 400 || m["error"] != "authorization_pending" {
		t.Fatalf("token: %d %v", st, m)
	}
	if st, _, _ := post("/api/auth/device/verify", `{"user_code":"BBBB-BBBB"}`); st != 401 {
		t.Fatalf("verify without a session: %d", st)
	}
	if st, m, _ := post("/api/auth/device/code", `{"client":"web"}`); st != 400 || m["error"] != "invalid_request" {
		t.Fatalf("bad client: %d %v", st, m)
	}
	for i := 0; i < 4; i++ {
		post("/api/auth/device/code", `{"client":"cli"}`)
	}
	st, m, rec := post("/api/auth/device/code", `{"client":"cli"}`)
	if st != 429 || m["error"] != "rate_limited" || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("sixth live code: %d %v", st, m)
	}
}
