package publish

import (
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/gofiber/fiber/v2"
)

func keyFor(t *testing.T, proxies []netip.Prefix, hdr map[string]string) string {
	t.Helper()
	app := fiber.New(fiber.Config{Immutable: true})
	var got string
	fn := TrustedClientIP(proxies)
	app.Get("/", func(c *fiber.Ctx) error { got = fn(c); return c.SendStatus(200) })
	req := httptest.NewRequest("GET", "/", nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if _, err := app.Test(req); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestTrustedClientIP(t *testing.T) {
	loop := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/32")} // the app.Test peer
	none := []netip.Prefix(nil)
	h := map[string]string{"X-Forwarded-For": "9.9.9.9"}

	if k := keyFor(t, none, h); k == "9.9.9.9" {
		t.Fatalf("untrusted peer must not pick its own key, got %q", k)
	}
	if k := keyFor(t, loop, h); k != "9.9.9.9" {
		t.Fatalf("trusted peer: want XFF client, got %q", k)
	}
	// Spoofed leftmost entry loses to the hop the proxy appended.
	if k := keyFor(t, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("0.0.0.0/32")},
		map[string]string{"X-Forwarded-For": "1.1.1.1, 9.9.9.9, 10.1.2.3"}); k != "9.9.9.9" {
		// peer in test is 0.0.0.0; accept only the right-to-left answer
		t.Fatalf("want 9.9.9.9, got %q", k)
	}
	if k := keyFor(t, loop, map[string]string{"X-Forwarded-For": "not-an-ip"}); k == "not-an-ip" {
		t.Fatal("garbage XFF must be ignored")
	}
	if k := keyFor(t, loop, map[string]string{"Tailscale-User-Login": "a@b"}); k != "ts:a@b" {
		t.Fatalf("want ts login key, got %q", k)
	}
	if k := keyFor(t, none, map[string]string{"Tailscale-User-Login": "a@b"}); k == "ts:a@b" {
		t.Fatal("untrusted peer header honoured")
	}
}
