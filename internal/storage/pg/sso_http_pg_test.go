package pg

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"

	"github.com/ViniZap4/lumi-server/internal/sso"
)

func ssoApp(e *ssoEnv) *fiber.App {
	app := fiber.New()
	sso.NewHandlers(e.svc, nil, nil).Register(app, func(c *fiber.Ctx) error { return c.SendStatus(401) })
	return app
}

// TestSSO_CallbackNeverRedirectsOnBadState (T11): an unknown state gets
// a static page, never a redirect, with no-referrer and no-store.
func TestSSO_CallbackNeverRedirectsOnBadState(t *testing.T) {
	e := newSSOEnv(t, "oidc", entraCfg(uniqueDomain()))
	app := ssoApp(e)
	req := httptest.NewRequest(http.MethodGet, "/api/auth/sso/"+e.prov.ID.String()+"/callback?code=c&state=bogus&return_to=https://evil.example/", nil)
	req.Header.Set("Cookie", sso.BindingCookie+"=x")
	resp, err := app.Test(req, 15000)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" ||
		!strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") ||
		resp.Header.Get("Referrer-Policy") != "no-referrer" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("bad state answer: %d %v", resp.StatusCode, resp.Header)
	}
	if !strings.Contains(resp.Header.Get("Set-Cookie"), sso.BindingCookie+"=;") {
		t.Fatalf("binding not cleared: %q", resp.Header.Get("Set-Cookie"))
	}
}

// TestSSO_BrowserFlowOverHTTP drives start → IdP → callback through the
// routes: the binding cookie attributes, the 303s and the fragment.
func TestSSO_BrowserFlowOverHTTP(t *testing.T) {
	d := uniqueDomain()
	e := newSSOEnv(t, "oidc", entraCfg(d))
	e.idp.Claims = map[string]any{"email": "web@" + d, "xms_edov": true}
	app := ssoApp(e)
	_, ch := verifierPair()
	q := url.Values{"client": {"web"}, "challenge": {ch}, "return_to": {"https://lumi.example/"}}
	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/api/auth/sso/"+e.prov.ID.String()+"/start?"+q.Encode(), nil), 15000)
	if err != nil {
		t.Fatal(err)
	}
	ck := resp.Header.Get("Set-Cookie")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), e.idp.Issuer()+"/authorize?") {
		t.Fatalf("start: %d %v", resp.StatusCode, resp.Header)
	}
	for _, attr := range []string{sso.BindingCookie + "=", "path=/", "secure", "HttpOnly", "SameSite=Lax"} {
		if !strings.Contains(strings.ToLower(ck), strings.ToLower(attr)) {
			t.Fatalf("cookie %q lacks %s", ck, attr)
		}
	}
	loc := resp.Header.Get("Location")
	if !strings.Contains(loc, "response_mode=query") || !strings.Contains(loc, "code_challenge_method=S256") || !strings.Contains(loc, "nonce=") {
		t.Fatalf("authorization URL %s", loc)
	}
	cb, err := e.idp.Authorize(loc)
	if err != nil {
		t.Fatal(err)
	}
	cu, _ := url.Parse(cb)
	req := httptest.NewRequest(http.MethodGet, cu.Path+"?"+cu.RawQuery, nil)
	req.Header.Set("Cookie", strings.SplitN(ck, ";", 2)[0])
	resp, err = app.Test(req, 15000)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "https://lumi.example/#sso=") ||
		resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("callback: %d %v", resp.StatusCode, resp.Header)
	}
	// Bad return_to at start is a JSON 400, not a redirect.
	q.Set("return_to", "https://evil.example/")
	resp, _ = app.Test(httptest.NewRequest(http.MethodGet, "/api/auth/sso/"+e.prov.ID.String()+"/start?"+q.Encode(), nil), 15000)
	if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
		t.Fatalf("evil return_to: %d", resp.StatusCode)
	}
}
