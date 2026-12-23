package favicons

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

var pngBytes = append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{1}, 40)...)

func TestIsPublicAddr(t *testing.T) {
	cases := map[string]bool{
		"93.184.216.34":          true,
		"1.1.1.1":                true,
		"2606:4700::1111":        true,
		"127.0.0.1":              false,
		"127.8.9.10":             false,
		"10.0.0.1":               false,
		"172.16.5.4":             false,
		"172.31.255.255":         false,
		"192.168.1.1":            false,
		"169.254.169.254":        false, // cloud metadata
		"100.64.0.1":             false, // CGNAT
		"100.100.100.100":        false, // Tailscale MagicDNS
		"100.127.255.254":        false,
		"0.0.0.0":                false,
		"0.1.2.3":                false,
		"255.255.255.255":        false,
		"224.0.0.1":              false,
		"239.255.255.250":        false,
		"192.0.2.1":              false,
		"198.18.0.1":             false,
		"::":                     false,
		"::1":                    false,
		"fe80::1":                false,
		"fc00::1":                false,
		"fd12:3456::1":           false,
		"fd7a:115c:a1e0::1":      false, // Tailscale v6
		"ff02::1":                false,
		"::ffff:127.0.0.1":       false, // v4-mapped loopback
		"::ffff:10.1.2.3":        false,
		"::ffff:169.254.169.254": false,
		"::ffff:100.64.1.1":      false,
		"::ffff:93.184.216.34":   true,
		"64:ff9b::a00:1":         false, // NAT64 of 10.0.0.1
		"64:ff9b::5db8:d822":     true,  // NAT64 of 93.184.216.34
		"2002:a00:1::1":          false, // 6to4
		"2001:db8::1":            false,
	}
	for s, want := range cases {
		if got := IsPublicAddr(netip.MustParseAddr(s)); got != want {
			t.Errorf("IsPublicAddr(%s) = %v, want %v", s, got, want)
		}
	}
}

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"example.com":       "example.com",
		"Example.COM":       "example.com",
		"example.com.":      "example.com",
		"a.b-c.example.org": "a.b-c.example.org",
		"xn--bcher-kva.de":  "xn--bcher-kva.de",
		"localhost":         "",
		"example":           "",
		"1.2.3.4":           "",
		"127.1":             "",
		"0x7f.1":            "",
		"[::1]":             "",
		"::1":               "",
		"example.com:8080":  "",
		"exa mple.com":      "",
		"-bad.com":          "",
		"bad-.com":          "",
		"a..b.com":          "",
		"":                  "",
		"user@example.com":  "",
		"example.com/path":  "",
		strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61): strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61),
		strings.Repeat("a", 64) + ".com":  "",
		strings.Repeat("a.", 127) + "com": "",
	}
	for in, want := range cases {
		if got := NormalizeHost(in); got != want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSniffImage(t *testing.T) {
	cases := []struct {
		b    []byte
		want string
	}{
		{pngBytes, "image/png"},
		{[]byte{0, 0, 1, 0, 1, 0, 16, 16}, "image/x-icon"},
		{[]byte{0, 0, 1, 0, 0, 0}, ""},
		{[]byte("GIF89a...."), "image/gif"},
		{[]byte("RIFF\x00\x00\x00\x00WEBPVP8 "), "image/webp"},
		{[]byte{0xFF, 0xD8, 0xFF, 0xE0}, "image/jpeg"},
		{[]byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`), ""},
		{[]byte(`<?xml version="1.0"?><svg/>`), ""},
		{[]byte("<html>"), ""},
		{nil, ""},
	}
	for _, c := range cases {
		if got := SniffImage(c.b); got != c.want {
			t.Errorf("SniffImage(%q) = %q, want %q", c.b, got, c.want)
		}
	}
}

func TestIconLinks(t *testing.T) {
	base, _ := url.Parse("https://example.com/blog/post")
	page := []byte(`<html><head>
<link rel="apple-touch-icon" href="/touch.png">
<link rel="stylesheet" href="/a.css">
<LINK REL="Shortcut Icon" HREF='img/fav.png?v=1&amp;x=2'>
<link rel="icon" type="image/svg+xml" href="/icon.svg">
<link rel="icon" href="/other.svg">
<link rel="icon" href="data:image/png;base64,AAAA">
<link rel="icon" href="javascript:alert(1)">
<link rel="icon" href="https://cdn.example.net:8443/x.png">
<link rel="icon" href="//cdn.example.net/y.png#frag">
<link rel="icon" href="img/fav.png?v=1&x=2">
</head></html>`)
	got := IconLinks(base, page)
	want := []string{
		"https://example.com/blog/img/fav.png?v=1&x=2",
		"https://cdn.example.net/y.png",
		"https://example.com/touch.png",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("IconLinks =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// upstream is a fake internet: one plain-HTTP server answering for
// every name; a fake resolver decides which address each name has, and
// the real address guard decides what may be dialled.
type upstream struct {
	srv   *httptest.Server
	mu    sync.Mutex
	hits  map[string]int // "host path" → count
	refer []string
	route func(w http.ResponseWriter, r *http.Request)
}

func newUpstream(t *testing.T, route func(w http.ResponseWriter, r *http.Request)) *upstream {
	u := &upstream{hits: map[string]int{}, route: route}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.hits[r.Host+" "+r.URL.Path]++
		if ref := r.Header.Get("Referer"); ref != "" {
			u.refer = append(u.refer, ref)
		}
		u.mu.Unlock()
		u.route(w, r)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) count(key string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.hits[key]
}

func (u *upstream) total() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	n := 0
	for _, v := range u.hits {
		n += v
	}
	return n
}

// addrs is the fake DNS.
var addrs = map[string][]string{
	"good.test":    {"93.184.216.34"},
	"page.test":    {"93.184.216.35"},
	"svg.test":     {"93.184.216.36"},
	"big.test":     {"93.184.216.37"},
	"redir.test":   {"93.184.216.38"},
	"loop.test":    {"93.184.216.39"},
	"evil.test":    {"10.0.0.5"},
	"meta.test":    {"169.254.169.254"},
	"mixed.test":   {"93.184.216.40", "127.0.0.1"},
	"tailnet.test": {"100.101.102.103"},
}

func testFetcher(u *upstream) *Fetcher {
	f := NewFetcher()
	f.scheme = "http"
	f.resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, s := range addrs[host] {
			out = append(out, netip.MustParseAddr(s))
		}
		if out == nil {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		return out, nil
	}
	target := u.srv.Listener.Addr().String()
	f.dialTarget = func(netip.AddrPort) string { return target }
	return f
}

func defaultRoute(w http.ResponseWriter, r *http.Request) {
	host := strings.Split(r.Host, ":")[0]
	switch host + " " + r.URL.Path {
	case "good.test /favicon.ico":
		w.Write(pngBytes)
	case "page.test /":
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<link rel="shortcut icon" href="/static/i.png?secret=1">`))
	case "page.test /static/i.png":
		w.Write(pngBytes)
	case "svg.test /favicon.ico":
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`))
	case "big.test /favicon.ico":
		w.Write(append(append([]byte{}, pngBytes...), bytes.Repeat([]byte{0}, MaxImageBytes)...))
	case "redir.test /favicon.ico":
		http.Redirect(w, r, "http://evil.test/favicon.ico", http.StatusFound)
	case "loop.test /favicon.ico":
		http.Redirect(w, r, "/favicon.ico?n="+r.URL.Query().Get("n")+"x", http.StatusFound)
	case "good.test /port":
		http.Redirect(w, r, "http://good.test:8080/favicon.ico", http.StatusFound)
	default:
		http.NotFound(w, r)
	}
}

func TestFetchPaths(t *testing.T) {
	u := newUpstream(t, defaultRoute)
	f := testFetcher(u)
	ctx := context.Background()

	ic, err := f.Fetch(ctx, "good.test")
	if err != nil || ic.Type != "image/png" {
		t.Fatalf("good.test: %v %q", err, ic.Type)
	}
	ic, err = f.Fetch(ctx, "page.test")
	if err != nil || ic.Type != "image/png" {
		t.Fatalf("page.test via <link>: %v %q", err, ic.Type)
	}
	if u.count("page.test /static/i.png") != 1 {
		t.Fatalf("linked icon not fetched: %v", u.hits)
	}
	for _, h := range []string{"svg.test", "big.test", "evil.test", "meta.test", "mixed.test", "tailnet.test", "nxdomain.test", "printer.local"} {
		if _, err := f.Fetch(ctx, h); err == nil {
			t.Errorf("%s: fetched, want refused", h)
		}
	}
	// Blocked addresses are refused before any connection.
	for _, h := range []string{"evil.test", "meta.test", "mixed.test", "tailnet.test"} {
		if n := u.count(h + " /favicon.ico"); n != 0 {
			t.Errorf("%s: upstream reached %d times", h, n)
		}
	}
}

func TestRedirectToPrivateRefused(t *testing.T) {
	u := newUpstream(t, defaultRoute)
	f := testFetcher(u)
	if _, err := f.Fetch(context.Background(), "redir.test"); err == nil {
		t.Fatal("redirect to a private host was followed")
	}
	if u.count("evil.test /favicon.ico") != 0 {
		t.Fatal("private host reached through a redirect")
	}
	if len(u.refer) != 0 {
		t.Fatalf("Referer sent: %v", u.refer)
	}
}

func TestRedirectLimitAndPort(t *testing.T) {
	u := newUpstream(t, defaultRoute)
	f := testFetcher(u)
	if _, err := f.image(context.Background(), "http://loop.test/favicon.ico"); err == nil {
		t.Fatal("redirect loop followed")
	}
	if n := u.count("loop.test /favicon.ico"); n != MaxRedirects+1 {
		t.Fatalf("loop hops = %d, want %d", n, MaxRedirects+1)
	}
	if _, err := f.image(context.Background(), "http://good.test/port"); err == nil {
		t.Fatal("redirect to port 8080 followed")
	}
}

func TestPortRefused(t *testing.T) {
	u := newUpstream(t, defaultRoute)
	f := testFetcher(u)
	for _, addr := range []string{"good.test:8080", "good.test:22", "good.test:6379", "93.184.216.34:25"} {
		if _, err := f.guardedDial(context.Background(), "tcp", addr); !errors.Is(err, errBlocked) {
			t.Errorf("dial %s: %v, want blocked", addr, err)
		}
	}
	if _, err := f.image(context.Background(), "http://good.test:8080/favicon.ico"); !errors.Is(err, errBlocked) {
		t.Errorf("url with port 8080: %v", err)
	}
	for _, raw := range []string{"ftp://good.test/x", "http://user:pw@good.test/x", "file:///etc/passwd"} {
		uu, _ := url.Parse(raw)
		if checkURL(uu) == nil {
			t.Errorf("checkURL(%s) passed", raw)
		}
	}
	// A literal private IP is refused by the dialer too.
	for _, addr := range []string{"127.0.0.1:80", "[::1]:443", "169.254.169.254:80", "[::ffff:10.0.0.1]:443"} {
		if _, err := f.guardedDial(context.Background(), "tcp", addr); !errors.Is(err, errBlocked) {
			t.Errorf("dial %s: %v, want blocked", addr, err)
		}
	}
}

func TestHTMLCap(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			// The icon link sits past the 256 KB cap: never seen.
			w.Write(bytes.Repeat([]byte(" "), MaxHTMLBytes))
			w.Write([]byte(`<link rel="icon" href="/late.png">`))
		case "/late.png":
			w.Write(pngBytes)
		default:
			http.NotFound(w, r)
		}
	})
	f := testFetcher(u)
	if _, err := f.Fetch(context.Background(), "good.test"); err == nil {
		t.Fatal("icon beyond the HTML cap was used")
	}
	if u.count("good.test /late.png") != 0 {
		t.Fatal("late icon fetched")
	}
}

func testService(t *testing.T, u *upstream, log zerolog.Logger) *Service {
	t.Helper()
	s, err := newService(t.TempDir(), testFetcher(u), log)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestServiceCaches(t *testing.T) {
	u := newUpstream(t, defaultRoute)
	s := testService(t, u, zerolog.Nop())
	now := time.Now()
	s.now = func() time.Time { return now }
	user := uuid.New()
	ctx := context.Background()

	if _, _, err := s.Get(ctx, user, "good.test"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Get(ctx, user, "good.test"); err != nil {
		t.Fatal(err)
	}
	if n := u.count("good.test /favicon.ico"); n != 1 {
		t.Fatalf("positive cache: %d upstream hits", n)
	}
	// Negative cache.
	for i := 0; i < 3; i++ {
		if _, _, err := s.Get(ctx, user, "svg.test"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("svg.test: %v", err)
		}
	}
	if n := u.count("svg.test /favicon.ico"); n != 1 {
		t.Fatalf("negative cache: %d upstream hits", n)
	}
	// The negative entry expires after a day, the positive one after 7.
	now = now.Add(NegativeTTL + time.Minute)
	_, _, _ = s.Get(ctx, user, "svg.test")
	_, _, _ = s.Get(ctx, user, "good.test")
	if u.count("svg.test /favicon.ico") != 2 || u.count("good.test /favicon.ico") != 1 {
		t.Fatalf("ttl: %v", u.hits)
	}
	now = now.Add(PositiveTTL)
	if n := s.Prune(); n != 2 {
		t.Fatalf("prune removed %d, want 2", n)
	}
}

func TestServiceSingleflight(t *testing.T) {
	release := make(chan struct{})
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.Write(pngBytes)
	})
	s := testService(t, u, zerolog.Nop())
	var wg sync.WaitGroup
	var ok atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := s.Get(context.Background(), uuid.New(), "good.test"); err == nil {
				ok.Add(1)
			}
		}()
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()
	if ok.Load() != 8 || u.total() != 1 {
		t.Fatalf("ok=%d upstream=%d", ok.Load(), u.total())
	}
}

func TestServiceRateLimit(t *testing.T) {
	u := newUpstream(t, defaultRoute)
	s := testService(t, u, zerolog.Nop())
	s.limiter = newLimiter(2, time.Minute)
	user := uuid.New()
	ctx := context.Background()
	_, _, _ = s.Get(ctx, user, "good.test")
	_, _, _ = s.Get(ctx, user, "svg.test")
	if _, wait, err := s.Get(ctx, user, "page.test"); !errors.Is(err, ErrRateLimited) || wait <= 0 {
		t.Fatalf("third upstream fetch: %v %v", err, wait)
	}
	// Cache hits stay free.
	if _, _, err := s.Get(ctx, user, "good.test"); err != nil {
		t.Fatalf("cache hit while limited: %v", err)
	}
	// Another user has its own budget.
	if _, _, err := s.Get(ctx, uuid.New(), "page.test"); err != nil {
		t.Fatalf("other user: %v", err)
	}
}

func TestLogsHostOnly(t *testing.T) {
	u := newUpstream(t, defaultRoute)
	var buf bytes.Buffer
	var mu sync.Mutex
	log := zerolog.New(zerolog.SyncWriter(&lockedWriter{w: &buf, mu: &mu})).Level(zerolog.DebugLevel)
	s := testService(t, u, log)
	_, _, _ = s.Get(context.Background(), uuid.New(), "page.test")
	_, _, _ = s.Get(context.Background(), uuid.New(), "redir.test")
	mu.Lock()
	out := buf.String()
	mu.Unlock()
	if !strings.Contains(out, "page.test") {
		t.Fatalf("log lacks the host: %s", out)
	}
	for _, leak := range []string{"/static", "secret", "favicon.ico", "evil.test", "http://"} {
		if strings.Contains(out, leak) {
			t.Errorf("log leaks %q: %s", leak, out)
		}
	}
}

type lockedWriter struct {
	w  *bytes.Buffer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func TestCacheTamperedFileIgnored(t *testing.T) {
	d, err := newDiskCache(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := d.put("good.test", entry{Type: "image/png", Data: pngBytes, Expires: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if e, ok := d.get("good.test", now); !ok || e.Type != "image/png" {
		t.Fatal("round trip failed")
	}
	// A cached body whose bytes do not match its type is ignored.
	if err := d.put("x.test", entry{Type: "image/png", Data: []byte("<svg/>"), Expires: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.get("x.test", now); ok {
		t.Fatal("tampered entry served")
	}
}

// ---- HTTP ------------------------------------------------------------

func testApp(t *testing.T, s *Service, withUser bool) *fiber.App {
	app := fiber.New(fiber.Config{Immutable: true})
	if withUser {
		app.Use(func(c *fiber.Ctx) error {
			// The key auth.Required binds (internal/auth/context.go).
			c.Locals("auth.user", &domain.User{ID: uuid.MustParse("11111111-1111-1111-1111-111111111111")})
			return c.Next()
		})
	}
	NewHandlers(s).Register(app.Group("/api"))
	return app
}

func do(t *testing.T, app *fiber.App, path string, hdr map[string]string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestHandler(t *testing.T) {
	u := newUpstream(t, defaultRoute)
	s := testService(t, u, zerolog.Nop())

	if r := do(t, testApp(t, s, false), "/api/favicons/good.test", nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous: %d", r.StatusCode)
	}
	app := testApp(t, s, true)
	for _, bad := range []string{"localhost", "127.0.0.1", "good.test:443", "a..b"} {
		if r := do(t, app, "/api/favicons/"+url.PathEscape(bad), nil); r.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", bad, r.StatusCode)
		}
	}
	r := do(t, app, "/api/favicons/good.test", nil)
	if r.StatusCode != http.StatusOK || r.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("good: %d %q", r.StatusCode, r.Header.Get("Content-Type"))
	}
	if r.Header.Get("Cache-Control") != "private, max-age=86400" || r.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.HasPrefix(r.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("headers: %v", r.Header)
	}
	etag := r.Header.Get("ETag")
	if len(etag) != 34 || etag[0] != '"' {
		t.Fatalf("etag %q", etag)
	}
	if r := do(t, app, "/api/favicons/good.test", map[string]string{"If-None-Match": etag}); r.StatusCode != http.StatusNotModified {
		t.Fatalf("If-None-Match: %d", r.StatusCode)
	}
	// Blocked and iconless hosts answer the same 404.
	var bodies []string
	for _, h := range []string{"evil.test", "svg.test", "nxdomain.test"} {
		r := do(t, app, "/api/favicons/"+h, nil)
		if r.StatusCode != http.StatusNotFound || r.Header.Get("Cache-Control") != "private, max-age=3600" {
			t.Fatalf("%s: %d %q", h, r.StatusCode, r.Header.Get("Cache-Control"))
		}
		var b bytes.Buffer
		_, _ = b.ReadFrom(r.Body)
		bodies = append(bodies, b.String())
	}
	if bodies[0] != bodies[1] || bodies[1] != bodies[2] || !strings.Contains(bodies[0], "favicon_not_found") {
		t.Fatalf("404 bodies differ: %v", bodies)
	}
	s.limiter = newLimiter(0, time.Minute)
	r = do(t, app, "/api/favicons/page.test", nil)
	if r.StatusCode != http.StatusTooManyRequests || r.Header.Get("Retry-After") == "" {
		t.Fatalf("rate limit: %d %q", r.StatusCode, r.Header.Get("Retry-After"))
	}
}
