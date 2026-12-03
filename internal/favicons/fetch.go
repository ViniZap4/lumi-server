package favicons

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Limits of one upstream fetch.
const (
	RequestTimeout = 3 * time.Second
	MaxImageBytes  = 64 << 10
	MaxHTMLBytes   = 256 << 10
	MaxRedirects   = 3
	maxCandidates  = 3
	userAgent      = "lumi-favicon/1"
)

// errNoIcon: the site has no usable icon (or could not be reached).
var errNoIcon = errors.New("favicons: no icon")

// Icon is a fetched image.
type Icon struct {
	Type string // sniffed media type
	Data []byte
}

// Fetcher fetches a host's favicon over the guarded transport.
type Fetcher struct {
	client *http.Client
	dialer *net.Dialer

	// Hooks; production keeps the defaults. Only this package's tests
	// change them (there is no env or config path to them).
	resolve    resolver
	allowAddr  func(netip.Addr) bool
	dialTarget func(netip.AddrPort) string
	scheme     string
}

// NewFetcher builds the production fetcher: https, public addresses on
// ports 80/443 only, no proxy, no cookies.
func NewFetcher() *Fetcher {
	f := &Fetcher{
		dialer:     &net.Dialer{Timeout: RequestTimeout},
		resolve:    defaultResolve,
		allowAddr:  IsPublicAddr,
		dialTarget: func(ap netip.AddrPort) string { return ap.String() },
		scheme:     "https",
	}
	tr := &http.Transport{
		Proxy:                  nil, // a proxy would bypass the address guard
		DialContext:            f.guardedDial,
		TLSHandshakeTimeout:    RequestTimeout,
		ResponseHeaderTimeout:  RequestTimeout,
		MaxResponseHeaderBytes: 32 << 10,
		IdleConnTimeout:        30 * time.Second,
		MaxIdleConns:           8,
		ForceAttemptHTTP2:      true,
	}
	f.client = &http.Client{
		Transport: tr,
		Timeout:   RequestTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > MaxRedirects {
				return fmt.Errorf("%w: too many redirects", errBlocked)
			}
			// net/http adds the previous URL as Referer; never send it.
			req.Header.Del("Referer")
			return checkURL(req.URL)
		},
	}
	return f
}

// checkURL: http(s), no credentials, default ports only. The dialer
// re-checks the resolved address of every hop.
func checkURL(u *url.URL) error {
	if u == nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Hostname() == "" {
		return fmt.Errorf("%w: url", errBlocked)
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || !allowedPort(n) {
			return fmt.Errorf("%w: port", errBlocked)
		}
	}
	return nil
}

// Fetch tries /favicon.ico, then the icons the homepage links.
func (f *Fetcher) Fetch(ctx context.Context, host string) (Icon, error) {
	if blockedName(host) {
		return Icon{}, errNoIcon
	}
	origin := f.scheme + "://" + host
	if ic, err := f.image(ctx, origin+"/favicon.ico"); err == nil {
		return ic, nil
	} else if errors.Is(err, context.Canceled) {
		return Icon{}, err
	}
	links, err := f.homepageIcons(ctx, origin+"/")
	if err != nil {
		return Icon{}, errNoIcon
	}
	for _, u := range links {
		if ic, err := f.image(ctx, u); err == nil {
			return ic, nil
		}
	}
	return Icon{}, errNoIcon
}

func (f *Fetcher) get(ctx context.Context, raw, accept string) (*http.Response, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if err := checkURL(u); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", accept)
	resp, err := f.client.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	resp.Body = cancelOnClose{resp.Body, cancel}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%w: status %d", errNoIcon, resp.StatusCode)
	}
	return resp, nil
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

// image fetches one icon URL: ≤ 64 KB, a sniffed raster type.
func (f *Fetcher) image(ctx context.Context, raw string) (Icon, error) {
	resp, err := f.get(ctx, raw, "image/png,image/x-icon,image/gif,image/webp,image/jpeg;q=0.9,*/*;q=0.1")
	if err != nil {
		return Icon{}, err
	}
	defer resp.Body.Close()
	if resp.ContentLength > MaxImageBytes {
		return Icon{}, fmt.Errorf("%w: too large", errNoIcon)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxImageBytes+1))
	if err != nil {
		return Icon{}, err
	}
	if len(data) > MaxImageBytes {
		return Icon{}, fmt.Errorf("%w: too large", errNoIcon)
	}
	t := SniffImage(data)
	if t == "" {
		return Icon{}, fmt.Errorf("%w: not a raster image", errNoIcon)
	}
	return Icon{Type: t, Data: data}, nil
}

// SniffImage returns the media type of a PNG, ICO, GIF, WebP or JPEG,
// judged by magic bytes only, or "" (SVG and everything else).
func SniffImage(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")):
		return "image/png"
	case len(b) >= 6 && bytes.HasPrefix(b, []byte{0, 0, 1, 0}) && (b[4] != 0 || b[5] != 0):
		return "image/x-icon"
	case bytes.HasPrefix(b, []byte("GIF87a")), bytes.HasPrefix(b, []byte("GIF89a")):
		return "image/gif"
	case len(b) >= 12 && bytes.HasPrefix(b, []byte("RIFF")) && string(b[8:12]) == "WEBP":
		return "image/webp"
	case bytes.HasPrefix(b, []byte{0xFF, 0xD8, 0xFF}):
		return "image/jpeg"
	}
	return ""
}

// homepageIcons reads ≤ 256 KB of the homepage and returns the icon
// URLs it links, best first.
func (f *Fetcher) homepageIcons(ctx context.Context, raw string) ([]string, error) {
	resp, err := f.get(ctx, raw, "text/html")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxHTMLBytes))
	if err != nil && len(body) == 0 {
		return nil, err
	}
	return IconLinks(resp.Request.URL, body), nil
}

var (
	linkTagRE = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	attrRE    = regexp.MustCompile(`(?is)([a-z][a-z0-9_:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
)

// IconLinks parses `<link rel=icon|shortcut icon|apple-touch-icon>`
// hrefs out of html, resolved against base. SVG icons, data: URIs and
// non-http(s) or non-default-port targets are skipped. Plain icons come
// before apple-touch icons; at most 3 are returned.
func IconLinks(base *url.URL, page []byte) []string {
	var icons, touch []string
	seen := map[string]bool{}
	for _, tag := range linkTagRE.FindAll(page, 64) {
		attrs := map[string]string{}
		for _, m := range attrRE.FindAllSubmatch(tag, -1) {
			v := string(m[2]) + string(m[3]) + string(m[4])
			attrs[strings.ToLower(string(m[1]))] = html.UnescapeString(v)
		}
		kind := 0
		for _, r := range strings.Fields(strings.ToLower(attrs["rel"])) {
			switch r {
			case "icon":
				kind = 1
			case "apple-touch-icon", "apple-touch-icon-precomposed":
				if kind == 0 {
					kind = 2
				}
			}
		}
		if kind == 0 || strings.Contains(strings.ToLower(attrs["type"]), "svg") {
			continue
		}
		href := strings.TrimSpace(attrs["href"])
		if href == "" {
			continue
		}
		ref, err := url.Parse(href)
		if err != nil {
			continue
		}
		u := base.ResolveReference(ref)
		if checkURL(u) != nil || strings.HasSuffix(strings.ToLower(u.Path), ".svg") {
			continue
		}
		u.Fragment = ""
		s := u.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		if kind == 1 {
			icons = append(icons, s)
		} else {
			touch = append(touch, s)
		}
	}
	out := append(icons, touch...)
	if len(out) > maxCandidates {
		out = out[:maxCandidates]
	}
	return out
}
