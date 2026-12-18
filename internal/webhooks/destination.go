package webhooks

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/netguard"
)

// ErrBlocked is a refused destination. The API answers it as
// `422 destination_blocked` with no detail (the same body for private,
// unresolvable and not allowed), so it cannot map the internal network.
var ErrBlocked = errors.New("webhooks: destination blocked")

// Timeouts and caps of one send (§7.2).
const (
	ConnectTimeout = 5 * time.Second
	TLSTimeout     = 5 * time.Second
	RequestTimeout = 10 * time.Second
	MaxResponse    = 4 << 10
	UserAgent      = "lumi-webhooks/1"
)

// Policy is the destination policy of §8: the operator allow-list
// (LUMI_WEBHOOK_ALLOW, env only) and the org's host list.
type Policy struct {
	// AllowSuffixes and AllowCIDRs lift the public-address rule (and
	// permit http and other ports) for a matching destination only.
	AllowSuffixes []string
	AllowCIDRs    []netip.Prefix
	// OrgHosts, when set, narrows further: the host must match one.
	OrgHosts []string
}

// ParseAllow reads LUMI_WEBHOOK_ALLOW: comma-separated host suffixes and
// CIDRs.
func ParseAllow(raw string) (suffixes []string, cidrs []netip.Prefix, err error) {
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(strings.ToLower(part))
		if part == "" {
			continue
		}
		if strings.Contains(part, "/") {
			p, perr := netip.ParsePrefix(part)
			if perr != nil {
				return nil, nil, fmt.Errorf("LUMI_WEBHOOK_ALLOW: %q is not a CIDR", part)
			}
			cidrs = append(cidrs, p.Masked())
			continue
		}
		h := netguard.NormalizeHost(strings.TrimPrefix(part, "."))
		if h == "" {
			return nil, nil, fmt.Errorf("LUMI_WEBHOOK_ALLOW: %q is not a host suffix", part)
		}
		suffixes = append(suffixes, h)
	}
	return suffixes, cidrs, nil
}

func suffixMatch(host string, suffixes []string) bool {
	for _, s := range suffixes {
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

// Dest is a checked destination.
type Dest struct {
	URL  *url.URL
	Host string
	Port int
	// Listed: the host matches the operator allow-list (any address,
	// http and other ports allowed).
	Listed bool
}

// CheckURL is the syntactic and policy check of §8, run at creation and
// before every send: https (http only for an allow-listed host), ≤ 2048
// bytes, no userinfo or fragment, a normalized DNS name (never an IP
// literal), port 443 (80 with http) unless allow-listed, and inside the
// org's host list when it has one.
func (p Policy) CheckURL(raw string) (Dest, error) {
	if raw == "" || len(raw) > MaxURLBytes || strings.ContainsAny(raw, " \t\r\n") {
		return Dest{}, ErrBlocked
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Opaque != "" || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") {
		return Dest{}, ErrBlocked
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return Dest{}, ErrBlocked
	}
	host := netguard.NormalizeHost(u.Hostname())
	if host == "" || host != strings.ToLower(u.Hostname()) {
		return Dest{}, ErrBlocked
	}
	listed := suffixMatch(host, p.AllowSuffixes)
	if !listed && netguard.BlockedName(host) && len(p.AllowCIDRs) == 0 {
		return Dest{}, ErrBlocked
	}
	if len(p.OrgHosts) > 0 && !suffixMatch(host, p.OrgHosts) {
		return Dest{}, ErrBlocked
	}
	port := 443
	if u.Scheme == "http" {
		port = 80
	}
	if ps := u.Port(); ps != "" {
		n, err := strconv.Atoi(ps)
		if err != nil || n < 1 || n > 65535 {
			return Dest{}, ErrBlocked
		}
		port = n
	}
	// http and ports other than the scheme's default need the allow-list
	// (a CIDR entry is checked against the address at dial time).
	needList := u.Scheme == "http" || (u.Scheme == "https" && port != 443) || (u.Scheme == "http" && port != 80)
	if needList && !listed && len(p.AllowCIDRs) == 0 {
		return Dest{}, ErrBlocked
	}
	return Dest{URL: u, Host: host, Port: port, Listed: listed}, nil
}

// addrAllowed is the address rule: public, or the host is allow-listed,
// or the address is inside an allow-listed CIDR.
func (p Policy) addrAllowed(d Dest, ip netip.Addr) bool {
	ip = ip.Unmap()
	// loopback, link-local and metadata stay closed whatever the
	// operator listed (an allow-list opens a private network, never the
	// host itself or its cloud metadata)
	if netguard.NeverAllowed(ip) {
		return false
	}
	if d.Listed {
		return true
	}
	for _, c := range p.AllowCIDRs {
		if c.Contains(ip) {
			return true
		}
	}
	if !netguard.IsPublicAddr(ip) {
		return false
	}
	// public address: only the default https port without the list
	return d.URL.Scheme == "https" && d.Port == 443
}

// Sender posts signed deliveries through the guard. It has no proxy, no
// cookies, follows no redirect, resolves the host once per send, refuses
// a mixed answer and dials the vetted IP with SNI and certificate checks
// against the name (TLS ≥ 1.2).
type Sender struct {
	Policy Policy
	// Test hooks (production keeps the defaults; no env or API reaches them).
	Resolve    netguard.Resolver
	RootCAs    *x509.CertPool
	DialTarget func(netip.AddrPort) string
	Timeout    time.Duration
}

// NewSender builds the production sender.
func NewSender(p Policy) *Sender {
	return &Sender{Policy: p, Resolve: netguard.DefaultResolve}
}

// Result is one send's outcome. Error is a code (timeout, tls, blocked,
// connect, http_5xx …), never a body.
type Result struct {
	Status     int
	Error      string
	Latency    time.Duration
	RetryAfter time.Duration
	HasRetry   bool
	Body       []byte // at most MaxResponse bytes, only for verification
}

// Send POSTs body with the Standard Webhooks headers and nothing else
// (§4: no header set by users).
func (s *Sender) Send(ctx context.Context, raw string, msgID string, ts int64, sigHeader string, body []byte, keepBody bool) Result {
	start := time.Now()
	d, err := s.Policy.CheckURL(raw)
	if err != nil {
		return Result{Error: "blocked"}
	}
	resolve := s.Resolve
	if resolve == nil {
		resolve = netguard.DefaultResolve
	}
	rctx, cancel := context.WithTimeout(ctx, ConnectTimeout)
	ips, err := resolve(rctx, d.Host)
	cancel()
	if err != nil {
		return Result{Error: "dns", Latency: time.Since(start)}
	}
	vetted, ok := netguard.VetAddrs(ips, func(ip netip.Addr) bool { return s.Policy.addrAllowed(d, ip) })
	if !ok {
		return Result{Error: "blocked", Latency: time.Since(start)}
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = RequestTimeout
	}
	dialer := &net.Dialer{Timeout: ConnectTimeout}
	target := s.DialTarget
	if target == nil {
		target = func(ap netip.AddrPort) string { return ap.String() }
	}
	tr := &http.Transport{
		Proxy: nil, // a proxy would bypass the address guard
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			// the name is never resolved again: the vetted addresses only
			var last error
			for _, ip := range vetted {
				c, err := dialer.DialContext(ctx, network, target(netip.AddrPortFrom(ip, uint16(d.Port))))
				if err == nil {
					return c, nil
				}
				last = err
			}
			return nil, last
		},
		TLSClientConfig:        &tls.Config{ServerName: d.Host, MinVersion: tls.VersionTLS12, RootCAs: s.RootCAs},
		TLSHandshakeTimeout:    TLSTimeout,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 16 << 10,
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	sctx, scancel := context.WithTimeout(ctx, timeout)
	defer scancel()
	req, err := http.NewRequestWithContext(sctx, http.MethodPost, d.URL.String(), bytes.NewReader(body))
	if err != nil {
		return Result{Error: "request", Latency: time.Since(start)}
	}
	req.Header = http.Header{}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("webhook-id", msgID)
	req.Header.Set("webhook-timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("webhook-signature", sigHeader)
	resp, err := client.Do(req)
	if err != nil {
		return Result{Error: errCode(err), Latency: time.Since(start)}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, MaxResponse))
	r := Result{Status: resp.StatusCode, Latency: time.Since(start)}
	if keepBody {
		r.Body = b
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
		r.RetryAfter, r.HasRetry = RetryAfter(resp.Header.Get("Retry-After"), time.Now())
	}
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		r.Error = "redirect"
	case resp.StatusCode >= 500:
		r.Error = "http_5xx"
	case resp.StatusCode >= 400:
		r.Error = "http_4xx"
	}
	return r
}

func errCode(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return "timeout"
	case strings.Contains(err.Error(), "tls") || strings.Contains(err.Error(), "x509") || strings.Contains(err.Error(), "certificate"):
		return "tls"
	}
	return "connect"
}

// MaskURL is the display form of a destination (§3, W15): the host and a
// masked path (first segment kept, the rest and any query hidden).
func MaskURL(u *url.URL) string {
	out := u.Scheme + "://" + u.Host
	p := strings.Trim(u.EscapedPath(), "/")
	if p != "" {
		first, rest, _ := strings.Cut(p, "/")
		if !plainWord(first) {
			first = "…"
		}
		out += "/" + first
		if rest != "" {
			out += "/…"
		}
	}
	if u.RawQuery != "" {
		out += "?…"
	}
	return out
}

// plainWord reports a path segment that cannot be a token: a short word
// of lowercase letters and hyphens (`hooks`, `services`, `api`), not a
// run of hex letters. Anything else (digits, capitals, long, hex-like)
// is masked whole.
func plainWord(s string) bool {
	if s == "" || len(s) > 16 {
		return false
	}
	hex := true
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			if r > 'f' {
				hex = false
			}
		case r == '-':
			hex = false
		default:
			return false
		}
	}
	return !(hex && len(s) >= 6)
}

// errBlockedCoded is the API refusal (no detail, ever).
var errBlockedCoded = &domain.CodedError{Status: 422, Code: "destination_blocked", Base: domain.ErrValidation}
