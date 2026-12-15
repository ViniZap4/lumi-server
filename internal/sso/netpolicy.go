package sso

import (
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
	"strings"
	"syscall"
	"time"
)

// NetPolicy guards every outbound call to an IdP (discovery, JWKS,
// token, userinfo, Graph, GitHub API; docs/SPEC-ENTERPRISE.md §9.7, T10),
// like federation/netguard.go: https only; the IP resolved at every dial
// must be public unicast unless inside AllowedCIDRs
// (LUMI_SSO_ALLOWED_CIDRS); no proxy; no redirects (a 3xx is an error);
// 5 s total; response bodies capped.
type NetPolicy struct {
	AllowedCIDRs []netip.Prefix
	// RootCAs overrides the system roots (tests with an in-process IdP).
	RootCAs *x509.CertPool
}

// Response caps (§9.7).
const (
	capDocument = 512 << 10 // discovery, userinfo, token, GitHub, Graph
	capJWKS     = 256 << 10
	netTimeout  = 5 * time.Second
)

// ErrBlocked is a refused destination (scheme, address or redirect).
var ErrBlocked = errors.New("sso: outbound request blocked")

// ErrUnavailable is an IdP that did not answer usefully.
var ErrUnavailable = errors.New("sso: provider unavailable")

var specialPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "100::/64"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

var nat64 = netip.MustParsePrefix("64:ff9b::/96")

func publicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, p := range specialPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	if nat64.Contains(ip) {
		b := ip.As16()
		return publicAddr(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	}
	return true
}

func (p NetPolicy) checkAddr(ip netip.Addr) error {
	ip = ip.Unmap()
	for _, a := range p.AllowedCIDRs {
		if a.Contains(ip) {
			return nil
		}
	}
	if !publicAddr(ip) {
		return fmt.Errorf("%w: address %s is not public", ErrBlocked, ip)
	}
	return nil
}

// CheckURL is the syntactic check run before every request: an absolute
// https URL with a host and no credentials.
func CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" {
		return fmt.Errorf("%w: %s must be an https URL", ErrBlocked, redactURL(raw))
	}
	return nil
}

// redactURL keeps scheme, host and path only (queries may carry codes).
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid url>"
	}
	return u.Scheme + "://" + u.Host + u.Path
}

// Client builds the guarded HTTP client.
func (p NetPolicy) Client() *http.Client {
	d := &net.Dialer{
		Timeout: netTimeout,
		Control: func(network, address string, _ syscall.RawConn) error {
			if network != "tcp4" && network != "tcp6" && network != "tcp" {
				return fmt.Errorf("%w: network %q", ErrBlocked, network)
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("%w: unparseable %q", ErrBlocked, host)
			}
			return p.checkAddr(ip)
		},
	}
	tr := &http.Transport{
		Proxy:                  nil,
		DialContext:            d.DialContext,
		TLSHandshakeTimeout:    netTimeout,
		ResponseHeaderTimeout:  netTimeout,
		MaxResponseHeaderBytes: 64 << 10,
		IdleConnTimeout:        30 * time.Second,
		MaxIdleConns:           16,
		ForceAttemptHTTP2:      true,
		TLSClientConfig:        &tls.Config{RootCAs: p.RootCAs, MinVersion: tls.VersionTLS12},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   netTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// do sends req and reads at most limit bytes of a 2xx body. A redirect,
// an oversized body or a non-2xx status is an error; the status and a
// short body prefix are kept for the caller (never logged by this
// package).
func do(c *http.Client, req *http.Request, limit int64) ([]byte, int, error) {
	if err := CheckURL(req.URL.String()); err != nil {
		return nil, 0, err
	}
	resp, err := c.Do(req)
	if err != nil {
		if errors.Is(err, ErrBlocked) {
			return nil, 0, err
		}
		var opErr *net.OpError
		if errors.As(err, &opErr) && strings.Contains(opErr.Error(), ErrBlocked.Error()) {
			return nil, 0, fmt.Errorf("%w: %v", ErrBlocked, opErr.Err)
		}
		return nil, 0, fmt.Errorf("%w: %s %s", ErrUnavailable, req.Method, redactURL(req.URL.String()))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, resp.StatusCode, fmt.Errorf("%w: redirect from %s", ErrBlocked, redactURL(req.URL.String()))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("%w: read %s", ErrUnavailable, redactURL(req.URL.String()))
	}
	if int64(len(body)) > limit {
		return nil, resp.StatusCode, fmt.Errorf("%w: response from %s over %d bytes", ErrUnavailable, redactURL(req.URL.String()), limit)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return body, resp.StatusCode, fmt.Errorf("%w: %s answered %d", ErrUnavailable, redactURL(req.URL.String()), resp.StatusCode)
	}
	return body, resp.StatusCode, nil
}

func getJSON(ctx context.Context, c *http.Client, raw string, limit int64, hdr map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBlocked, err)
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	b, _, err := do(c, req, limit)
	return b, err
}
