// Package favicons is the authenticated favicon proxy
// (`GET /api/favicons/:host`). Clients never contact third-party sites
// themselves (privacy + CSP); the server fetches a site's icon once,
// caches it on disk and serves the bytes with a sniffed image type.
//
// Every outbound request is SSRF-prone (the host comes from note
// content), so the fetcher dials only vetted public addresses on ports
// 80/443, follows at most 3 re-validated redirects, and caps sizes and
// time. Hosts that are blocked look exactly like hosts with no icon.
package favicons

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// errBlocked is returned when a host, address or port may not be dialled.
var errBlocked = errors.New("favicons: destination not allowed")

// hostRE is a lowercase ASCII DNS name with at least two labels.
var hostRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

// blockedSuffixes are names that only resolve inside a private network.
// Their addresses are refused anyway; refusing the name saves a lookup.
var blockedSuffixes = []string{".local", ".localhost", ".internal", ".lan", ".home.arpa", ".intranet", ".corp", ".ts.net"}

// NormalizeHost validates the :host path segment: a lowercase ASCII
// hostname (IDNA already applied by the client), no port, no IP
// literal, at most 253 characters. A trailing dot is stripped. It
// returns "" when the host is invalid.
func NormalizeHost(raw string) string {
	h := strings.ToLower(strings.TrimSuffix(raw, "."))
	if h == "" || len(h) > 253 || !hostRE.MatchString(h) {
		return ""
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return ""
	}
	// An all-numeric last label is an IP in disguise (1.2.3.4, 0x7f.1,
	// 127.1). Real TLDs are never numeric.
	last := h[strings.LastIndexByte(h, '.')+1:]
	if _, err := strconv.ParseUint(last, 10, 64); err == nil {
		return ""
	}
	return h
}

// blockedName reports whether h is a private-network name.
func blockedName(h string) bool {
	for _, s := range blockedSuffixes {
		if strings.HasSuffix(h, s) {
			return true
		}
	}
	return false
}

// specialPrefixes are non-public ranges the netip predicates miss.
var specialPrefixes = mustPrefixes(
	"0.0.0.0/8",           // "this network"
	"100.64.0.0/10",       // CGNAT (RFC 6598), Tailscale v4
	"192.0.0.0/24",        // IETF protocol assignments
	"192.0.2.0/24",        // TEST-NET-1
	"198.18.0.0/15",       // benchmarking
	"198.51.100.0/24",     // TEST-NET-2
	"203.0.113.0/24",      // TEST-NET-3
	"240.0.0.0/4",         // reserved + 255.255.255.255 broadcast
	"2001:db8::/32",       // documentation
	"100::/64",            // discard-only
	"fc00::/7",            // ULA (IsPrivate covers it; explicit for review)
	"fd7a:115c:a1e0::/48", // Tailscale v6
	"2002::/16",           // 6to4 (embeds an arbitrary v4)
	"2001::/32",           // Teredo
)

// nat64Prefix embeds a v4 address in its low 32 bits; that address is
// checked too.
var nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// IsPublicAddr reports whether ip is a public unicast address. v4-mapped
// v6 addresses are judged by their v4 form.
func IsPublicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, p := range specialPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	if nat64Prefix.Contains(ip) {
		b := ip.As16()
		return IsPublicAddr(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	}
	return true
}

// allowedPort: only the default web ports.
func allowedPort(p int) bool { return p == 80 || p == 443 }

// resolver looks up a host's addresses (net.DefaultResolver in prod).
type resolver func(ctx context.Context, host string) ([]netip.Addr, error)

func defaultResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// guardedDial resolves the host itself, refuses the whole host when any
// address is not public (a mixed answer is a rebinding attempt or a
// misconfiguration), and dials the vetted address — never the name — so
// there is no second lookup to race.
func (f *Fetcher) guardedDial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || !allowedPort(port) {
		return nil, fmt.Errorf("%w: port", errBlocked)
	}
	var ips []netip.Addr
	if ip, perr := netip.ParseAddr(host); perr == nil {
		ips = []netip.Addr{ip}
	} else {
		if blockedName(strings.ToLower(host)) {
			return nil, fmt.Errorf("%w: name", errBlocked)
		}
		ips, err = f.resolve(ctx, host)
		if err != nil {
			return nil, err
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: no address", errBlocked)
	}
	for _, ip := range ips {
		if !f.allowAddr(ip) {
			return nil, fmt.Errorf("%w: address", errBlocked)
		}
	}
	var lastErr error
	for _, ip := range ips {
		ap := netip.AddrPortFrom(ip.Unmap(), uint16(port))
		c, err := f.dialer.DialContext(ctx, network, f.dialTarget(ap))
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
