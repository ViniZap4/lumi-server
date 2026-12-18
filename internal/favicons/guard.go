// Package favicons is the authenticated favicon proxy
// (`GET /api/favicons/:host`). Clients never contact third-party sites
// themselves (privacy + CSP); the server fetches a site's icon once,
// caches it on disk and serves the bytes with a sniffed image type.
//
// The host and address rules live in internal/netguard (shared with the
// webhook dialer). Every outbound request is SSRF-prone (the host comes from note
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
	"strconv"
	"strings"

	"github.com/ViniZap4/lumi-server/internal/netguard"
)

// errBlocked is returned when a host, address or port may not be dialled.
var errBlocked = errors.New("favicons: destination not allowed")

// NormalizeHost validates the :host path segment (netguard.NormalizeHost).
func NormalizeHost(raw string) string { return netguard.NormalizeHost(raw) }

// blockedName reports whether h is a private-network name.
func blockedName(h string) bool { return netguard.BlockedName(h) }

// IsPublicAddr reports whether ip is a public unicast address
// (netguard.IsPublicAddr).
func IsPublicAddr(ip netip.Addr) bool { return netguard.IsPublicAddr(ip) }

// allowedPort: only the default web ports.
func allowedPort(p int) bool { return p == 80 || p == 443 }

// resolver looks up a host's addresses (net.DefaultResolver in prod).
type resolver = netguard.Resolver

var defaultResolve = netguard.DefaultResolve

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
