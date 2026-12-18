// Package netguard holds the outbound-destination rules every server
// fetch that follows a user-supplied host shares (the favicon proxy, the
// webhook dialer; docs/SPEC-EVENTS.md §8): a strict host form, private
// network names refused, and only public unicast addresses dialled. The
// resolved address is vetted and then dialled directly, never the name,
// so DNS cannot answer differently between the check and the connect.
package netguard

import (
	"context"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// hostRE is a lowercase ASCII DNS name with at least two labels.
var hostRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

// blockedSuffixes are names that only resolve inside a private network.
// Their addresses are refused anyway; refusing the name saves a lookup.
var blockedSuffixes = []string{".local", ".localhost", ".internal", ".lan", ".home.arpa", ".intranet", ".corp", ".ts.net"}

// NormalizeHost validates a host: a lowercase ASCII hostname (IDNA
// already applied by the client), no port, no IP literal, at most 253
// characters. A trailing dot is stripped. It returns "" when the host is
// invalid.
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

// BlockedName reports whether h is a private-network name.
func BlockedName(h string) bool {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	for _, s := range blockedSuffixes {
		if strings.HasSuffix(h, s) || h == strings.TrimPrefix(s, ".") {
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
// v6 addresses are judged by their v4 form; link-local (169.254.0.0/16,
// cloud metadata included), loopback, private, CGNAT, ULA, NAT64-embedded
// private, 6to4, Teredo, documentation and reserved ranges are not.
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

// Resolver looks up a host's addresses (DefaultResolve in production).
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

// metadataAddrs are cloud metadata and host-agent endpoints outside the
// link-local ranges.
var metadataAddrs = []netip.Addr{
	netip.MustParseAddr("fd00:ec2::254"),   // EC2 IMDS over IPv6
	netip.MustParseAddr("100.100.100.200"), // a cloud metadata service in CGNAT space
	netip.MustParseAddr("168.63.129.16"),   // a cloud host agent (wire server)
}

// NeverAllowed are the addresses no operator allow-list lifts: loopback,
// link-local (where cloud metadata lives), unspecified, multicast, the
// known metadata endpoints, and the same embedded in NAT64.
func NeverAllowed(ip netip.Addr) bool {
	ip = ip.Unmap()
	if nat64Prefix.Contains(ip) {
		b := ip.As16()
		return NeverAllowed(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	for _, m := range metadataAddrs {
		if ip == m {
			return true
		}
	}
	return false
}

// DefaultResolve is the system resolver.
func DefaultResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// VetAddrs refuses the whole answer when it is empty or when any address
// fails allow (a mixed answer is a rebinding attempt or a
// misconfiguration). It returns the unmapped addresses to dial.
func VetAddrs(ips []netip.Addr, allow func(netip.Addr) bool) ([]netip.Addr, bool) {
	if len(ips) == 0 {
		return nil, false
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if !allow(ip) {
			return nil, false
		}
		out = append(out, ip.Unmap())
	}
	return out, true
}
