package publish

import (
	"net/netip"
	"strings"

	"github.com/gofiber/fiber/v2"
)

// TrustedClientIP builds the per-client rate-limit key. Forwarding
// headers (X-Forwarded-For, then Tailscale-User-Login) are believed only
// when the TCP peer is inside proxies (LUMI_PUBLISH_TRUSTED_PROXIES);
// with an empty list the key is the peer address, so a spoofed header
// can never pick another client's bucket. Behind a TS_USERSPACE sidecar
// the peer is 127.0.0.1, so list it to get one bucket per real client.
//
// X-Forwarded-For is read right to left, skipping trusted hops: the
// first untrusted address is the closest thing to the real client that
// a proxy we trust actually observed.
func TrustedClientIP(proxies []netip.Prefix) func(*fiber.Ctx) string {
	return func(c *fiber.Ctx) string {
		peer := c.IP()
		pa, err := netip.ParseAddr(peer)
		if err != nil || !inPrefixes(pa, proxies) {
			return peer
		}
		if xff := c.Get(fiber.HeaderXForwardedFor); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
				if err != nil {
					break // garbage hop: stop trusting the chain
				}
				if !inPrefixes(a, proxies) {
					return a.Unmap().String()
				}
			}
		}
		if login := strings.TrimSpace(c.Get("Tailscale-User-Login")); login != "" && len(login) <= 256 {
			return "ts:" + login
		}
		return peer
	}
}

func inPrefixes(a netip.Addr, ps []netip.Prefix) bool {
	a = a.Unmap()
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
