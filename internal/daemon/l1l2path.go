package daemon

// L1/L2 destination-path enforcement. A declared L1 or L2 payload (when the
// message is not effective-L3) may be sent only to a peer whose every listen
// endpoint is a literal IP in a local or overlay range. The check fails closed:
// an absent endpoint, an unparseable URL, a hostname, or any public,
// unspecified or multicast address is refused.

import (
	"net/netip"
	"net/url"

	"github.com/mmini-bot/a2a/internal/roster"
)

var (
	l1l2RFC1918 = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	l1l2Overlay = netip.MustParsePrefix("100.64.0.0/10")
	l1l2ULA     = netip.MustParsePrefix("fc00::/7")
)

// isL1L2LocalOrOverlayIP reports whether addr is a literal IPv4/IPv6 address
// in loopback, IPv4 RFC1918, IPv4/IPv6 link-local unicast, IPv6 unique local
// (fc00::/7), or CGNAT/overlay (100.64.0.0/10). Unspecified and multicast
// addresses match none of these and are refused.
func isL1L2LocalOrOverlayIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return true
	}
	if addr.Is4() {
		for _, p := range l1l2RFC1918 {
			if p.Contains(addr) {
				return true
			}
		}
		return l1l2Overlay.Contains(addr)
	}
	if addr.Is6() {
		return l1l2ULA.Contains(addr)
	}
	return false
}

// l1l2ListenAllowed reports whether one listen URL names a local or overlay
// literal IP. Any parse failure, hostname, empty host, or non-literal host is
// treated as public.
func l1l2ListenAllowed(raw string) bool {
	if raw == "" {
		return false
	}
	// A listen URL that the roster itself would refuse (non-https scheme,
	// credentials, query or fragment) is malformed for this purpose too.
	if err := roster.ValidateEndpoint(raw); err != nil {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Hostname() == "" {
		return false
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return false
	}
	return isL1L2LocalOrOverlayIP(addr)
}

// l1l2PathAllowed reports whether every listen URL of a roster node is local
// or overlay and at least one listen URL is present. Mixed lists are refused.
func l1l2PathAllowed(listen []string) bool {
	if len(listen) == 0 {
		return false
	}
	for _, raw := range listen {
		if !l1l2ListenAllowed(raw) {
			return false
		}
	}
	return true
}
