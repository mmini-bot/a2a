package doctor

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

const trustedSubnetsEnv = "A2A_FIREWALL_TRUSTED_SUBNETS"

// Reject the whole list if any entry is invalid. Silently dropping a peer
// network or rounding a host address down could give a misleading result.
func trustedSubnets(list string) []netip.Prefix {
	var subnets []netip.Prefix
	for _, item := range strings.Split(list, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(item))
		if err != nil || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
			return nil
		}
		subnets = append(subnets, prefix)
	}
	return subnets
}

// NetSecurity can also return a bare address for a single host or a dotted
// IPv4 subnet mask. Leave keywords and other unknown formats unresolved.
func remotePrefix(item string) (netip.Prefix, bool) {
	if prefix, err := netip.ParsePrefix(item); err == nil {
		return prefix.Masked(), !prefix.Addr().Is4In6()
	}
	host, mask, hasMask := strings.Cut(item, "/")
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" || addr.Is4In6() {
		return netip.Prefix{}, false
	}
	bits := addr.BitLen()
	if hasMask {
		m, err := netip.ParseAddr(mask)
		ones, size := net.IPMask(m.AsSlice()).Size()
		if err != nil || !addr.Is4() || size != 32 {
			return netip.Prefix{}, false
		}
		bits = ones
	}
	return netip.PrefixFrom(addr, bits).Masked(), true
}

func (c *profileCoverage) consider(r firewallRule, ip netip.Addr, trusted []netip.Prefix) error {
	// A known address mismatch rules out the flow even when other filters
	// (for example an identity restriction) would be uncertain.
	if r.LocalAddress != "Any" {
		matches, err := includesAddress(r.LocalAddress, ip)
		if err != nil || !matches {
			return err
		}
	}
	var scope []netip.Prefix
	if r.RemoteAddress != "Any" {
		if len(trusted) == 0 {
			return fmt.Errorf("cannot confirm peer address for %s rule with RemoteAddress %q. Set %s to comma-separated network CIDRs", r.Action, r.RemoteAddress, trustedSubnetsEnv)
		}
		for _, item := range strings.Split(r.RemoteAddress, ",") {
			prefix, ok := remotePrefix(strings.TrimSpace(item))
			if !ok {
				return fmt.Errorf("cannot evaluate RemoteAddress %q", r.RemoteAddress)
			}
			if slices.ContainsFunc(trusted, prefix.Overlaps) {
				scope = append(scope, prefix)
			}
		}
		if len(scope) == 0 {
			return nil
		}
	}
	if err := r.checkRestrictions(); err != nil {
		return err
	}
	switch {
	case r.Action == "Block":
		// Blocking even one trusted address defeats full coverage.
		c.blocked = true
	case r.RemoteAddress == "Any":
		c.unrestricted = true
	default:
		c.allowed = append(c.allowed, scope...)
	}
	return nil
}

// Sweep the allowed networks in address order. Adjacent rules can cover a
// subnet together, but a gap anywhere in any trusted subnet precludes a pass.
func (c *profileCoverage) covers(trusted []netip.Prefix) bool {
	if c.unrestricted {
		return true
	}
	slices.SortFunc(c.allowed, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	for _, subnet := range trusted {
		next := subnet.Addr()
		for _, allowed := range c.allowed {
			if !allowed.Contains(next) {
				continue
			}
			last := allowed.Addr().AsSlice()
			for i, mask := range net.CIDRMask(allowed.Bits(), len(last)*8) {
				last[i] |= ^mask
			}
			end, _ := netip.AddrFromSlice(last)
			next = end.Next()
			if !subnet.Contains(next) {
				break
			}
		}
		if subnet.Contains(next) {
			return false
		}
	}
	return len(trusted) != 0
}
