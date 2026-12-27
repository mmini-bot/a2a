package publicgateway

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/mmini-bot/a2a/internal/config"
)

var ErrTransport = errors.New("gateway transport policy refused request")

type TransportPolicy struct {
	proxy                  bool
	trustFor, requireHTTPS bool
	trusted                []netip.Prefix
	hosts, origins         []string
	minTLS                 uint16
	maxHeaders             int
}

func NewTransportPolicy(cfg config.PublicGatewayConfig) (*TransportPolicy, error) {
	v := validator{cfg: &cfg}
	v.validateListenAndURL()
	if !cfg.Enabled || cfg.Limits.MaxHeaderBytes <= 0 || cfg.Limits.MaxHeaderBytes > MaxHeaderBytes ||
		(cfg.TLS.MinVersion != "" && cfg.TLS.MinVersion != "1.2" && cfg.TLS.MinVersion != "1.3") {
		return nil, ErrTransport
	}
	switch cfg.TLS.Mode {
	case "reverse_proxy":
		v.validateReverseProxy(cfg.TLS)
	case "gateway":
	default:
		return nil, ErrTransport
	}
	if len(v.problems) > 0 {
		return nil, &ValidationError{Problems: v.problems}
	}
	p := &TransportPolicy{
		proxy:        cfg.TLS.Mode == "reverse_proxy",
		trustFor:     cfg.Proxy.TrustForwardedFor,
		requireHTTPS: cfg.TLS.Mode == "reverse_proxy" || cfg.Proxy.RequireHTTPSForwardedProto,
		hosts:        slices.Clone(cfg.AllowedHosts),
		origins:      slices.Clone(cfg.AllowedOrigins),
		minTLS:       tlsFloor(cfg.TLS.MinVersion),
		maxHeaders:   cfg.Limits.MaxHeaderBytes,
	}
	for _, raw := range cfg.Proxy.TrustedCIDRs {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !validCanonicalCIDR(raw) {
			return nil, ErrTransport
		}
		p.trusted = append(p.trusted, prefix)
	}
	return p, nil
}

func (p *TransportPolicy) trustedIP(ip netip.Addr) bool {
	for _, prefix := range p.trusted {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// Check runs before reading a body. Its only derived attribute is an address
// for audit and rate limiting. Host and Origin are never rewritten.
func (p *TransportPolicy) Check(r *http.Request) (netip.Addr, error) {
	source, _, err := p.CheckRequest(r)
	return source, err
}

// PeerAttribution resolves only the immediate peer source address and whether
// it matches the configured trusted-proxy allowlist in reverse-proxy mode. It
// does not evaluate Host, Origin, headers, or TLS, so refusal audit events can
// retain attribution whenever the peer address is parseable.
func (p *TransportPolicy) PeerAttribution(r *http.Request) (netip.Addr, bool) {
	var zero netip.Addr
	if p == nil || r == nil {
		return zero, false
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || peer.Addr().Zone() != "" {
		return zero, false
	}
	source := peer.Addr().Unmap()
	if !source.IsValid() {
		return zero, false
	}
	return source, p.proxy && p.trustedIP(source)
}

// CheckRequest is Check with the derived trusted-proxy flag: the returned
// boolean is true only when the immediate source matched the configured
// trusted proxy allowlist in reverse-proxy mode. It never trusts a header for
// identity and never rewrites Host or Origin.
func (p *TransportPolicy) CheckRequest(r *http.Request) (netip.Addr, bool, error) {
	peerSource, peerTrusted := p.PeerAttribution(r)
	if r == nil || !peerSource.IsValid() || !slices.Contains(p.hosts, r.Host) {
		return peerSource, peerTrusted, ErrTransport
	}
	source := peerSource
	if p.proxy {
		if !peerTrusted {
			return peerSource, false, ErrTransport
		}
		if local, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr); ok && !local.IP.IsLoopback() && !local.IP.IsPrivate() {
			return peerSource, peerTrusted, ErrTransport
		}
	} else if r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version < p.minTLS {
		return peerSource, false, ErrTransport
	}
	var forwarded, forList, proto, host string
	seen := map[string]bool{}
	budget := p.maxHeaders - len("Host: ") - len(r.Host) - 2
	if budget < 0 {
		return peerSource, peerTrusted, ErrTransport
	}
	for name, values := range r.Header {
		if len(values) == 0 {
			return peerSource, peerTrusted, ErrTransport
		}
		for _, v := range values {
			budget -= len(name) + len(v) + 4
			if budget < 0 {
				return peerSource, peerTrusted, ErrTransport
			}
		}
		name = strings.ToLower(name)
		if name == "host" || seen[name] {
			return peerSource, peerTrusted, ErrTransport
		}
		seen[name] = true
		if name == "origin" {
			if len(values) != 1 || !slices.Contains(p.origins, values[0]) {
				return peerSource, peerTrusted, ErrTransport
			}
			continue
		}
		if name != "forwarded" && !strings.HasPrefix(name, "x-forwarded-") && name != "x-real-ip" &&
			name != "x-remote-user" && name != "x-authenticated-user" && !strings.HasPrefix(name, "x-a2a-caller") &&
			name != "x-a2a-agent" && name != "x-a2a-admin" {
			continue
		}
		if !p.proxy || len(values) != 1 || values[0] == "" {
			return peerSource, peerTrusted, ErrTransport
		}
		switch name {
		case "forwarded":
			forwarded = values[0]
		case "x-forwarded-for":
			forList = values[0]
		case "x-forwarded-proto":
			proto = values[0]
		case "x-forwarded-host":
			host = values[0]
		default:
			return peerSource, peerTrusted, ErrTransport
		}
	}
	if !p.proxy {
		return source, p.proxy, nil
	}
	if forwarded != "" && (forList != "" || proto != "" || host != "") {
		return peerSource, peerTrusted, ErrTransport
	}
	hops, ok := parseHops(forwarded, forList, proto, host)
	if !ok {
		return peerSource, peerTrusted, ErrTransport
	}
	for i := len(hops) - 1; i >= 0; i-- {
		hop := hops[i]
		if (hop.proto != "" && hop.proto != "https") || (p.requireHTTPS && hop.proto == "") ||
			(hop.host != "" && hop.host != r.Host) {
			return peerSource, peerTrusted, ErrTransport
		}
		if !hop.ip.IsValid() {
			if len(hops) > 1 || p.trustFor {
				return peerSource, peerTrusted, ErrTransport
			}
			return source, p.proxy, nil
		}
		if !p.trustedIP(hop.ip) {
			if p.trustFor {
				return hop.ip, p.proxy, nil
			}
			return source, p.proxy, nil
		}
	}
	// No client boundary in an all-proxy chain.
	return peerSource, peerTrusted, ErrTransport
}

type hop struct {
	ip          netip.Addr
	proto, host string
}

func parseHops(forwarded, forList, proto, host string) ([]hop, bool) {
	const maxHops = 16
	if forwarded == "" {
		// X-Forwarded-Proto and Host are single assertions overwritten by
		// the immediate proxy. Parallel comma lists are ambiguous.
		if strings.Contains(proto, ",") || strings.Contains(host, ",") || strings.Count(forList, ",") >= maxHops {
			return nil, false
		}
		if forList == "" {
			return []hop{{proto: proto, host: host}}, true
		}
		var out []hop
		for part := range strings.SplitSeq(forList, ",") {
			ip, ok := clientIP(strings.Trim(part, " \t"))
			if !ok {
				return nil, false
			}
			out = append(out, hop{ip: ip, proto: proto, host: host})
		}
		return out, true
	}
	// Accept a strict subset of Forwarded. Reject ports, obfuscated
	// identifiers, escapes, repeated parameters and unknown extensions.
	var out []hop
	for element := range strings.SplitSeq(forwarded, ",") {
		if len(out) >= maxHops {
			return nil, false
		}
		var h hop
		for param := range strings.SplitSeq(element, ";") {
			name, value, ok := strings.Cut(strings.Trim(param, " \t"), "=")
			if !ok {
				return nil, false
			}
			if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
				value = value[1 : len(value)-1]
			}
			if value == "" || strings.ContainsAny(value, "\\\" \t\r\n") {
				return nil, false
			}
			switch strings.ToLower(name) {
			case "for":
				if h.ip.IsValid() {
					return nil, false
				}
				if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") && strings.Contains(value, ":") {
					value = value[1 : len(value)-1]
				}
				h.ip, ok = clientIP(value)
				if !ok {
					return nil, false
				}
			case "proto":
				if h.proto != "" || value != "https" {
					return nil, false
				}
				h.proto = value
			case "host":
				if h.host != "" || !validateHostAuthority(value) {
					return nil, false
				}
				h.host = value
			default:
				return nil, false
			}
		}
		if !h.ip.IsValid() && strings.Contains(forwarded, ",") {
			return nil, false
		}
		out = append(out, h)
	}
	return out, true
}

func clientIP(s string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(s)
	ip = ip.Unmap()
	return ip, err == nil && ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast()
}
