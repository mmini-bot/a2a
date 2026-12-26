package publicgateway

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
)

func TestServerTLSHandshake(t *testing.T) {
	f := newFixture(t)
	s, err := NewServerTLS(f.dir, f.cfg, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	cfg := s.Config()
	if cfg.MinVersion != tls.VersionTLS12 || !cfg.SessionTicketsDisabled || len(cfg.CipherSuites) == 0 {
		t.Fatal("weak TLS policy")
	}
	roots := x509.NewCertPool()
	if _, err := cfg.GetCertificate(nil); err != nil {
		t.Fatal(err)
	}
	roots.AddCert(f.pki.cert)
	for _, max := range []uint16{tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13} {
		left, right := net.Pipe()
		server := tls.Server(left, cfg)
		client := tls.Client(right, &tls.Config{RootCAs: roots, ServerName: f.cfg.AllowedHosts[0], MinVersion: tls.VersionTLS11, MaxVersion: max})
		deadline := time.Now().Add(3 * time.Second)
		left.SetDeadline(deadline)
		right.SetDeadline(deadline)
		done := make(chan error, 1)
		go func() { done <- server.Handshake() }()
		err := client.Handshake()
		left.Close()
		right.Close()
		serverErr := <-done
		if max == tls.VersionTLS11 {
			if err == nil || serverErr == nil {
				t.Fatal("negotiated legacy TLS")
			}
		} else if err != nil || serverErr != nil || client.ConnectionState().Version != max {
			t.Fatalf("handshake %d: %v, %v", max, err, serverErr)
		}
	}
	f.cfg.TLS.MinVersion = "1.3"
	strict, err := NewServerTLS(f.dir, f.cfg, nil)
	if err != nil || strict.Config().MinVersion != tls.VersionTLS13 {
		t.Fatal("TLS floor ignored")
	}
}

func TestTLSReloadAndExpiry(t *testing.T) {
	f := newFixture(t)
	s, err := NewServerTLS(f.dir, f.cfg, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	cfg := s.Config()
	old, err := cfg.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(f.dir, f.cfg.TLS.KeyFile)
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if err := s.Reload(); err == nil || strings.Contains(err.Error(), f.dir) {
		t.Fatal("unsafe reload diagnostic")
	}
	if got, err := cfg.GetCertificate(nil); err != nil || got != old {
		t.Fatal("valid certificate lost")
	}
	f.now = old.Leaf.NotAfter
	if _, err := cfg.GetCertificate(nil); err == nil {
		t.Fatal("served expired certificate")
	}
	writeFixtureLeaf(t, f, f.pki, f.now.Add(-time.Hour), f.now.Add(time.Hour))
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if got, err := cfg.GetCertificate(nil); err != nil || got == old {
		t.Fatal("replacement not published")
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 100 {
			if got, err := cfg.GetCertificate(nil); err != nil || got.Leaf == nil {
				t.Error("partial reload")
			}
		}
	})
	for range 4 {
		if err := s.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	f.cfg.AdvertiseURL = f.cfg.AllowedOrigins[0]
	if _, err := NewServerTLS(f.dir, f.cfg, func() time.Time { return f.now }); err == nil {
		t.Fatal("accepted certificate for another authority")
	}
}

func TestTLSRejectsSystemLeafTrust(t *testing.T) {
	// The system pool is cached process-wide. Give this test a private pool
	// that trusts both the original issuer and the replacement leaf directly.
	const child = "A2A_TEST_GATEWAY_SYSTEM_ROOTS"
	if os.Getenv(child) != "1" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(exe, "-test.run=^TestTLSRejectsSystemLeafTrust$")
		cmd.Env = append(os.Environ(), child+"=1", "GODEBUG=x509usefallbackroots=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("system trust test: %v\n%s", err, out)
		}
		return
	}
	f := newFixture(t)
	f.cfg.TLS.TrustRootsFile = ""
	now := func() time.Time { return f.now }
	leaf, key := newSelfSignedLeaf(t, f.cfg.AllowedHosts[0], f.now.Add(-time.Hour), f.now.Add(time.Hour))
	roots := x509.NewCertPool()
	roots.AddCert(f.pki.cert)
	roots.AddCert(leaf)
	x509.SetFallbackRoots(roots)
	if chains, err := leaf.Verify(x509.VerifyOptions{CurrentTime: f.now, DNSName: f.cfg.AllowedHosts[0]}); err != nil || len(chains[0]) != 1 {
		t.Fatalf("test system pool did not directly trust the leaf: %v", err)
	}
	s, err := NewServerTLS(f.dir, f.cfg, now)
	if err != nil {
		t.Fatalf("system issuer refused: %v", err)
	}
	get := s.Config().GetCertificate
	old, err := get(nil)
	if err != nil {
		t.Fatal(err)
	}
	writeKeyPair(t, filepath.Join(f.dir, f.cfg.TLS.CertFile), filepath.Join(f.dir, f.cfg.TLS.KeyFile), []*x509.Certificate{leaf}, key)
	if _, err := NewServerTLS(f.dir, f.cfg, now); err == nil {
		t.Fatal("startup trusted a leaf directly through system roots")
	}
	if err := s.Reload(); err == nil {
		t.Fatal("reload trusted a leaf directly through system roots")
	}
	if got, err := get(nil); err != nil || got != old {
		t.Fatal("failed reload replaced the trusted certificate")
	}
}

func TestTLSRejectsAliasedTrustRoots(t *testing.T) {
	f := newFixture(t)
	cert := filepath.Join(f.dir, f.cfg.TLS.CertFile)
	roots := filepath.Join(f.dir, f.cfg.TLS.TrustRootsFile)
	now := func() time.Time { return f.now }
	s, err := NewServerTLS(f.dir, f.cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	get := s.Config().GetCertificate
	old, err := get(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf := writeFixtureSelfSigned(t, f, f.now.Add(-time.Hour), f.now.Add(time.Hour))
	if err := os.Remove(roots); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(cert, roots); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(f.dir, f.cfg.TLS.KeyFile)
	if err := os.Link(key, key+".link"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{f.cfg.TLS.CertFile, cert, f.cfg.TLS.TrustRootsFile, f.cfg.TLS.KeyFile, key, key + ".link"} {
		cfg := f.cfg
		cfg.TLS.TrustRootsFile = path
		var diag *ValidationError
		// A key file would also fail PEM parsing. Require the identity check.
		if _, err := NewServerTLS(f.dir, cfg, now); !errors.As(err, &diag) || !diag.HasField("tls.trust_roots_file") || !strings.Contains(err.Error(), "stored separately") {
			t.Errorf("expected trust source diagnostic for %q, got %v", path, err)
		}
	}
	if err := s.Reload(); err == nil {
		t.Fatal("reloaded a certificate as its own trust source")
	}
	if got, err := get(nil); err != nil || got != old {
		t.Fatal("failed reload replaced the trusted certificate")
	}
	// Pinning the same bytes in an independent file is intentional.
	if err := os.Remove(roots); err != nil {
		t.Fatal(err)
	}
	writeCertFile(t, roots, leaf)
	if err := s.Reload(); err != nil {
		t.Fatalf("refused independent self-signed pin: %v", err)
	}
	if got, err := get(nil); err != nil || !got.Leaf.Equal(leaf) {
		t.Fatal("pinned replacement was not published")
	}
}

func TestTLSRejectsWorldWritableTrustRoots(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows checks the file ACL instead of Unix permission bits")
	}
	f := newFixture(t)
	path := filepath.Join(f.dir, f.cfg.TLS.TrustRootsFile)
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	var diag *ValidationError
	if err := f.validate(); !errors.As(err, &diag) || !diag.HasField("tls.trust_roots_file") {
		t.Fatalf("expected unprotected trust file diagnostic, got %v", err)
	}
}

func TestTLSVerifiedIssuerValidity(t *testing.T) {
	f := newFixture(t)
	issuer := newTestCA(t, "Short-lived issuer", f.now.Add(-time.Minute), f.now.Add(time.Hour))
	unused := newTestCA(t, "Unused issuer", f.now.Add(-time.Minute), f.now.Add(time.Minute))
	writeCertFile(t, filepath.Join(f.dir, f.cfg.TLS.TrustRootsFile), unused.cert, issuer.cert)
	writeFixtureLeaf(t, f, issuer, f.now.Add(-time.Hour), f.now.Add(24*time.Hour))
	s, err := NewServerTLS(f.dir, f.cfg, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	get := s.Config().GetCertificate
	old, err := get(nil)
	if err != nil || len(old.Certificate) != 1 {
		t.Fatalf("expected only the leaf on the wire: %v", err)
	}
	f.now = issuer.cert.NotBefore.Add(-time.Nanosecond)
	if _, err := get(nil); err == nil {
		t.Fatal("served certificate before issuer validity")
	}
	f.now = issuer.cert.NotAfter.Add(-time.Nanosecond)
	if got, err := get(nil); err != nil || got != old {
		t.Fatal("unused trust root limited the selected chain")
	}
	f.now = issuer.cert.NotAfter
	if _, err := get(nil); err == nil {
		t.Fatal("served certificate at issuer expiry")
	}
	if err := s.Reload(); err == nil {
		t.Fatal("reloaded expired issuer")
	}
	if _, err := get(nil); err == nil {
		t.Fatal("served old chain after failed reload")
	}
}

func handshakeWithRoot(t *testing.T, cfg *tls.Config, roots *x509.CertPool, serverName string) (tls.ConnectionState, error) {
	t.Helper()
	left, right := net.Pipe()
	server := tls.Server(left, cfg)
	client := tls.Client(right, &tls.Config{RootCAs: roots, ServerName: serverName, MinVersion: tls.VersionTLS12})
	deadline := time.Now().Add(3 * time.Second)
	left.SetDeadline(deadline)
	right.SetDeadline(deadline)
	done := make(chan error, 1)
	go func() { done <- server.Handshake() }()
	err := client.Handshake()
	state := client.ConnectionState()
	left.Close()
	right.Close()
	if serverErr := <-done; err == nil {
		err = serverErr
	}
	return state, err
}

func TestTLSReloadRejectsUntrustedReplacement(t *testing.T) {
	f := newFixture(t)
	s, err := NewServerTLS(f.dir, f.cfg, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	cfg := s.Config()
	old, err := cfg.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(f.pki.cert)
	if _, err := handshakeWithRoot(t, cfg, roots, f.cfg.AllowedHosts[0]); err != nil {
		t.Fatalf("initial handshake: %v", err)
	}
	other := newTestCA(t, "Unrelated Test Root", f.now.Add(-30*24*time.Hour), f.now.Add(30*24*time.Hour))
	intermediate := f.pki.intermediate(t, "Gateway Intermediate", f.now.Add(-30*24*time.Hour), f.now.Add(30*24*time.Hour))
	certPath, keyPath := filepath.Join(f.dir, f.cfg.TLS.CertFile), filepath.Join(f.dir, f.cfg.TLS.KeyFile)
	for _, tc := range []struct {
		name  string
		write func(t *testing.T)
	}{
		{"unrelated_private_root_chain", func(t *testing.T) {
			leaf, key := other.leaf(t, []string{"gw.example.test"}, f.now.Add(-time.Hour), f.now.Add(24*time.Hour))
			writeKeyPair(t, certPath, keyPath, []*x509.Certificate{leaf, other.cert}, key)
		}},
		{"unknown_issuer_leaf", func(t *testing.T) {
			leaf, key := other.leaf(t, []string{"gw.example.test"}, f.now.Add(-time.Hour), f.now.Add(24*time.Hour))
			writeKeyPair(t, certPath, keyPath, []*x509.Certificate{leaf}, key)
		}},
		{"unrelated_self_signed_leaf", func(t *testing.T) {
			writeFixtureSelfSigned(t, f, f.now.Add(-time.Hour), f.now.Add(24*time.Hour))
		}},
		{"missing_intermediate", func(t *testing.T) {
			leaf, key := intermediate.leaf(t, []string{"gw.example.test"}, f.now.Add(-time.Hour), f.now.Add(24*time.Hour))
			writeKeyPair(t, certPath, keyPath, []*x509.Certificate{leaf}, key)
		}},
		{"missing_intermediate_with_root", func(t *testing.T) {
			leaf, key := intermediate.leaf(t, []string{"gw.example.test"}, f.now.Add(-time.Hour), f.now.Add(24*time.Hour))
			writeKeyPair(t, certPath, keyPath, []*x509.Certificate{leaf, f.pki.cert}, key)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.write(t)
			if err := s.Reload(); err == nil {
				t.Fatal("accepted untrusted replacement material")
			}
			if got, err := cfg.GetCertificate(nil); err != nil || got != old {
				t.Fatal("failed reload lost the usable old chain")
			}
			if _, err := handshakeWithRoot(t, cfg, roots, f.cfg.AllowedHosts[0]); err != nil {
				t.Fatalf("old chain is no longer usable: %v", err)
			}
		})
	}

	// Rotation under the configured issuer remains possible without changing
	// trust configuration, and the replacement is actually served.
	writeFixtureLeaf(t, f, f.pki, f.now.Add(-time.Minute), f.now.Add(2*time.Hour))
	if err := s.Reload(); err != nil {
		t.Fatalf("trusted rotation refused: %v", err)
	}
	rotated, err := cfg.GetCertificate(nil)
	if err != nil || rotated == old || rotated.Leaf.SerialNumber.Cmp(old.Leaf.SerialNumber) == 0 {
		t.Fatal("trusted rotation was not published")
	}
	if _, err := handshakeWithRoot(t, cfg, roots, f.cfg.AllowedHosts[0]); err != nil {
		t.Fatalf("rotated chain handshake: %v", err)
	}
}

func TestServerTLSStartupRejectsUntrustedChain(t *testing.T) {
	for _, tc := range []struct {
		name  string
		write func(t *testing.T, f *fixture)
	}{
		{"unknown_issuer", func(t *testing.T, f *fixture) {
			other := newTestCA(t, "Other Test Root", f.now.Add(-30*24*time.Hour), f.now.Add(30*24*time.Hour))
			writeFixtureLeaf(t, f, other, f.now.Add(-time.Hour), f.now.Add(24*time.Hour), other.cert)
		}},
		{"missing_intermediate", func(t *testing.T, f *fixture) {
			intermediate := f.pki.intermediate(t, "Gateway Intermediate", f.now.Add(-30*24*time.Hour), f.now.Add(30*24*time.Hour))
			writeFixtureLeaf(t, f, intermediate, f.now.Add(-time.Hour), f.now.Add(24*time.Hour))
		}},
		{"untrusted_self_signed_leaf", func(t *testing.T, f *fixture) {
			writeFixtureSelfSigned(t, f, f.now.Add(-time.Hour), f.now.Add(24*time.Hour))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.write(t, f)
			if _, err := NewServerTLS(f.dir, f.cfg, func() time.Time { return f.now }); err == nil {
				t.Fatal("startup accepted untrusted certificate material")
			}
		})
	}
}

func proxyFixture(t *testing.T) (*fixture, netip.Addr, netip.Addr) {
	f := newFixture(t)
	proxy := netip.IPv6Loopback()
	client := proxy.Next()
	f.cfg.TLS = config.PublicGatewayTLSConfig{Mode: "reverse_proxy"}
	f.cfg.Proxy = config.PublicGatewayProxyConfig{TrustedCIDRs: []string{netip.PrefixFrom(proxy, proxy.BitLen()).String()}, TrustForwardedFor: true, RequireHTTPSForwardedProto: true}
	return f, proxy, client
}

func TestForwardingPolicy(t *testing.T) {
	f, proxy, client := proxyFixture(t)
	policy, err := NewTransportPolicy(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	standard := `for="[` + client.String() + `]";proto=https;host="` + f.cfg.AllowedHosts[0] + `"`
	for _, tc := range []struct {
		name   string
		fields map[string]string
		accept bool
	}{
		{"standard", map[string]string{"Forwarded": standard}, true},
		{"trusted suffix", map[string]string{"Forwarded": standard + `, for="[` + proxy.String() + `]";proto=https`}, true},
		{"rightmost untrusted", map[string]string{"X-Forwarded-For": client.Next().String() + ", " + client.String() + ", " + proxy.String(), "X-Forwarded-Proto": "https", "X-Forwarded-Host": f.cfg.AllowedHosts[0]}, true},
		{"no assertion", nil, false},
		{"missing proto", map[string]string{"X-Forwarded-For": client.String()}, false},
		{"downgrade", map[string]string{"Forwarded": strings.Replace(standard, "https", "http", 1)}, false},
		{"bad authority", map[string]string{"Forwarded": standard + "x"}, false},
		{"two families", map[string]string{"Forwarded": standard, "X-Forwarded-For": client.String()}, false},
		{"two schemes", map[string]string{"Forwarded": standard + ";proto=https"}, false},
		{"ambiguous scheme", map[string]string{"X-Forwarded-For": client.String(), "X-Forwarded-Proto": "https,http"}, false},
		{"empty hop", map[string]string{"Forwarded": standard + ","}, false},
		{"unknown", map[string]string{"Forwarded": "for=unknown;proto=https"}, false},
		{"source port", map[string]string{"X-Forwarded-For": netip.AddrPortFrom(client, 1).String(), "X-Forwarded-Proto": "https"}, false},
		{"no boundary", map[string]string{"X-Forwarded-For": proxy.String(), "X-Forwarded-Proto": "https"}, false},
		{"identity", map[string]string{"Forwarded": standard, "X-Forwarded-User": "invalid"}, false},
		{"admin", map[string]string{"Forwarded": standard, "X-Forwarded-Admin": "true"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := f.request("")
			r.TLS = nil
			for name, value := range tc.fields {
				r.Header.Set(name, value)
			}
			source, err := policy.Check(r)
			if (err == nil) != tc.accept || tc.accept && source != client {
				t.Fatalf("policy result: %v", err)
			}
			r.RemoteAddr = netip.AddrPortFrom(client, 1).String()
			if _, err := policy.Check(r); err == nil {
				t.Fatal("admitted direct backend connection")
			}
		})
	}
	f.cfg.Proxy.TrustForwardedFor = false
	policy, err = NewTransportPolicy(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := f.request("")
	r.Header.Set("Forwarded", standard)
	if source, err := policy.Check(r); err != nil || source != proxy {
		t.Fatal("attribution opt-out ignored")
	}
	r = f.request("")
	r.Header.Set("Forwarded", `for="`+client.String()+`"`)
	if _, err := policy.Check(r); err == nil {
		t.Fatal("attribution opt-out admitted missing HTTPS assertion")
	}
	r = f.request("")
	r.Header.Set("Forwarded", "proto=https")
	if source, err := policy.Check(r); err != nil || source != proxy {
		t.Fatalf("trusted HTTPS assertion without attribution refused: %v", err)
	}
	r = f.request("")
	r.Header.Set("X-Forwarded-Proto", "http")
	if _, err := policy.Check(r); err == nil {
		t.Fatal("admitted plaintext proxy assertion")
	}
	r = f.request("")
	r.Header.Set("Forwarded", standard)
	r.Header.Add("Forwarded", standard)
	if _, err := policy.Check(r); err == nil {
		t.Fatal("accepted duplicate proxy header")
	}
	f.cfg.Listen = netip.AddrPortFrom(client, 1).String()
	if _, err := NewTransportPolicy(f.cfg); err == nil {
		t.Fatal("accepted nonprivate backend")
	}
}

func TestReverseProxyRejectsZeroForwardingFlags(t *testing.T) {
	f := newFixture(t)
	f.cfg.TLS = config.PublicGatewayTLSConfig{Mode: "reverse_proxy"}
	f.cfg.Proxy = config.PublicGatewayProxyConfig{TrustedCIDRs: []string{"127.0.0.1/32"}}
	var verr *ValidationError
	if err := f.validate(); !errors.As(err, &verr) || !verr.HasField("proxy.require_https_forwarded_proto") {
		t.Fatalf("zero-value forwarding flags: %v", err)
	}
	if _, err := NewTransportPolicy(f.cfg); err == nil {
		t.Fatal("transport policy accepted reverse proxy without an HTTPS assertion requirement")
	}

	// Direct TLS mode keeps working with the same zero-value proxy block.
	direct := newFixture(t)
	policy, err := NewTransportPolicy(direct.cfg)
	if err != nil {
		t.Fatalf("direct TLS refused with zero-value proxy flags: %v", err)
	}
	r := direct.request("")
	if _, err := policy.Check(r); err != nil {
		t.Fatalf("direct TLS request refused: %v", err)
	}
	r.TLS = nil
	if _, err := policy.Check(r); err == nil {
		t.Fatal("direct TLS admitted a plaintext request")
	}
}

func TestTransportBeforeAuthentication(t *testing.T) {
	f := newAuthFixture(t)
	a := f.auth()
	for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-User", "X-A2A-Caller", "X-Real-IP", "X-Remote-User", "X-Authenticated-User", "Origin", "Host", "plaintext", "weak TLS"} {
		r := f.signed(1, f.now, "a")
		switch name {
		case "Host":
			r.Host += "x"
		case "plaintext":
			r.TLS = nil
		case "weak TLS":
			r.TLS.Version = tls.VersionTLS11
		default:
			r.Header.Set(name, "invalid")
		}
		data := bytes.NewBufferString("a")
		r.Body = io.NopCloser(data)
		if _, err := a.Authenticate(r); !errors.Is(err, ErrTransport) || data.Len() != 1 {
			t.Fatalf("transport bypass via %s", name)
		}
	}
	r := f.signed(1, f.now, "a")
	r.Header.Set("Origin", f.cfg.AllowedOrigins[0])
	if _, err := a.Authenticate(r); err != nil {
		t.Fatal(err)
	}
}

func TestProxyStillRequiresSignature(t *testing.T) {
	f := newAuthFixture(t)
	proxy, _, client := proxyFixture(t)
	f.cfg.Proxy = proxy.cfg.Proxy
	f.cfg.TLS = proxy.cfg.TLS
	a := f.auth()
	for _, signed := range []bool{false, true} {
		var r *http.Request
		if signed {
			r = f.signed(1, f.now, "a")
		} else {
			r = f.request("a")
		}
		r.TLS = nil
		r.Header.Set("X-Forwarded-For", client.String())
		r.Header.Set("X-Forwarded-Proto", "https")
		got, err := a.Authenticate(r)
		if (err == nil) != signed || signed && got.ClientIP != client {
			t.Fatalf("signed %v: %v", signed, err)
		}
	}
}

func TestProxyWithoutAttributionStillRequiresHTTPS(t *testing.T) {
	f := newAuthFixture(t)
	proxyF, proxy, client := proxyFixture(t)
	f.cfg.Proxy = proxyF.cfg.Proxy
	f.cfg.Proxy.TrustForwardedFor = false
	f.cfg.TLS = proxyF.cfg.TLS
	a := f.auth()
	r := f.signed(1, f.now, "a")
	r.TLS = nil
	if _, err := a.Authenticate(r); !errors.Is(err, ErrTransport) {
		t.Fatalf("admitted signed plaintext request without HTTPS assertion: %v", err)
	}
	r = f.signed(2, f.now, "a")
	r.TLS = nil
	r.Header.Set("X-Forwarded-Proto", "https")
	got, err := a.Authenticate(r)
	if err != nil || got.ClientIP != proxy {
		t.Fatalf("trusted proxy HTTPS assertion refused without attribution: %v", err)
	}
	// A client boundary in a forwarding chain is not attributed when
	// trust_forwarded_for is disabled, but the immediate proxy remains the
	// authenticated source.
	if got.ClientIP == client {
		t.Fatal("untrusted forwarded client was used despite attribution opt-out")
	}
}
