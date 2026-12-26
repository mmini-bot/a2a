package publicgateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/identity"
)

type fixture struct {
	t        *testing.T
	dir      string
	now      time.Time
	assigned map[string]bool
	cfg      config.PublicGatewayConfig
	pki      *testCA
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()
	for _, d := range []string{"gateway", "gateway/tls", "state/gateway/replay", "log"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := identity.CreateAgentKey(dir, "local-node", "gateway"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "gateway", "callers.json"), []byte(`{"schema_version":1,"revision":1,"callers":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ca := newTestCA(t, "Gateway Test Root", now.Add(-365*24*time.Hour), now.Add(365*24*time.Hour))
	writeCertFile(t, filepath.Join(dir, "gateway", "tls", "trust-roots.pem"), ca.cert)
	leaf, leafKey := ca.leaf(t, []string{"gw.example.test"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	writeKeyPair(t, filepath.Join(dir, "gateway", "tls", "server.crt"), filepath.Join(dir, "gateway", "tls", "server.key"), []*x509.Certificate{leaf}, leafKey)
	f := &fixture{
		t: t, dir: dir, now: now, pki: ca,
		assigned: map[string]bool{"gateway": true},
	}
	f.cfg = config.PublicGatewayConfig{
		SchemaVersion:  config.PublicGatewaySchemaVersion,
		Enabled:        true,
		GatewayID:      "gateway-a",
		Listen:         "127.0.0.1:8787",
		AdvertiseURL:   "https://gw.example.test/",
		AllowedHosts:   []string{"gw.example.test"},
		AllowedOrigins: []string{"https://app.example.test"},
		GatewayAgent:   "gateway",
		Auth: config.PublicGatewayAuthConfig{
			Mode:                  "signed_request",
			CallerRegistryFile:    "gateway/callers.json",
			MaxClockSkewSeconds:   60,
			NonceRetentionSeconds: 300,
			ReplayStoreDir:        "state/gateway/replay",
		},
		TLS: config.PublicGatewayTLSConfig{
			Mode:           "gateway",
			CertFile:       "gateway/tls/server.crt",
			KeyFile:        "gateway/tls/server.key",
			TrustRootsFile: "gateway/tls/trust-roots.pem",
			MinVersion:     "1.2",
		},
		Proxy: config.PublicGatewayProxyConfig{},
		Revocation: config.PublicGatewayRevocation{
			ReloadIntervalSeconds: 5,
			MaxStalenessSeconds:   30,
		},
		Card:   config.PublicGatewayCardConfig{Enabled: false, Name: "Gateway"},
		Limits: config.DefaultPublicGatewayLimits(),
		Audit: config.PublicGatewayAuditConfig{
			Enabled:                 true,
			EventStream:             "gateway",
			FailClosedOnUnavailable: true,
		},
	}
	return f
}

func (f *fixture) deps() Deps {
	return Deps{
		DataDir: f.dir,
		Now:     f.now,
		RosterAgent: func(agent string) bool {
			return f.assigned[agent]
		},
	}
}

func (f *fixture) validate() error {
	return Validate(&f.cfg, f.deps())
}

type testCA struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
}

func testSerial(t *testing.T) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	return n.Add(n, big.NewInt(1))
}

func newTestCA(t *testing.T, commonName string, notBefore, notAfter time.Time) *testCA {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          testSerial(t),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: priv}
}

func (ca *testCA) intermediate(t *testing.T, commonName string, notBefore, notAfter time.Time) *testCA {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          testSerial(t),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: priv}
}

func (ca *testCA) leaf(t *testing.T, dnsNames []string, notBefore, notAfter time.Time) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          testSerial(t),
		Subject:               pkix.Name{CommonName: dnsNames[0]},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, priv
}

func newSelfSignedLeaf(t *testing.T, dnsName string, notBefore, notAfter time.Time) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          testSerial(t),
		Subject:               pkix.Name{CommonName: dnsName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, priv
}

func writeCertFile(t *testing.T, path string, certs ...*x509.Certificate) {
	t.Helper()
	var data []byte
	for _, cert := range certs {
		data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeKeyFile(t *testing.T, path string, key ed25519.PrivateKey) {
	t.Helper()
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeKeyPair(t *testing.T, certPath, keyPath string, certs []*x509.Certificate, key ed25519.PrivateKey) {
	t.Helper()
	writeCertFile(t, certPath, certs...)
	writeKeyFile(t, keyPath, key)
}

func writeFixtureLeaf(t *testing.T, f *fixture, ca *testCA, notBefore, notAfter time.Time, chain ...*x509.Certificate) {
	t.Helper()
	leaf, key := ca.leaf(t, []string{"gw.example.test"}, notBefore, notAfter)
	certs := append([]*x509.Certificate{leaf}, chain...)
	writeKeyPair(t, filepath.Join(f.dir, f.cfg.TLS.CertFile), filepath.Join(f.dir, f.cfg.TLS.KeyFile), certs, key)
}

func writeFixtureSelfSigned(t *testing.T, f *fixture, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	leaf, key := newSelfSignedLeaf(t, "gw.example.test", notBefore, notAfter)
	writeKeyPair(t, filepath.Join(f.dir, f.cfg.TLS.CertFile), filepath.Join(f.dir, f.cfg.TLS.KeyFile), []*x509.Certificate{leaf}, key)
	return leaf
}

func TestValidateDefaultsAndValidVariants(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, f *fixture)
	}{
		{"base_gateway_tls", func(t *testing.T, f *fixture) {}},
		{"empty_origins", func(t *testing.T, f *fixture) { f.cfg.AllowedOrigins = nil }},
		{"card_enabled", func(t *testing.T, f *fixture) {
			f.cfg.Card = config.PublicGatewayCardConfig{Enabled: true, Name: "Public Gateway"}
		}},
		{"card_disabled_stale_name", func(t *testing.T, f *fixture) {
			f.cfg.Card = config.PublicGatewayCardConfig{Enabled: false, Name: "bad\nname"}
		}},
		{"custom_limits_within_maxima", func(t *testing.T, f *fixture) {
			f.cfg.Limits = config.PublicGatewayLimitsConfig{
				MaxHeaderBytes: 8192, MaxBodyBytes: 524288, MaxTextBytes: 4096, MaxResponseBytes: 8192,
				MaxParts: 4, MaxContextIDBytes: 32,
				ReadHeaderTimeoutSeconds: 3, ReadBodyTimeoutSeconds: 5, HandlerTimeoutSeconds: 10,
				WriteTimeoutSeconds: 10, IdleTimeoutSeconds: 20,
				MaxConnections: 8, MaxInflightGlobal: 4, MaxInflightPerCaller: 1,
				RatePerCallerPerMinute: 10, BurstPerCaller: 2,
				RateUnauthenticatedPerSourcePerMin: 5, BurstUnauthenticatedPerSource: 1,
				MaxPendingPerCaller: 5, GatewayQueueSharePercent: 5,
				MaxDeadlineSeconds: 600, DefaultDeadlineSeconds: 60,
			}
			f.cfg.Auth.NonceRetentionSeconds = 2*60 + 10
		}},
		{"all_limits_at_hard_maxima", func(t *testing.T, f *fixture) {
			f.cfg.Limits = config.PublicGatewayLimitsConfig{
				MaxHeaderBytes: MaxHeaderBytes, MaxBodyBytes: MaxBodyBytes, MaxTextBytes: MaxTextBytes,
				MaxResponseBytes: MaxResponseBytes, MaxParts: MaxParts, MaxContextIDBytes: MaxContextIDBytes,
				ReadHeaderTimeoutSeconds: MaxTimeoutSeconds, ReadBodyTimeoutSeconds: MaxTimeoutSeconds,
				HandlerTimeoutSeconds: MaxTimeoutSeconds, WriteTimeoutSeconds: MaxTimeoutSeconds,
				IdleTimeoutSeconds: MaxTimeoutSeconds,
				MaxConnections:     MaxConnections, MaxInflightGlobal: MaxInflightGlobal,
				MaxInflightPerCaller:   MaxInflightPerCaller,
				RatePerCallerPerMinute: MaxRatePerMinute, BurstPerCaller: MaxBurst,
				RateUnauthenticatedPerSourcePerMin: MaxRatePerMinute, BurstUnauthenticatedPerSource: MaxBurst,
				MaxPendingPerCaller: MaxPendingPerCaller, GatewayQueueSharePercent: MaxQueueSharePercent,
				MaxDeadlineSeconds: MaxDeadlineSeconds, DefaultDeadlineSeconds: MaxDeadlineSeconds,
			}
			f.cfg.Auth.NonceRetentionSeconds = 2*60 + MaxTimeoutSeconds
		}},
		{"reverse_proxy_loopback", func(t *testing.T, f *fixture) {
			f.cfg.TLS = config.PublicGatewayTLSConfig{Mode: "reverse_proxy"}
			f.cfg.Proxy.TrustedCIDRs = []string{"127.0.0.1/32", "10.0.0.0/8"}
			f.cfg.Proxy.RequireHTTPSForwardedProto = true
		}},
		{"reverse_proxy_private", func(t *testing.T, f *fixture) {
			f.cfg.Listen = "10.1.2.3:8787"
			f.cfg.TLS = config.PublicGatewayTLSConfig{Mode: "reverse_proxy"}
			f.cfg.Proxy.TrustedCIDRs = []string{"10.0.0.0/8"}
			f.cfg.Proxy.RequireHTTPSForwardedProto = true
		}},
		{"reverse_proxy_localhost", func(t *testing.T, f *fixture) {
			f.cfg.Listen = "localhost:8787"
			f.cfg.TLS = config.PublicGatewayTLSConfig{Mode: "reverse_proxy"}
			f.cfg.Proxy.TrustedCIDRs = []string{"127.0.0.1/32"}
			f.cfg.Proxy.RequireHTTPSForwardedProto = true
			f.cfg.Proxy.TrustForwardedFor = false
		}},
		{"gateway_tls_with_trusted_proxy", func(t *testing.T, f *fixture) {
			f.cfg.Proxy.TrustedCIDRs = []string{"192.168.1.0/24"}
			f.cfg.Proxy.TrustForwardedFor = true
		}},
		{"nonce_exact_minimum", func(t *testing.T, f *fixture) {
			f.cfg.Limits.HandlerTimeoutSeconds = 15
			f.cfg.Auth.MaxClockSkewSeconds = 10
			f.cfg.Auth.NonceRetentionSeconds = 2*10 + 15
		}},
		{"revocation_bounds", func(t *testing.T, f *fixture) {
			f.cfg.Revocation = config.PublicGatewayRevocation{ReloadIntervalSeconds: 1, MaxStalenessSeconds: 1}
		}},
		{"public_bind_with_gateway_tls", func(t *testing.T, f *fixture) {
			f.cfg.Listen = "0.0.0.0:8787"
		}},
		{"tls_min_version_empty_defaults", func(t *testing.T, f *fixture) {
			f.cfg.TLS.MinVersion = ""
		}},
		{"tls_chain_with_intermediate", func(t *testing.T, f *fixture) {
			intermediate := f.pki.intermediate(t, "Gateway Intermediate", f.now.Add(-30*24*time.Hour), f.now.Add(30*24*time.Hour))
			writeFixtureLeaf(t, f, intermediate, f.now.Add(-time.Hour), f.now.Add(24*time.Hour), intermediate.cert)
		}},
		{"tls_explicit_self_signed_pin", func(t *testing.T, f *fixture) {
			leaf := writeFixtureSelfSigned(t, f, f.now.Add(-time.Hour), f.now.Add(24*time.Hour))
			writeCertFile(t, filepath.Join(f.dir, f.cfg.TLS.TrustRootsFile), leaf)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.mutate(t, f)
			if err := f.validate(); err != nil {
				t.Fatalf("valid configuration refused: %v", err)
			}
		})
	}
}

func TestValidateDisabledConfigDoesNothing(t *testing.T) {
	f := newFixture(t)
	f.cfg.Enabled = false
	f.cfg.SchemaVersion = 99
	f.cfg.GatewayID = "bad id!"
	f.cfg.Listen = "not-a-listen"
	f.cfg.AllowedHosts = []string{"*"}
	f.cfg.Auth.Mode = "bearer"
	f.cfg.Auth.CallerRegistryFile = "../outside"
	f.cfg.TLS.Mode = "none"
	f.cfg.Audit.Enabled = false
	if err := f.validate(); err != nil {
		t.Fatalf("disabled configuration was not ignored: %v", err)
	}
	if err := Validate(nil, f.deps()); err != nil {
		t.Fatalf("nil configuration was not ignored: %v", err)
	}
}

func TestValidateInvalidConfigMatrix(t *testing.T) {
	cases := []struct {
		name      string
		mutate    func(t *testing.T, f *fixture)
		wantField string
		wantCode  string
	}{
		{"schema_version_zero", func(_ *testing.T, f *fixture) { f.cfg.SchemaVersion = 0 }, "schema_version", ""},
		{"schema_version_two", func(_ *testing.T, f *fixture) { f.cfg.SchemaVersion = 2 }, "schema_version", ""},
		{"gateway_id_empty", func(_ *testing.T, f *fixture) { f.cfg.GatewayID = "" }, "gateway_id", ""},
		{"gateway_id_bad_chars", func(_ *testing.T, f *fixture) { f.cfg.GatewayID = "Bad!" }, "gateway_id", ""},
		{"gateway_id_leading_punct", func(_ *testing.T, f *fixture) { f.cfg.GatewayID = "-bad" }, "gateway_id", ""},
		{"gateway_id_too_long", func(_ *testing.T, f *fixture) { f.cfg.GatewayID = strings.Repeat("a", 65) }, "gateway_id", ""},

		{"listen_empty", func(_ *testing.T, f *fixture) { f.cfg.Listen = "" }, "listen", ""},
		{"listen_no_port", func(_ *testing.T, f *fixture) { f.cfg.Listen = "127.0.0.1" }, "listen", ""},
		{"listen_port_zero", func(_ *testing.T, f *fixture) { f.cfg.Listen = "127.0.0.1:0" }, "listen", ""},
		{"listen_empty_host", func(_ *testing.T, f *fixture) { f.cfg.Listen = ":8787" }, "listen", ""},
		{"listen_wildcard_host", func(_ *testing.T, f *fixture) { f.cfg.Listen = "*:8787" }, "listen", ""},
		{"listen_port_out_of_range", func(_ *testing.T, f *fixture) { f.cfg.Listen = "127.0.0.1:99999" }, "listen", ""},
		{"listen_port_not_numeric", func(_ *testing.T, f *fixture) { f.cfg.Listen = "127.0.0.1:http" }, "listen", ""},
		{"listen_port_leading_zero", func(_ *testing.T, f *fixture) { f.cfg.Listen = "127.0.0.1:08787" }, "listen", ""},

		{"advertise_http", func(_ *testing.T, f *fixture) { f.cfg.AdvertiseURL = "http://gw.example.test/" }, "advertise_url", ""},
		{"advertise_relative", func(_ *testing.T, f *fixture) { f.cfg.AdvertiseURL = "gw.example.test/" }, "advertise_url", ""},
		{"advertise_credentials", func(_ *testing.T, f *fixture) { f.cfg.AdvertiseURL = "https://user:pass@gw.example.test/" }, "advertise_url", ""},
		{"advertise_query", func(_ *testing.T, f *fixture) { f.cfg.AdvertiseURL = "https://gw.example.test/?x=1" }, "advertise_url", ""},
		{"advertise_fragment", func(_ *testing.T, f *fixture) { f.cfg.AdvertiseURL = "https://gw.example.test/#frag" }, "advertise_url", ""},
		{"advertise_host_mismatch", func(_ *testing.T, f *fixture) { f.cfg.AdvertiseURL = "https://other.example.test/" }, "advertise_url", ""},
		{"advertise_host_uppercase", func(_ *testing.T, f *fixture) { f.cfg.AdvertiseURL = "https://GW.example.test/" }, "advertise_url", ""},
		{"advertise_port_not_in_hosts", func(_ *testing.T, f *fixture) { f.cfg.AdvertiseURL = "https://gw.example.test:443/" }, "advertise_url", ""},

		{"allowed_hosts_empty", func(_ *testing.T, f *fixture) { f.cfg.AllowedHosts = nil }, "allowed_hosts", ""},
		{"allowed_hosts_empty_entry", func(_ *testing.T, f *fixture) { f.cfg.AllowedHosts = []string{""} }, "allowed_hosts[0]", ""},
		{"allowed_hosts_wildcard", func(_ *testing.T, f *fixture) { f.cfg.AllowedHosts = []string{"*.example.test"} }, "allowed_hosts[0]", ""},
		{"allowed_hosts_path", func(_ *testing.T, f *fixture) { f.cfg.AllowedHosts = []string{"gw.example.test/path"} }, "allowed_hosts[0]", ""},
		{"allowed_hosts_userinfo", func(_ *testing.T, f *fixture) { f.cfg.AllowedHosts = []string{"user@gw.example.test"} }, "allowed_hosts[0]", ""},
		{"allowed_hosts_uppercase", func(_ *testing.T, f *fixture) { f.cfg.AllowedHosts = []string{"GW.example.test"} }, "allowed_hosts[0]", ""},
		{"allowed_hosts_bad_port", func(_ *testing.T, f *fixture) { f.cfg.AllowedHosts = []string{"gw.example.test:abc"} }, "allowed_hosts[0]", ""},

		{"allowed_origins_wildcard", func(_ *testing.T, f *fixture) { f.cfg.AllowedOrigins = []string{"*"} }, "allowed_origins[0]", ""},
		{"allowed_origins_null", func(_ *testing.T, f *fixture) { f.cfg.AllowedOrigins = []string{"null"} }, "allowed_origins[0]", ""},
		{"allowed_origins_userinfo", func(_ *testing.T, f *fixture) { f.cfg.AllowedOrigins = []string{"https://user@app.example.test"} }, "allowed_origins[0]", ""},
		{"allowed_origins_path", func(_ *testing.T, f *fixture) { f.cfg.AllowedOrigins = []string{"https://app.example.test/path"} }, "allowed_origins[0]", ""},
		{"allowed_origins_no_scheme", func(_ *testing.T, f *fixture) { f.cfg.AllowedOrigins = []string{"app.example.test"} }, "allowed_origins[0]", ""},
		{"allowed_origins_uppercase", func(_ *testing.T, f *fixture) { f.cfg.AllowedOrigins = []string{"https://App.example.test"} }, "allowed_origins[0]", ""},
		{"allowed_origins_prefix_wildcard", func(_ *testing.T, f *fixture) { f.cfg.AllowedOrigins = []string{"https://*.app.example.test"} }, "allowed_origins[0]", ""},

		{"gateway_agent_empty", func(_ *testing.T, f *fixture) { f.cfg.GatewayAgent = "" }, "gateway_agent", ""},
		{"gateway_agent_operator", func(_ *testing.T, f *fixture) { f.cfg.GatewayAgent = "operator" }, "gateway_agent", ""},
		{"gateway_agent_bad_name", func(_ *testing.T, f *fixture) { f.cfg.GatewayAgent = "Bad Agent" }, "gateway_agent", ""},
		{"gateway_agent_not_assigned", func(t *testing.T, f *fixture) {
			if _, err := identity.CreateAgentKey(f.dir, "local-node", "gateway2"); err != nil {
				t.Fatal(err)
			}
			f.assigned["gateway2"] = false
			f.cfg.GatewayAgent = "gateway2"
		}, "gateway_agent", "gateway_agent_not_in_roster"},
		{"gateway_agent_no_key", func(_ *testing.T, f *fixture) {
			f.assigned["gateway3"] = true
			f.cfg.GatewayAgent = "gateway3"
		}, "gateway_agent", "gateway_agent_key_missing"},

		{"auth_mode_empty", func(_ *testing.T, f *fixture) { f.cfg.Auth.Mode = "" }, "auth.mode", ""},
		{"auth_mode_bearer", func(_ *testing.T, f *fixture) { f.cfg.Auth.Mode = "bearer" }, "auth.mode", ""},
		{"auth_mode_case_variant", func(_ *testing.T, f *fixture) { f.cfg.Auth.Mode = "Signed_Request" }, "auth.mode", ""},
		{"caller_registry_empty", func(_ *testing.T, f *fixture) { f.cfg.Auth.CallerRegistryFile = "" }, "auth.caller_registry_file", ""},
		{"caller_registry_missing", func(_ *testing.T, f *fixture) { f.cfg.Auth.CallerRegistryFile = "gateway/missing.json" }, "auth.caller_registry_file", ""},
		{"caller_registry_outside_root", func(t *testing.T, f *fixture) {
			outside := t.TempDir()
			p := filepath.Join(outside, "callers.json")
			if err := os.WriteFile(p, []byte(`{"schema_version":1,"revision":1,"callers":[]}`), 0o600); err != nil {
				t.Fatal(err)
			}
			f.cfg.Auth.CallerRegistryFile = p
		}, "auth.caller_registry_file", ""},
		{"caller_registry_traversal", func(_ *testing.T, f *fixture) { f.cfg.Auth.CallerRegistryFile = "../callers.json" }, "auth.caller_registry_file", ""},
		{"caller_registry_symlink_escape", func(t *testing.T, f *fixture) {
			outside := t.TempDir()
			target := filepath.Join(outside, "callers.json")
			if err := os.WriteFile(target, []byte(`{"schema_version":1,"revision":1,"callers":[]}`), 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(f.dir, "gateway", "callers-link.json")
			if err := os.Symlink(target, link); err != nil {
				t.Skipf("symlink unavailable: %v", err)
			}
			f.cfg.Auth.CallerRegistryFile = "gateway/callers-link.json"
		}, "auth.caller_registry_file", ""},
		{"caller_registry_mode_0644", func(t *testing.T, f *fixture) {
			if err := os.Chmod(filepath.Join(f.dir, "gateway", "callers.json"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, "auth.caller_registry_file", ""},
		{"caller_registry_directory", func(_ *testing.T, f *fixture) { f.cfg.Auth.CallerRegistryFile = "gateway" }, "auth.caller_registry_file", ""},

		{"max_clock_skew_zero", func(_ *testing.T, f *fixture) { f.cfg.Auth.MaxClockSkewSeconds = 0 }, "auth.max_clock_skew_seconds", ""},
		{"max_clock_skew_negative", func(_ *testing.T, f *fixture) { f.cfg.Auth.MaxClockSkewSeconds = -1 }, "auth.max_clock_skew_seconds", ""},
		{"max_clock_skew_above_60", func(_ *testing.T, f *fixture) { f.cfg.Auth.MaxClockSkewSeconds = 61 }, "auth.max_clock_skew_seconds", ""},
		{"nonce_retention_zero", func(_ *testing.T, f *fixture) { f.cfg.Auth.NonceRetentionSeconds = 0 }, "auth.nonce_retention_seconds", ""},
		{"nonce_retention_negative", func(_ *testing.T, f *fixture) { f.cfg.Auth.NonceRetentionSeconds = -5 }, "auth.nonce_retention_seconds", ""},
		{"nonce_retention_too_short", func(_ *testing.T, f *fixture) {
			f.cfg.Limits.HandlerTimeoutSeconds = 15
			f.cfg.Auth.MaxClockSkewSeconds = 60
			f.cfg.Auth.NonceRetentionSeconds = 134
		}, "auth.nonce_retention_seconds", "nonce_retention_too_short"},
		{"replay_store_dir_empty", func(_ *testing.T, f *fixture) { f.cfg.Auth.ReplayStoreDir = "" }, "auth.replay_store_dir", ""},
		{"replay_store_dir_outside", func(t *testing.T, f *fixture) { f.cfg.Auth.ReplayStoreDir = t.TempDir() }, "auth.replay_store_dir", ""},
		{"replay_store_dir_traversal", func(_ *testing.T, f *fixture) { f.cfg.Auth.ReplayStoreDir = "../replay" }, "auth.replay_store_dir", ""},
		{"replay_store_dir_same_as_registry", func(_ *testing.T, f *fixture) { f.cfg.Auth.ReplayStoreDir = "gateway/callers.json" }, "auth.replay_store_dir", ""},
		{"replay_store_dir_is_file", func(t *testing.T, f *fixture) {
			p := filepath.Join(f.dir, "state", "gateway", "not-a-dir")
			if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			f.cfg.Auth.ReplayStoreDir = "state/gateway/not-a-dir"
		}, "auth.replay_store_dir", ""},
		{"replay_store_dir_symlink_escape", func(t *testing.T, f *fixture) {
			outside := t.TempDir()
			link := filepath.Join(f.dir, "state", "gateway", "replay-link")
			if err := os.Symlink(outside, link); err != nil {
				t.Skipf("symlink unavailable: %v", err)
			}
			f.cfg.Auth.ReplayStoreDir = "state/gateway/replay-link"
		}, "auth.replay_store_dir", ""},

		{"tls_mode_empty", func(_ *testing.T, f *fixture) { f.cfg.TLS.Mode = "" }, "tls.mode", ""},
		{"tls_mode_unknown", func(_ *testing.T, f *fixture) { f.cfg.TLS.Mode = "plain" }, "tls.mode", ""},
		{"tls_min_version_11", func(_ *testing.T, f *fixture) { f.cfg.TLS.MinVersion = "1.1" }, "tls.min_version", ""},
		{"tls_cert_missing", func(_ *testing.T, f *fixture) { f.cfg.TLS.CertFile = "gateway/tls/missing.crt" }, "tls.cert_file", ""},
		{"tls_key_missing", func(_ *testing.T, f *fixture) { f.cfg.TLS.KeyFile = "gateway/tls/missing.key" }, "tls.key_file", ""},
		{"tls_key_mode_0644", func(t *testing.T, f *fixture) {
			if err := os.Chmod(filepath.Join(f.dir, "gateway", "tls", "server.key"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, "tls.key_file", ""},
		{"tls_cert_key_mismatch", func(t *testing.T, f *fixture) {
			other := newTestCA(t, "Other Test Root", f.now.Add(-time.Hour), f.now.Add(24*time.Hour))
			_, key := other.leaf(t, []string{"gw.example.test"}, f.now.Add(-time.Hour), f.now.Add(24*time.Hour))
			writeKeyFile(t, filepath.Join(f.dir, "gateway", "tls", "server.key"), key)
		}, "tls.cert_file", "tls_material_invalid"},
		{"tls_cert_expired", func(t *testing.T, f *fixture) {
			writeFixtureLeaf(t, f, f.pki, f.now.Add(-48*time.Hour), f.now.Add(-24*time.Hour))
		}, "tls.cert_file", "tls_cert_expired"},
		{"tls_cert_not_yet_valid", func(t *testing.T, f *fixture) {
			writeFixtureLeaf(t, f, f.pki, f.now.Add(24*time.Hour), f.now.Add(48*time.Hour))
		}, "tls.cert_file", "tls_cert_not_yet_valid"},
		{"tls_trust_roots_missing", func(_ *testing.T, f *fixture) {
			f.cfg.TLS.TrustRootsFile = "gateway/tls/missing-roots.pem"
		}, "tls.trust_roots_file", "invalid_tls_trust_roots_file"},
		{"tls_trust_roots_invalid", func(t *testing.T, f *fixture) {
			if err := os.WriteFile(filepath.Join(f.dir, "gateway", "tls", "bad-roots.pem"), []byte("not a certificate"), 0o600); err != nil {
				t.Fatal(err)
			}
			f.cfg.TLS.TrustRootsFile = "gateway/tls/bad-roots.pem"
		}, "tls.trust_roots_file", "invalid_tls_trust_roots_file"},
		{"tls_unknown_issuer_with_root_in_chain", func(t *testing.T, f *fixture) {
			other := newTestCA(t, "Other Test Root", f.now.Add(-30*24*time.Hour), f.now.Add(30*24*time.Hour))
			writeFixtureLeaf(t, f, other, f.now.Add(-time.Hour), f.now.Add(24*time.Hour), other.cert)
		}, "tls.cert_file", "tls_material_invalid"},
		{"tls_missing_intermediate", func(t *testing.T, f *fixture) {
			intermediate := f.pki.intermediate(t, "Gateway Intermediate", f.now.Add(-30*24*time.Hour), f.now.Add(30*24*time.Hour))
			writeFixtureLeaf(t, f, intermediate, f.now.Add(-time.Hour), f.now.Add(24*time.Hour))
		}, "tls.cert_file", "tls_material_invalid"},
		{"tls_private_root_not_implicitly_trusted", func(t *testing.T, f *fixture) {
			f.cfg.TLS.TrustRootsFile = ""
			writeFixtureLeaf(t, f, f.pki, f.now.Add(-time.Hour), f.now.Add(24*time.Hour), f.pki.cert)
		}, "tls.cert_file", "tls_material_invalid"},
		{"tls_self_signed_leaf_not_implicitly_trusted", func(t *testing.T, f *fixture) {
			f.cfg.TLS.TrustRootsFile = ""
			writeFixtureSelfSigned(t, f, f.now.Add(-time.Hour), f.now.Add(24*time.Hour))
		}, "tls.cert_file", "tls_material_invalid"},

		{"proxy_trust_without_cidrs_gateway_mode", func(_ *testing.T, f *fixture) {
			f.cfg.Proxy.TrustForwardedFor = true
		}, "proxy.trusted_cidrs", ""},
		{"proxy_cidr_gateway_mode_wildcard_v4", func(_ *testing.T, f *fixture) {
			f.cfg.Proxy.TrustedCIDRs = []string{"0.0.0.0/0"}
		}, "proxy.trusted_cidrs[0]", ""},
		{"proxy_cidr_gateway_mode_wildcard_v6", func(_ *testing.T, f *fixture) {
			f.cfg.Proxy.TrustedCIDRs = []string{"::/0"}
		}, "proxy.trusted_cidrs[0]", ""},
		{"reverse_proxy_empty_cidrs", func(_ *testing.T, f *fixture) {
			f.cfg.TLS = config.PublicGatewayTLSConfig{Mode: "reverse_proxy"}
			f.cfg.Proxy.RequireHTTPSForwardedProto = true
		}, "proxy.trusted_cidrs", ""},
		{"reverse_proxy_zero_forwarding_flags", func(_ *testing.T, f *fixture) {
			f.cfg.TLS = config.PublicGatewayTLSConfig{Mode: "reverse_proxy"}
			f.cfg.Proxy.TrustedCIDRs = []string{"10.0.0.0/8"}
		}, "proxy.require_https_forwarded_proto", "https_assertion_required"},
		{"reverse_proxy_attribution_without_https_assertion", func(_ *testing.T, f *fixture) {
			f.cfg.TLS = config.PublicGatewayTLSConfig{Mode: "reverse_proxy"}
			f.cfg.Proxy.TrustedCIDRs = []string{"10.0.0.0/8"}
			f.cfg.Proxy.TrustForwardedFor = true
		}, "proxy.require_https_forwarded_proto", "https_assertion_required"},
		{"reverse_proxy_cidr_host_bits", func(_ *testing.T, f *fixture) {
			f.cfg.TLS = config.PublicGatewayTLSConfig{Mode: "reverse_proxy"}
			f.cfg.Proxy.TrustedCIDRs = []string{"10.0.0.1/8"}
			f.cfg.Proxy.RequireHTTPSForwardedProto = true
		}, "proxy.trusted_cidrs[0]", ""},
		{"reverse_proxy_cidr_not_cidr", func(_ *testing.T, f *fixture) {
			f.cfg.TLS = config.PublicGatewayTLSConfig{Mode: "reverse_proxy"}
			f.cfg.Proxy.TrustedCIDRs = []string{"*"}
			f.cfg.Proxy.RequireHTTPSForwardedProto = true
		}, "proxy.trusted_cidrs[0]", ""},
		{"reverse_proxy_public_backend", func(_ *testing.T, f *fixture) {
			f.cfg.Listen = "192.0.2.10:8787"
			f.cfg.TLS = config.PublicGatewayTLSConfig{Mode: "reverse_proxy"}
			f.cfg.Proxy.TrustedCIDRs = []string{"10.0.0.0/8"}
			f.cfg.Proxy.RequireHTTPSForwardedProto = true
		}, "listen", "proxy_backend_not_local"},
		{"reverse_proxy_wildcard_backend", func(_ *testing.T, f *fixture) {
			f.cfg.Listen = "0.0.0.0:8787"
			f.cfg.TLS = config.PublicGatewayTLSConfig{Mode: "reverse_proxy"}
			f.cfg.Proxy.TrustedCIDRs = []string{"10.0.0.0/8"}
			f.cfg.Proxy.RequireHTTPSForwardedProto = true
		}, "listen", "proxy_backend_not_local"},

		{"revocation_reload_zero", func(_ *testing.T, f *fixture) { f.cfg.Revocation.ReloadIntervalSeconds = 0 }, "revocation.reload_interval_seconds", ""},
		{"revocation_reload_negative", func(_ *testing.T, f *fixture) { f.cfg.Revocation.ReloadIntervalSeconds = -1 }, "revocation.reload_interval_seconds", ""},
		{"revocation_reload_six", func(_ *testing.T, f *fixture) { f.cfg.Revocation.ReloadIntervalSeconds = 6 }, "revocation.reload_interval_seconds", ""},
		{"revocation_staleness_zero", func(_ *testing.T, f *fixture) { f.cfg.Revocation.MaxStalenessSeconds = 0 }, "revocation.max_staleness_seconds", ""},
		{"revocation_staleness_below_reload", func(_ *testing.T, f *fixture) {
			f.cfg.Revocation = config.PublicGatewayRevocation{ReloadIntervalSeconds: 5, MaxStalenessSeconds: 4}
		}, "revocation.max_staleness_seconds", "below_reload_interval"},
		{"revocation_staleness_31", func(_ *testing.T, f *fixture) { f.cfg.Revocation.MaxStalenessSeconds = 31 }, "revocation.max_staleness_seconds", ""},

		{"card_enabled_empty_name", func(_ *testing.T, f *fixture) {
			f.cfg.Card = config.PublicGatewayCardConfig{Enabled: true}
		}, "card.name", ""},
		{"card_enabled_whitespace_name", func(_ *testing.T, f *fixture) {
			f.cfg.Card = config.PublicGatewayCardConfig{Enabled: true, Name: "   "}
		}, "card.name", ""},
		{"card_enabled_control_name", func(_ *testing.T, f *fixture) {
			f.cfg.Card = config.PublicGatewayCardConfig{Enabled: true, Name: "bad\nname"}
		}, "card.name", ""},
		{"card_enabled_too_long", func(_ *testing.T, f *fixture) {
			f.cfg.Card = config.PublicGatewayCardConfig{Enabled: true, Name: strings.Repeat("a", 129)}
		}, "card.name", ""},

		{"limits_text_above_body", func(_ *testing.T, f *fixture) {
			f.cfg.Limits.MaxBodyBytes = 4096
			f.cfg.Limits.MaxTextBytes = 8192
		}, "limits.max_text_bytes", "limit_inconsistent"},
		{"limits_per_caller_above_global", func(_ *testing.T, f *fixture) {
			f.cfg.Limits.MaxInflightGlobal = 2
			f.cfg.Limits.MaxInflightPerCaller = 3
		}, "limits.max_inflight_per_caller", "limit_inconsistent"},
		{"limits_auth_burst_above_rate", func(_ *testing.T, f *fixture) {
			f.cfg.Limits.RatePerCallerPerMinute = 5
			f.cfg.Limits.BurstPerCaller = 10
		}, "limits.burst_per_caller", "limit_inconsistent"},
		{"limits_unauth_burst_above_rate", func(_ *testing.T, f *fixture) {
			f.cfg.Limits.RateUnauthenticatedPerSourcePerMin = 5
			f.cfg.Limits.BurstUnauthenticatedPerSource = 10
		}, "limits.burst_unauthenticated_per_source", "limit_inconsistent"},
		{"limits_default_deadline_above_max", func(_ *testing.T, f *fixture) {
			f.cfg.Limits.MaxDeadlineSeconds = 60
			f.cfg.Limits.DefaultDeadlineSeconds = 120
		}, "limits.default_deadline_seconds", "limit_inconsistent"},

		{"audit_disabled", func(_ *testing.T, f *fixture) { f.cfg.Audit.Enabled = false }, "audit.enabled", ""},
		{"audit_fail_closed_false", func(_ *testing.T, f *fixture) { f.cfg.Audit.FailClosedOnUnavailable = false }, "audit.fail_closed_on_unavailable", ""},
		{"audit_stream_empty", func(_ *testing.T, f *fixture) { f.cfg.Audit.EventStream = "" }, "audit.event_stream", ""},
		{"audit_stream_path", func(_ *testing.T, f *fixture) { f.cfg.Audit.EventStream = "../gateway" }, "audit.event_stream", ""},
		{"audit_log_dir_missing", func(t *testing.T, f *fixture) {
			if err := os.RemoveAll(filepath.Join(f.dir, "log")); err != nil {
				t.Fatal(err)
			}
		}, "audit.event_stream", ""},
		{"audit_log_dir_not_directory", func(t *testing.T, f *fixture) {
			if err := os.RemoveAll(filepath.Join(f.dir, "log")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(f.dir, "log"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "audit.event_stream", ""},
		{"audit_log_dir_read_only", func(t *testing.T, f *fixture) {
			if err := os.Chmod(filepath.Join(f.dir, "log"), 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(filepath.Join(f.dir, "log"), 0o700) })
		}, "audit.event_stream", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.mutate(t, f)
			err := f.validate()
			if err == nil {
				t.Fatalf("invalid configuration was accepted")
			}
			var verr *ValidationError
			if !errors.As(err, &verr) {
				t.Fatalf("error is not a ValidationError: %T %v", err, err)
			}
			if tc.wantField != "" && !verr.HasField(tc.wantField) {
				t.Fatalf("missing diagnostic for %q: %v", tc.wantField, err)
			}
			if tc.wantCode != "" {
				found := false
				for _, p := range verr.Problems {
					if p.Code == tc.wantCode {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("missing diagnostic code %q: %v", tc.wantCode, err)
				}
			}
			if !strings.Contains(err.Error(), "public_gateway.") {
				t.Fatalf("diagnostic does not name its public_gateway field: %v", err)
			}
		})
	}
}

func TestValidateEveryLimitIsBounded(t *testing.T) {
	type limitSpec struct {
		field string
		max   int
		set   func(*config.PublicGatewayLimitsConfig, int)
	}
	specs := []limitSpec{
		{"limits.max_header_bytes", MaxHeaderBytes, func(l *config.PublicGatewayLimitsConfig, v int) { l.MaxHeaderBytes = v }},
		{"limits.max_body_bytes", MaxBodyBytes, func(l *config.PublicGatewayLimitsConfig, v int) { l.MaxBodyBytes = v }},
		{"limits.max_text_bytes", MaxTextBytes, func(l *config.PublicGatewayLimitsConfig, v int) { l.MaxTextBytes = v }},
		{"limits.max_response_bytes", MaxResponseBytes, func(l *config.PublicGatewayLimitsConfig, v int) { l.MaxResponseBytes = v }},
		{"limits.max_parts", MaxParts, func(l *config.PublicGatewayLimitsConfig, v int) { l.MaxParts = v }},
		{"limits.max_context_id_bytes", MaxContextIDBytes, func(l *config.PublicGatewayLimitsConfig, v int) { l.MaxContextIDBytes = v }},
		{"limits.read_header_timeout_seconds", MaxTimeoutSeconds, func(l *config.PublicGatewayLimitsConfig, v int) { l.ReadHeaderTimeoutSeconds = v }},
		{"limits.read_body_timeout_seconds", MaxTimeoutSeconds, func(l *config.PublicGatewayLimitsConfig, v int) { l.ReadBodyTimeoutSeconds = v }},
		{"limits.handler_timeout_seconds", MaxTimeoutSeconds, func(l *config.PublicGatewayLimitsConfig, v int) { l.HandlerTimeoutSeconds = v }},
		{"limits.write_timeout_seconds", MaxTimeoutSeconds, func(l *config.PublicGatewayLimitsConfig, v int) { l.WriteTimeoutSeconds = v }},
		{"limits.idle_timeout_seconds", MaxTimeoutSeconds, func(l *config.PublicGatewayLimitsConfig, v int) { l.IdleTimeoutSeconds = v }},
		{"limits.max_connections", MaxConnections, func(l *config.PublicGatewayLimitsConfig, v int) { l.MaxConnections = v }},
		{"limits.max_inflight_global", MaxInflightGlobal, func(l *config.PublicGatewayLimitsConfig, v int) { l.MaxInflightGlobal = v }},
		{"limits.max_inflight_per_caller", MaxInflightPerCaller, func(l *config.PublicGatewayLimitsConfig, v int) { l.MaxInflightPerCaller = v }},
		{"limits.rate_per_caller_per_minute", MaxRatePerMinute, func(l *config.PublicGatewayLimitsConfig, v int) { l.RatePerCallerPerMinute = v }},
		{"limits.burst_per_caller", MaxBurst, func(l *config.PublicGatewayLimitsConfig, v int) { l.BurstPerCaller = v }},
		{"limits.rate_unauthenticated_per_source_per_minute", MaxRatePerMinute, func(l *config.PublicGatewayLimitsConfig, v int) { l.RateUnauthenticatedPerSourcePerMin = v }},
		{"limits.burst_unauthenticated_per_source", MaxBurst, func(l *config.PublicGatewayLimitsConfig, v int) { l.BurstUnauthenticatedPerSource = v }},
		{"limits.max_pending_per_caller", MaxPendingPerCaller, func(l *config.PublicGatewayLimitsConfig, v int) { l.MaxPendingPerCaller = v }},
		{"limits.gateway_queue_share_percent", MaxQueueSharePercent, func(l *config.PublicGatewayLimitsConfig, v int) { l.GatewayQueueSharePercent = v }},
		{"limits.max_deadline_seconds", MaxDeadlineSeconds, func(l *config.PublicGatewayLimitsConfig, v int) { l.MaxDeadlineSeconds = v }},
		{"limits.default_deadline_seconds", MaxDeadlineSeconds, func(l *config.PublicGatewayLimitsConfig, v int) { l.DefaultDeadlineSeconds = v }},
	}
	for _, spec := range specs {
		for _, bad := range []struct {
			name  string
			value int
			code  string
		}{
			{"zero", 0, "not_positive"},
			{"negative", -3, "not_positive"},
			{"above_max", spec.max + 1, "exceeds_hard_maximum"},
		} {
			t.Run(spec.field+"/"+bad.name, func(t *testing.T) {
				f := newFixture(t)
				spec.set(&f.cfg.Limits, bad.value)
				err := f.validate()
				if err == nil {
					t.Fatalf("%s=%d was accepted", spec.field, bad.value)
				}
				var verr *ValidationError
				if !errors.As(err, &verr) || !verr.HasField(spec.field) {
					t.Fatalf("missing diagnostic for %s: %v", spec.field, err)
				}
				found := false
				for _, p := range verr.Problems {
					if p.Field == spec.field && p.Code == bad.code {
						found = true
					}
				}
				if !found {
					t.Fatalf("missing %s code for %s: %v", bad.code, spec.field, err)
				}
			})
		}
	}
}

func TestValidateRejectsConfiguredMaxPartsAboveEight(t *testing.T) {
	f := newFixture(t)
	f.cfg.Limits.MaxParts = 32
	err := f.validate()
	if err == nil {
		t.Fatal("limits.max_parts=32 was accepted")
	}
	var verr *ValidationError
	if !errors.As(err, &verr) || !verr.HasField("limits.max_parts") {
		t.Fatalf("missing diagnostic for limits.max_parts: %v", err)
	}
	found := false
	for _, p := range verr.Problems {
		if p.Field == "limits.max_parts" && p.Code == "exceeds_hard_maximum" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing exceeds_hard_maximum code for limits.max_parts: %v", err)
	}
}

func TestValidateDiagnosticsNeverEchoValues(t *testing.T) {
	f := newFixture(t)
	f.cfg.GatewayID = "secret-token-value-1234567890!"
	f.cfg.AllowedHosts = []string{"secret-host-value-1234567890!"}
	f.cfg.Auth.CallerRegistryFile = "secret-path-value-1234567890/missing"
	err := f.validate()
	if err == nil {
		t.Fatal("invalid configuration was accepted")
	}
	msg := err.Error()
	for _, secret := range []string{"secret-token-value-1234567890", "secret-host-value-1234567890", "secret-path-value-1234567890"} {
		if strings.Contains(msg, secret) {
			t.Fatalf("diagnostic echoed a configuration value %q: %v", secret, msg)
		}
	}
}

func TestValidateDecodeErrorIsADiagnostic(t *testing.T) {
	var cfg config.PublicGatewayConfig
	if err := json.Unmarshal([]byte(`{"enabled":true,"schema_version":"one"}`), &cfg); err != nil {
		t.Fatalf("malformed public_gateway block failed decoding: %v", err)
	}
	if !cfg.Enabled || cfg.ParseError() == nil {
		t.Fatalf("decode error was not preserved: enabled=%v err=%v", cfg.Enabled, cfg.ParseError())
	}
	f := newFixture(t)
	err := Validate(&cfg, f.deps())
	if err == nil {
		t.Fatal("decoded malformed configuration was accepted")
	}
	var verr *ValidationError
	if !errors.As(err, &verr) {
		t.Fatalf("error is not a ValidationError: %T %v", err, err)
	}
	found := false
	for _, p := range verr.Problems {
		if p.Code == "invalid_config_json" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing decode diagnostic: %v", err)
	}

	var disabled config.PublicGatewayConfig
	if err := json.Unmarshal([]byte(`{"enabled":false,"schema_version":"one"}`), &disabled); err != nil {
		t.Fatal(err)
	}
	if err := Validate(&disabled, f.deps()); err != nil {
		t.Fatalf("disabled malformed block was not ignored: %v", err)
	}
}
