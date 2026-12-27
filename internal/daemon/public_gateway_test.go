package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/roster"
)

func rewriteConfig(t *testing.T, dir string, mutate func(*config.Config)) {
	t.Helper()
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	mutate(cfg)
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func dialClosed(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
	if err != nil {
		return true
	}
	_ = c.Close()
	return false
}

func readIfExists(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLegacyGoogleGatewayNonLoopbackRefused(t *testing.T) {
	for _, listen := range []string{"0.0.0.0:8787", ":8787", "[::]:8787", "192.0.2.10:8787"} {
		cfg := &config.Config{GoogleA2A: config.GoogleA2AConfig{Listen: listen, Agent: "gateway", TokenFile: "token"}}
		err := validateOptionalConfig(cfg)
		if err == nil || !strings.Contains(err.Error(), "public_gateway") {
			t.Errorf("validateOptionalConfig(%q) = %v; want refusal with public_gateway migration guidance", listen, err)
		}
		n := &Node{cfg: cfg, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
		err = n.startGoogleGateway(context.Background())
		if err == nil || !strings.Contains(err.Error(), "public_gateway") {
			t.Errorf("startGoogleGateway(%q) = %v; want refusal with public_gateway migration guidance", listen, err)
		}
	}
	tokenPath := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenPath, []byte("gateway-token-value-0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, listen := range []string{"127.0.0.1:8787", "localhost:8787", "[::1]:8787"} {
		cfg := &config.Config{GoogleA2A: config.GoogleA2AConfig{Listen: listen, Agent: "gateway", TokenFile: tokenPath}}
		if err := validateOptionalConfig(cfg); err != nil {
			t.Errorf("loopback legacy listen %q was refused: %v", listen, err)
		}
	}
}

func TestPublicGatewayDisabledStaleConfigStartsNothing(t *testing.T) {
	dir := batch29Node(t, freeAddr(t))
	gwAddr := freeAddr(t)
	rewriteConfig(t, dir, func(cfg *config.Config) {
		cfg.PublicGateway = config.PublicGatewayConfig{
			SchemaVersion: 1,
			Enabled:       false,
			GatewayID:     "gateway-a",
			Listen:        gwAddr,
			AdvertiseURL:  "https://gw.example.test/",
			AllowedHosts:  []string{"gw.example.test"},
			GatewayAgent:  "gateway",
			Audit:         config.PublicGatewayAuditConfig{Enabled: false},
		}
	})
	d := startDaemonForTest(t, dir)
	d.waitForFile(ReadyPath(dir), 10*time.Second)
	if !dialClosed(gwAddr) {
		t.Fatalf("disabled public_gateway bound a listener on %s", gwAddr)
	}
	if logs := readIfExists(t, filepath.Join(dir, "log", "a2a.log")); strings.Contains(logs, "public A2A gateway") {
		t.Fatalf("disabled public_gateway wrote gateway log noise: %s", logs)
	}
	if audit := readIfExists(t, filepath.Join(dir, "log", "audit.log")); strings.Contains(audit, "gateway_") {
		t.Fatalf("disabled public_gateway wrote gateway audit noise: %s", audit)
	}
	if err := d.stop(); err != nil {
		t.Fatalf("daemon stop: %v", err)
	}
}

func TestPublicGatewayInvalidConfigDoesNotBlockDaemon(t *testing.T) {
	dir := batch29Node(t, freeAddr(t))
	gwAddr := freeAddr(t)
	const secret = "super-secret-invalid-gateway-id-1234567890!"
	rewriteConfig(t, dir, func(cfg *config.Config) {
		cfg.PublicGateway = config.PublicGatewayConfig{
			SchemaVersion: 2,
			Enabled:       true,
			GatewayID:     secret,
			Listen:        gwAddr,
		}
	})
	d := startDaemonForTest(t, dir)
	d.waitForFile(ReadyPath(dir), 10*time.Second)
	if !dialClosed(gwAddr) {
		t.Fatalf("invalid public_gateway bound a listener on %s", gwAddr)
	}
	ready, err := os.ReadFile(ReadyPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		APIAddr string `json:"api_addr"`
		Listen  string `json:"listen"`
	}
	if err := json.Unmarshal(ready, &rec); err != nil {
		t.Fatal(err)
	}
	for name, addr := range map[string]string{"local API": rec.APIAddr, "peer listener": rec.Listen} {
		if addr == "" || dialClosed(addr) {
			t.Fatalf("%s listener %q did not start with an invalid public_gateway config", name, addr)
		}
	}
	logs := readIfExists(t, filepath.Join(dir, "log", "a2a.log"))
	if !strings.Contains(logs, "gateway_config_refused") {
		t.Fatalf("gateway configuration refusal was not logged: %s", logs)
	}
	if strings.Contains(logs, secret) {
		t.Fatalf("daemon log echoed a gateway configuration value: %s", logs)
	}
	audit := readIfExists(t, filepath.Join(dir, "log", "audit.log"))
	if !strings.Contains(audit, "gateway_config_refused") {
		t.Fatalf("gateway configuration refusal was not audited: %s", audit)
	}
	if strings.Contains(audit, secret) {
		t.Fatalf("audit log echoed a gateway configuration value: %s", audit)
	}
	if err := d.stop(); err != nil {
		t.Fatalf("daemon stop: %v", err)
	}
}

func writeTLSForTest(t *testing.T, certPath, keyPath, rootsPath string) {
	t.Helper()
	now := time.Now()
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Gateway Test Root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "gateway.example.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"gw.example.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(rootsPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootsPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPublicGatewayValidEnabledStartsListenerAndStopsCleanly(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	na := withListen(a.pub, "https://"+a.listen)
	na.Agents = []string{"gateway"}
	rs.publish([]roster.Node{na}, a)
	if _, err := identity.CreateAgentKey(a.dataDir, a.cfg.NodeID, "gateway"); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"gateway", "gateway/tls", "state/gateway/replay"} {
		if err := os.MkdirAll(filepath.Join(a.dataDir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(a.dataDir, "gateway", "callers.json"), []byte(`{"schema_version":1,"revision":1,"callers":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	writeTLSForTest(t,
		filepath.Join(a.dataDir, "gateway", "tls", "server.crt"),
		filepath.Join(a.dataDir, "gateway", "tls", "server.key"),
		filepath.Join(a.dataDir, "gateway", "tls", "trust-roots.pem"))
	gwAddr := freeAddr(t)
	a.cfg.PublicGateway = config.PublicGatewayConfig{
		SchemaVersion:  1,
		Enabled:        true,
		GatewayID:      "gateway-a",
		Listen:         gwAddr,
		AdvertiseURL:   "https://gw.example.test/",
		AllowedHosts:   []string{"gw.example.test"},
		AllowedOrigins: []string{"https://app.example.test"},
		GatewayAgent:   "gateway",
		Auth: config.PublicGatewayAuthConfig{
			Mode: "signed_request", CallerRegistryFile: "gateway/callers.json",
			MaxClockSkewSeconds: 60, NonceRetentionSeconds: 300, ReplayStoreDir: "state/gateway/replay",
		},
		TLS: config.PublicGatewayTLSConfig{
			Mode: "gateway", CertFile: "gateway/tls/server.crt", KeyFile: "gateway/tls/server.key",
			TrustRootsFile: "gateway/tls/trust-roots.pem", MinVersion: "1.2",
		},
		Revocation: config.PublicGatewayRevocation{ReloadIntervalSeconds: 5, MaxStalenessSeconds: 30},
		Limits:     config.DefaultPublicGatewayLimits(),
		Audit:      config.PublicGatewayAuditConfig{Enabled: true, EventStream: "gateway", FailClosedOnUnavailable: true},
	}
	status := a.evaluatePublicGateway()
	if status.State != "listening" || status.Field != "" || status.Code != "" || status.Reason != "" {
		t.Fatalf("valid public_gateway status = %+v; want listening with no diagnostic", status)
	}
	if got := a.PublicGatewayStatus(); got != status {
		t.Fatalf("stored status = %+v; want %+v", got, status)
	}
	if a.gw != nil {
		t.Fatalf("legacy gateway server was started from public_gateway config")
	}
	if dialClosed(gwAddr) {
		t.Fatalf("valid public_gateway config did not bind a listener on its configured port")
	}
	auditBeforeStop := readIfExists(t, filepath.Join(a.dataDir, "log", "gateway.jsonl"))
	if !strings.Contains(auditBeforeStop, "gateway_enabled") || !strings.Contains(auditBeforeStop, "gateway_listener_started") {
		t.Fatalf("gateway start events were not audited: %s", auditBeforeStop)
	}
	a.stopPublicGatewayWithTimeout(5 * time.Second)
	if !dialClosed(gwAddr) {
		t.Fatalf("graceful stop left the public_gateway listener bound on its configured port")
	}
	audit := readIfExists(t, filepath.Join(a.dataDir, "log", "gateway.jsonl"))
	if !strings.Contains(audit, "gateway_listener_stopped") || !strings.Contains(audit, "gateway_disabled") {
		t.Fatalf("gateway stop events were not audited: %s", audit)
	}
}
