package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/publicgateway"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

const gatewayTestTimestamp = "2006-01-02T15:04:05.000Z"

type gatewayTestFixture struct {
	gw, dst      *reachNode
	cfg          config.PublicGatewayConfig
	addr         string
	client       *http.Client
	doc          publicgateway.RegistryFile
	registryPath string
	callerPriv   ed25519.PrivateKey
	callerKeyID  string
	rootsPath    string
	dir          string
}

func newGatewayTestFixture(t *testing.T) *gatewayTestFixture {
	t.Helper()
	rs := newRosterSigner(t)
	gw := newReachNode(t, "a", rs.pub)
	dst := newReachNode(t, "b", rs.pub)
	agentKey, err := identity.CreateAgentKey(gw.dataDir, gw.cfg.NodeID, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	agentPub := agentKey.Sign.Public().(ed25519.PublicKey)
	na := withListen(a2aPub(gw), "https://"+gw.listen)
	na.Agents = []string{"gateway"}
	na.AgentKeys = map[string]string{"gateway": identity.SignKeyString(agentPub)}
	nb := withListen(a2aPub(dst), "https://"+dst.listen)
	nb.Agents = []string{"worker"}
	rs.publish([]roster.Node{na, nb}, gw, dst)

	for _, d := range []string{"gateway", "gateway/tls", "state/gateway/replay"} {
		if err := os.MkdirAll(filepath.Join(gw.dataDir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	certPath := filepath.Join(gw.dataDir, "gateway", "tls", "server.crt")
	keyPath := filepath.Join(gw.dataDir, "gateway", "tls", "server.key")
	rootsPath := filepath.Join(gw.dataDir, "gateway", "tls", "trust-roots.pem")
	writeTLSForTest(t, certPath, keyPath, rootsPath)

	callerPub, callerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	keyID := "caller-key-1"
	dest := publicgateway.Destination{Node: "b", Agent: "worker"}
	limits := config.DefaultPublicGatewayLimits()
	limits.RateUnauthenticatedPerSourcePerMin = 600
	limits.BurstUnauthenticatedPerSource = 50
	cfg := config.PublicGatewayConfig{
		SchemaVersion:  config.PublicGatewaySchemaVersion,
		Enabled:        true,
		GatewayID:      "gateway-a",
		Listen:         freeAddr(t),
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
		Revocation: config.PublicGatewayRevocation{ReloadIntervalSeconds: 1, MaxStalenessSeconds: 2},
		Limits:     limits,
		Audit:      config.PublicGatewayAuditConfig{Enabled: true, EventStream: "gateway", FailClosedOnUnavailable: true},
	}
	doc := publicgateway.RegistryFile{
		SchemaVersion: 1, Revision: 1,
		Callers: []publicgateway.RegistryCaller{{
			CallerID: "caller-one", GatewayAgent: "gateway", Enabled: true,
			Keys: []publicgateway.RegistryKey{{
				KeyID: keyID, PublicKey: base64.StdEncoding.EncodeToString(callerPub),
				Enabled: true, Revoked: false,
				NotBefore: now.Add(-time.Hour).Format(gatewayTestTimestamp),
				NotAfter:  now.Add(24 * time.Hour).Format(gatewayTestTimestamp),
			}},
			AllowedDestinations: []publicgateway.Destination{dest},
			DefaultDestination:  &dest,
			Limits: publicgateway.CallerLimits{
				RatePerMinute: 60, Burst: 10, MaxInflight: 2,
				MaxTextBytes: 8192, MaxPending: 50, MaxDeadlineSeconds: 3600,
			},
		}},
	}
	registryPath := filepath.Join(gw.dataDir, "gateway", "callers.json")
	writeRegistryDoc(t, registryPath, doc)
	gw.cfg.PublicGateway = cfg
	f := &gatewayTestFixture{
		gw: gw, dst: dst, cfg: cfg, addr: cfg.Listen, doc: doc, registryPath: registryPath,
		callerPriv: callerPriv, callerKeyID: keyID, rootsPath: rootsPath, dir: gw.dataDir,
	}
	f.client = newGatewayTestClient(t, rootsPath, cfg.Listen)
	t.Cleanup(func() {
		f.gw.stopPublicGatewayWithTimeout(5 * time.Second)
	})
	return f
}

func writeRegistryDoc(t *testing.T, path string, doc publicgateway.RegistryFile) {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fsutil.WriteFileAtomic(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func newGatewayTestClient(t *testing.T, rootsPath, listenAddr string) *http.Client {
	t.Helper()
	raw, err := os.ReadFile(rootsPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		t.Fatal("gateway test root certificate did not parse")
	}
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, listenAddr)
			},
			TLSClientConfig: &tls.Config{
				RootCAs: pool, ServerName: "gw.example.test", MinVersion: tls.VersionTLS12,
			},
			DisableKeepAlives: true,
		},
	}
}

func gatewayRequestBody(text, messageID string) []byte {
	return gatewayRequestBodyTo(text, messageID, "b/worker")
}

func gatewayRequestBodyTo(text, messageID, peer string) []byte {
	parts := []map[string]string{}
	for _, line := range strings.Split(text, "\x00") {
		parts = append(parts, map[string]string{"kind": "text", "text": line})
	}
	body := map[string]any{
		"jsonrpc": "2.0", "id": "req-1", "method": "message/send",
		"params": map[string]any{"message": map[string]any{
			"role":      "user",
			"messageId": messageID,
			"contextId": "ctx-one",
			"parts":     parts,
			"metadata":  map[string]any{"peer": peer},
		}},
	}
	raw, _ := json.Marshal(body)
	return raw
}

func (f *gatewayTestFixture) signedRequest(t *testing.T, nonce uint64, body []byte) *http.Request {
	t.Helper()
	stamp := time.Now().UTC().Truncate(time.Millisecond).Format(gatewayTestTimestamp)
	nonceText := fmt.Sprintf("%032x", nonce)
	digest := sha256.Sum256(body)
	input := strings.Join([]string{
		"a2a-gateway-auth-v1", "POST", publicgateway.GatewayRPCPath,
		f.cfg.GatewayID, f.callerKeyID, stamp, nonceText,
		"sha256:" + hex.EncodeToString(digest[:]),
	}, "\n")
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(f.callerPriv, []byte(input)))
	req, err := http.NewRequest(http.MethodPost, "https://gw.example.test"+publicgateway.GatewayRPCPath, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "gw.example.test"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(publicgateway.HeaderKey, f.callerKeyID)
	req.Header.Set(publicgateway.HeaderTimestamp, stamp)
	req.Header.Set(publicgateway.HeaderNonce, nonceText)
	req.Header.Set(publicgateway.HeaderSignature, sig)
	return req
}

func (f *gatewayTestFixture) do(t *testing.T, req *http.Request) (int, []byte) {
	t.Helper()
	res, err := f.client.Do(req)
	if err != nil {
		t.Fatalf("gateway request: %v", err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, body
}

func (f *gatewayTestFixture) send(t *testing.T, nonce uint64, text, messageID string) (int, []byte) {
	t.Helper()
	return f.do(t, f.signedRequest(t, nonce, gatewayRequestBody(text, messageID)))
}

func parseGatewayNativeID(t *testing.T, body []byte) string {
	t.Helper()
	var resp struct {
		Result struct {
			Task struct {
				ID       string `json:"id"`
				Metadata struct {
					NativeMessageID string `json:"native_message_id"`
				} `json:"metadata"`
			} `json:"task"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("gateway response is not JSON: %v (%s)", err, body)
	}
	if resp.Result.Task.ID == "" || resp.Result.Task.Metadata.NativeMessageID != resp.Result.Task.ID {
		t.Fatalf("gateway response has no native message id: %s", body)
	}
	return resp.Result.Task.ID
}

func gatewayOutboxRows(n *reachNode, idempotencyOnly bool) []*store.OutRecord {
	return n.st.ListOut(func(o *store.OutRecord) bool {
		if idempotencyOnly {
			return o.IdempotencyKey != ""
		}
		return !o.IsReceipt
	})
}

func TestPublicGatewayEnabledAcceptsSignedRejectsReplayAndDeliversAsGatewayAgent(t *testing.T) {
	f := newGatewayTestFixture(t)
	status := f.gw.evaluatePublicGateway()
	if status.State != "listening" || status.Code != "" || status.Field != "" {
		t.Fatalf("valid public_gateway status = %+v; want listening with no diagnostic", status)
	}
	if got := f.gw.PublicGatewayStatus(); got != status {
		t.Fatalf("stored status = %+v; want %+v", got, status)
	}
	if dialClosed(f.addr) {
		t.Fatalf("listening gateway is not accepting connections on its configured port")
	}

	// An unsigned request is rejected before any native side effect.
	unsignedBody := gatewayRequestBody("unsigned text", "11111111-1111-4111-8111-111111111111")
	unsignedReq, err := http.NewRequest(http.MethodPost, "https://gw.example.test/rpc", bytes.NewReader(unsignedBody))
	if err != nil {
		t.Fatal(err)
	}
	unsignedReq.Host = "gw.example.test"
	unsignedReq.Header.Set("Content-Type", "application/json")
	if code, body := f.do(t, unsignedReq); code != http.StatusUnauthorized {
		t.Fatalf("unsigned request status = %d (%s), want 401", code, body)
	}
	if rows := gatewayOutboxRows(f.gw, true); len(rows) != 0 {
		t.Fatalf("unsigned request created %d outbox row(s)", len(rows))
	}

	const wanted = "first line\x00second line"
	body := gatewayRequestBody(wanted, "22222222-2222-4222-8222-222222222222")
	req := f.signedRequest(t, 1, body)
	code, respBody := f.do(t, req)
	if code != http.StatusOK {
		t.Fatalf("valid signed request status = %d (%s), want 200", code, respBody)
	}
	nativeID := parseGatewayNativeID(t, respBody)
	rows := gatewayOutboxRows(f.gw, true)
	if len(rows) != 1 || rows[0].MsgID != nativeID || rows[0].Peer != "b" || rows[0].ToAgent != "worker" ||
		rows[0].FromAgent != "gateway" || rows[0].ContentType != publicgateway.GatewayTextContentType {
		t.Fatalf("accepted gateway rows = %+v", rows)
	}

	// Replaying the same authenticated request is rejected and adds no row.
	replay := f.signedRequest(t, 1, body)
	code, respBody = f.do(t, replay)
	if code != http.StatusUnauthorized {
		t.Fatalf("replayed request status = %d (%s), want 401", code, respBody)
	}
	if strings.Contains(string(respBody), "gateway-a") || strings.Contains(string(respBody), "caller") {
		t.Fatalf("rejection response leaked gateway policy detail: %s", respBody)
	}
	if rows := gatewayOutboxRows(f.gw, true); len(rows) != 1 {
		t.Fatalf("replayed request changed outbox rows to %d, want 1", len(rows))
	}

	// The accepted message reaches the destination as text, authored by the
	// dedicated gateway agent identity the destination verifies.
	pb, ok := f.gw.peer("b")
	if !ok {
		t.Fatal("gateway node has no peer b")
	}
	ctx, cancel := syncCtx()
	defer cancel()
	if err := f.gw.syncOnce(ctx, pb); err != nil {
		t.Fatalf("sync accepted gateway message: %v", err)
	}
	in := f.dst.st.ListIn(func(r *store.InRecord) bool {
		return r.From == "a" && r.Kind == envelope.KindText
	})
	if len(in) != 1 {
		t.Fatalf("destination inbox rows = %d, want 1", len(in))
	}
	row := in[0]
	if row.Answer.Status != store.AnswerAccepted || row.Rejected {
		t.Fatalf("destination answer = %+v rejected=%v", row.Answer, row.Rejected)
	}
	if string(row.Plaintext) != "first line\nsecond line" {
		t.Fatalf("destination plaintext = %q", row.Plaintext)
	}
	if row.FromAgent != "gateway" || row.ToAgent != "worker" || row.ContentType != publicgateway.GatewayTextContentType {
		t.Fatalf("destination identity/content = from_agent=%q to_agent=%q content_type=%q",
			row.FromAgent, row.ToAgent, row.ContentType)
	}
	env, err := envelope.Parse(row.Envelope)
	if err != nil {
		t.Fatalf("destination stored envelope: %v", err)
	}
	agentKey, err := identity.LoadAgentKey(f.gw.dataDir, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	if env.From != "a" || env.FromAgent != "gateway" || env.To != "b" || env.ToAgent != "worker" ||
		env.KeyID != agentKey.KeyID() {
		t.Fatalf("destination envelope identity = from=%q from_agent=%q key_id=%q", env.From, env.FromAgent, env.KeyID)
	}
}

func TestPublicGatewayReplaySurvivesRestartAndAcceptanceResumes(t *testing.T) {
	f := newGatewayTestFixture(t)
	if status := f.gw.evaluatePublicGateway(); status.State != "listening" {
		t.Fatalf("start status = %+v", status)
	}
	body := gatewayRequestBody("before restart", "33333333-3333-4333-8333-333333333333")
	if code, resp := f.do(t, f.signedRequest(t, 7, body)); code != http.StatusOK {
		t.Fatalf("first send = %d (%s)", code, resp)
	}
	if rows := gatewayOutboxRows(f.gw, true); len(rows) != 1 {
		t.Fatalf("first send rows = %d", len(rows))
	}

	f.gw.stopPublicGatewayWithTimeout(5 * time.Second)
	if !dialClosed(f.addr) {
		t.Fatal("graceful gateway shutdown left the listener accepting connections")
	}
	if status := f.gw.PublicGatewayStatus(); status.State != "disabled" {
		t.Fatalf("status after graceful stop = %+v, want disabled", status)
	}
	if status := f.gw.evaluatePublicGateway(); status.State != "listening" {
		t.Fatalf("restart status = %+v", status)
	}
	// The same caller/key/nonce is still refused after restart: replay state
	// survived on disk before any new admission.
	if code, resp := f.do(t, f.signedRequest(t, 7, body)); code != http.StatusUnauthorized {
		t.Fatalf("replay after restart = %d (%s), want 401", code, resp)
	}
	if rows := gatewayOutboxRows(f.gw, true); len(rows) != 1 {
		t.Fatalf("replay after restart created a row: %d", len(rows))
	}
	newBody := gatewayRequestBody("after restart", "44444444-4444-4444-8444-444444444444")
	if code, resp := f.do(t, f.signedRequest(t, 8, newBody)); code != http.StatusOK {
		t.Fatalf("new send after restart = %d (%s), want 200", code, resp)
	}
	if rows := gatewayOutboxRows(f.gw, true); len(rows) != 2 {
		t.Fatalf("rows after restart acceptance = %d, want 2", len(rows))
	}
}

func TestPublicGatewayBindFailureAndConfigErrorKeepDirectMessaging(t *testing.T) {
	t.Run("bind failure", func(t *testing.T) {
		f := newGatewayTestFixture(t)
		taken, err := net.Listen("tcp", f.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer taken.Close()
		status := f.gw.evaluatePublicGateway()
		if status.State != "unavailable" || status.Field != "listen" || status.Code != "bind_failed" {
			t.Fatalf("bind failure status = %+v; want unavailable/listen/bind_failed", status)
		}
		for _, secret := range []string{f.addr, f.gw.dataDir} {
			if strings.Contains(status.Field+status.Code+status.Reason, secret) {
				t.Fatalf("bind failure status leaked %q: %+v", secret, status)
			}
		}
		assertDirectMessagingWorks(t, f, "direct while bind failed")
	})

	t.Run("configuration error", func(t *testing.T) {
		f := newGatewayTestFixture(t)
		bad := f.cfg
		bad.SchemaVersion = 2
		f.gw.cfg.PublicGateway = bad
		status := f.gw.evaluatePublicGateway()
		if status.State != "unavailable" || status.Field != "schema_version" || status.Code != "unsupported_schema_version" {
			t.Fatalf("configuration error status = %+v", status)
		}
		if !dialClosed(f.addr) {
			t.Fatal("invalid public_gateway configuration bound a listener")
		}
		assertDirectMessagingWorks(t, f, "direct while gateway config is invalid")
	})

	t.Run("listener stopped", func(t *testing.T) {
		f := newGatewayTestFixture(t)
		if status := f.gw.evaluatePublicGateway(); status.State != "listening" {
			t.Fatalf("start status = %+v", status)
		}
		f.gw.stopPublicGatewayWithTimeout(5 * time.Second)
		if !dialClosed(f.addr) {
			t.Fatal("stopped gateway listener still accepts connections")
		}
		assertDirectMessagingWorks(t, f, "direct after gateway listener stopped")
	})
}

func assertDirectMessagingWorks(t *testing.T, f *gatewayTestFixture, text string) {
	t.Helper()
	msgID := sendText(t, f.gw, "b", text)
	pb, ok := f.gw.peer("b")
	if !ok {
		t.Fatal("sender has no peer b")
	}
	ctx, cancel := syncCtx()
	defer cancel()
	if err := f.gw.syncOnce(ctx, pb); err != nil {
		t.Fatalf("direct sync failed: %v", err)
	}
	in := f.dst.st.ListIn(func(r *store.InRecord) bool { return r.MsgID == msgID })
	if len(in) != 1 || string(in[0].Plaintext) != text || in[0].Answer.Status != store.AnswerAccepted {
		t.Fatalf("direct message %s not received: %+v", msgID, in)
	}
	health, err := f.gw.apiHealth(nil)
	if err != nil {
		t.Fatalf("health: %v", err)
	}
	h := health.(map[string]any)
	if _, ok := h["public_gateway"]; !ok {
		t.Fatalf("health has no public_gateway status: %+v", h)
	}
}

func TestPublicGatewayInvalidConfigMatrixRefusesWithoutBinding(t *testing.T) {
	f := newGatewayTestFixture(t)
	original := f.cfg
	cases := []struct {
		name      string
		mutate    func(*config.PublicGatewayConfig)
		wantField string
		wantCode  string
	}{
		{"schema version", func(c *config.PublicGatewayConfig) { c.SchemaVersion = 2 }, "schema_version", "unsupported_schema_version"},
		{"listen", func(c *config.PublicGatewayConfig) { c.Listen = "127.0.0.1:0" }, "listen", "invalid_listen"},
		{"advertise url", func(c *config.PublicGatewayConfig) { c.AdvertiseURL = "http://gw.example.test/" }, "advertise_url", "invalid_advertise_url"},
		{"allowed hosts wildcard", func(c *config.PublicGatewayConfig) { c.AllowedHosts = []string{"*"} }, "allowed_hosts[0]", "invalid_allowed_host"},
		{"allowed origins wildcard", func(c *config.PublicGatewayConfig) { c.AllowedOrigins = []string{"*"} }, "allowed_origins[0]", "invalid_allowed_origin"},
		{"gateway agent operator", func(c *config.PublicGatewayConfig) { c.GatewayAgent = "operator" }, "gateway_agent", "invalid_gateway_agent"},
		{"auth mode", func(c *config.PublicGatewayConfig) { c.Auth.Mode = "bearer" }, "auth.mode", "unsupported_auth_mode"},
		{"registry traversal", func(c *config.PublicGatewayConfig) { c.Auth.CallerRegistryFile = "../outside" }, "auth.caller_registry_file", "invalid_caller_registry"},
		{"tls mode", func(c *config.PublicGatewayConfig) { c.TLS.Mode = "none" }, "tls.mode", "unsupported_tls_mode"},
		{"tls min version", func(c *config.PublicGatewayConfig) { c.TLS.MinVersion = "1.0" }, "tls.min_version", "invalid_tls_min_version"},
		{"tls cert missing", func(c *config.PublicGatewayConfig) { c.TLS.CertFile = "gateway/tls/missing.crt" }, "tls.cert_file", "invalid_tls_cert_file"},
		{"proxy assertion required", func(c *config.PublicGatewayConfig) {
			c.TLS.Mode = "reverse_proxy"
			c.Proxy.TrustedCIDRs = []string{"127.0.0.1/32"}
		}, "proxy.require_https_forwarded_proto", "https_assertion_required"},
		{"proxy wildcard cidr", func(c *config.PublicGatewayConfig) { c.Proxy.TrustedCIDRs = []string{"0.0.0.0/0"} }, "proxy.trusted_cidrs[0]", "invalid_trusted_cidr"},
		{"revocation reload", func(c *config.PublicGatewayConfig) { c.Revocation.ReloadIntervalSeconds = 0 }, "revocation.reload_interval_seconds", "out_of_range"},
		{"limits body max", func(c *config.PublicGatewayConfig) { c.Limits.MaxBodyBytes = publicgateway.MaxBodyBytes + 1 }, "limits.max_body_bytes", "exceeds_hard_maximum"},
		{"audit disabled", func(c *config.PublicGatewayConfig) { c.Audit.Enabled = false }, "audit.enabled", "audit_required"},
		{"card name", func(c *config.PublicGatewayConfig) {
			c.Card = config.PublicGatewayCardConfig{Enabled: true, Name: ""}
		}, "card.name", "invalid_card_name"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := original
			cfg.TLS.TrustRootsFile = original.TLS.TrustRootsFile
			tc.mutate(&cfg)
			f.gw.cfg.PublicGateway = cfg
			status := f.gw.evaluatePublicGateway()
			if status.State != "unavailable" || status.Field != tc.wantField || status.Code != tc.wantCode {
				t.Fatalf("status = %+v; want unavailable field=%q code=%q", status, tc.wantField, tc.wantCode)
			}
			if !dialClosed(f.addr) {
				t.Fatalf("invalid config %s bound a listener", tc.name)
			}
		})
	}
	f.gw.cfg.PublicGateway = original
	assertDirectMessagingWorks(t, f, "direct after invalid gateway configuration matrix")
}

func TestPublicGatewayDisablementDrillRevokeRestore(t *testing.T) {
	f := newGatewayTestFixture(t)
	if status := f.gw.evaluatePublicGateway(); status.State != "listening" {
		t.Fatalf("start status = %+v", status)
	}
	if code, resp := f.send(t, 100, "before revocation", "55555555-5555-4555-8555-555555555555"); code != http.StatusOK {
		t.Fatalf("send before revocation = %d (%s)", code, resp)
	}
	if rows := gatewayOutboxRows(f.gw, true); len(rows) != 1 {
		t.Fatalf("rows before revocation = %d", len(rows))
	}

	// Revoke the caller in the registry. The reload loop must deny new
	// requests inside the documented window without stopping direct service.
	f.doc.Revision++
	f.doc.Callers[0].Enabled = false
	writeRegistryDoc(t, f.registryPath, f.doc)
	deadline := time.Now().Add(4 * time.Second)
	denied := false
	for nonce := uint64(101); time.Now().Before(deadline); nonce++ {
		code, _ := f.send(t, nonce, "during revocation", "66666666-6666-4666-8666-666666666666")
		if code == http.StatusUnauthorized {
			denied = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !denied {
		t.Fatal("revoked caller was not denied within the configured reload window")
	}
	// A request accepted before the reload tick is queued, as documented; once
	// the denial is effective no further rejected request may add a row.
	rowsAfterDenial := len(gatewayOutboxRows(f.gw, true))
	if rowsAfterDenial < 1 {
		t.Fatalf("pre-revocation accepted row disappeared")
	}
	for nonce := uint64(150); nonce < 153; nonce++ {
		if code, _ := f.send(t, nonce, "rejected during revocation", "88888888-8888-4888-8888-888888888888"); code != http.StatusUnauthorized {
			t.Fatalf("revoked caller request status = %d, want 401", code)
		}
	}
	if rows := gatewayOutboxRows(f.gw, true); len(rows) != rowsAfterDenial {
		t.Fatalf("revoked requests changed outbox rows from %d to %d", rowsAfterDenial, len(rows))
	}
	assertDirectMessagingWorks(t, f, "direct while caller revoked")

	// Restore the caller at a higher revision. New acceptance resumes; the
	// already queued row stays in the outbox (revocation is not recall).
	f.doc.Revision++
	f.doc.Callers[0].Enabled = true
	writeRegistryDoc(t, f.registryPath, f.doc)
	deadline = time.Now().Add(4 * time.Second)
	accepted := false
	for nonce := uint64(200); time.Now().Before(deadline); nonce++ {
		code, resp := f.send(t, nonce, "after restore", "77777777-7777-4777-8777-777777777777")
		if code == http.StatusOK {
			if parseGatewayNativeID(t, resp) == "" {
				t.Fatal("restored acceptance returned no native id")
			}
			accepted = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !accepted {
		t.Fatal("restored caller was not accepted within the configured reload window")
	}
	if rows := gatewayOutboxRows(f.gw, true); len(rows) != rowsAfterDenial+1 {
		t.Fatalf("rows after restore = %d, want %d (queued rows retained)", len(rows), rowsAfterDenial+1)
	}
}

func newFullGatewayDaemonFixture(t *testing.T) *gatewayTestFixture {
	t.Helper()
	k := newRotKeys(t)
	dir := t.TempDir()
	listen := freeAddr(t)
	cfg := &config.Config{
		NodeID: "a", Listen: listen, Advertise: "https://" + listen,
		APIAddr: "127.0.0.1:0", CoordinatorKey: k.capPub, MateKey: k.matePub, RecoveryKey: k.recPub,
	}
	if err := config.Init(dir, cfg); err != nil {
		t.Fatal(err)
	}
	keys, err := identity.Init(dir, "a")
	if err != nil {
		t.Fatal(err)
	}
	agentKey, err := identity.CreateAgentKey(dir, "a", "gateway")
	if err != nil {
		t.Fatal(err)
	}
	bKeys, err := identity.Init(t.TempDir(), "b")
	if err != nil {
		t.Fatal(err)
	}
	bListen := freeAddr(t)
	for bListen == listen {
		bListen = freeAddr(t)
	}
	agentPub := agentKey.Sign.Public().(ed25519.PublicKey)
	pub := keys.Public()
	entryA := roster.Node{
		ID: pub.ID, SignKey: pub.SignKey, EncKey: pub.EncKey, TLSSPKI: pub.TLSSPKI,
		Listen: []string{"https://" + listen}, Agents: []string{"gateway"},
		AgentKeys: map[string]string{"gateway": identity.SignKeyString(agentPub)},
	}
	bpub := bKeys.Public()
	entryB := roster.Node{
		ID: bpub.ID, SignKey: bpub.SignKey, EncKey: bpub.EncKey, TLSSPKI: bpub.TLSSPKI,
		Listen: []string{"https://" + bListen},
	}
	raw, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{entryA, entryB}},
		[]roster.Signer{{KeyID: roster.KeyCaptain, Key: k.cap}, {KeyID: roster.KeyMate, Key: k.mate}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := cfg.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := rs.Install(raw, nil); err != nil || !ok {
		t.Fatalf("install daemon roster: ok=%v err=%v", ok, err)
	}

	for _, d := range []string{"gateway", "gateway/tls", "state/gateway/replay"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rootsPath := filepath.Join(dir, "gateway", "tls", "trust-roots.pem")
	writeTLSForTest(t,
		filepath.Join(dir, "gateway", "tls", "server.crt"),
		filepath.Join(dir, "gateway", "tls", "server.key"),
		rootsPath)

	callerPub, callerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	keyID := "caller-key-1"
	dest := publicgateway.Destination{Node: "b"}
	limits := config.DefaultPublicGatewayLimits()
	limits.RateUnauthenticatedPerSourcePerMin = 600
	limits.BurstUnauthenticatedPerSource = 50
	gwCfg := config.PublicGatewayConfig{
		SchemaVersion: config.PublicGatewaySchemaVersion,
		Enabled:       true,
		GatewayID:     "gateway-a",
		Listen:        freeAddr(t),
		AdvertiseURL:  "https://gw.example.test/",
		AllowedHosts:  []string{"gw.example.test"},
		GatewayAgent:  "gateway",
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
		Revocation: config.PublicGatewayRevocation{ReloadIntervalSeconds: 5, MaxStalenessSeconds: 30},
		Limits:     limits,
		Audit:      config.PublicGatewayAuditConfig{Enabled: true, EventStream: "gateway", FailClosedOnUnavailable: true},
	}
	for gwCfg.Listen == listen || gwCfg.Listen == bListen {
		gwCfg.Listen = freeAddr(t)
	}
	doc := publicgateway.RegistryFile{
		SchemaVersion: 1, Revision: 1,
		Callers: []publicgateway.RegistryCaller{{
			CallerID: "caller-one", GatewayAgent: "gateway", Enabled: true,
			Keys: []publicgateway.RegistryKey{{
				KeyID: keyID, PublicKey: base64.StdEncoding.EncodeToString(callerPub),
				Enabled: true, Revoked: false,
				NotBefore: now.Add(-time.Hour).Format(gatewayTestTimestamp),
				NotAfter:  now.Add(24 * time.Hour).Format(gatewayTestTimestamp),
			}},
			AllowedDestinations: []publicgateway.Destination{dest},
			DefaultDestination:  &dest,
			Limits: publicgateway.CallerLimits{
				RatePerMinute: 60, Burst: 10, MaxInflight: 2,
				MaxTextBytes: 8192, MaxPending: 50, MaxDeadlineSeconds: 3600,
			},
		}},
	}
	registryPath := filepath.Join(dir, "gateway", "callers.json")
	writeRegistryDoc(t, registryPath, doc)
	rewriteConfig(t, dir, func(c *config.Config) { c.PublicGateway = gwCfg })
	f := &gatewayTestFixture{
		cfg: gwCfg, addr: gwCfg.Listen, doc: doc, registryPath: registryPath,
		callerPriv: callerPriv, callerKeyID: keyID, rootsPath: rootsPath, dir: dir,
	}
	f.client = newGatewayTestClient(t, rootsPath, gwCfg.Listen)
	return f
}

func TestPublicGatewayDaemonGracefulShutdownAndDisabledRestartBindsNothing(t *testing.T) {
	f := newFullGatewayDaemonFixture(t)
	dir := f.dir
	d := startDaemonForTest(t, dir)
	d.waitForFile(ReadyPath(dir), 10*time.Second)
	if dialClosed(f.addr) {
		t.Fatalf("enabled public_gateway did not bind its listener")
	}
	code, resp := f.do(t, f.signedRequest(t, 1, gatewayRequestBodyTo("daemon accepted", "99999999-9999-4999-8999-999999999999", "b")))
	if code != http.StatusOK {
		t.Fatalf("signed request to daemon gateway = %d (%s), want 200", code, resp)
	}
	if err := d.stop(); err != nil {
		t.Fatalf("daemon stop: %v", err)
	}
	if !dialClosed(f.addr) {
		t.Fatal("daemon context cancellation did not close the gateway listener")
	}
	audit := readIfExists(t, filepath.Join(dir, "log", "gateway.jsonl"))
	for _, want := range []string{"gateway_enabled", "gateway_listener_started", "gateway_listener_stopped", "gateway_disabled"} {
		if !strings.Contains(audit, want) {
			t.Fatalf("gateway audit stream lacks %q: %s", want, audit)
		}
	}
	logBefore := readIfExists(t, filepath.Join(dir, "log", "a2a.log"))
	gatewayLogCount := strings.Count(logBefore, "public A2A gateway")

	rewriteConfig(t, dir, func(c *config.Config) { c.PublicGateway.Enabled = false })
	d2 := startDaemonForTest(t, dir)
	d2.waitForFile(ReadyPath(dir), 10*time.Second)
	if !dialClosed(f.addr) {
		t.Fatal("restart with public_gateway disabled bound a listener")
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
	if rec.APIAddr == "" || dialClosed(rec.APIAddr) {
		t.Fatalf("direct local API %q did not start with public_gateway disabled", rec.APIAddr)
	}
	if rec.Listen == "" || dialClosed(rec.Listen) {
		t.Fatalf("direct peer listener %q did not start with public_gateway disabled", rec.Listen)
	}
	logAfter := readIfExists(t, filepath.Join(dir, "log", "a2a.log"))
	if got := strings.Count(logAfter, "public A2A gateway"); got != gatewayLogCount {
		t.Fatalf("disabled public_gateway wrote gateway log noise (count %d -> %d)", gatewayLogCount, got)
	}
	if err := d2.stop(); err != nil {
		t.Fatalf("second daemon stop: %v", err)
	}
}

func TestPublicGatewayAbsentConfigurationDoesNothingAndDirectNodeServes(t *testing.T) {
	dir := batch29Node(t, freeAddr(t))
	d := startDaemonForTest(t, dir)
	d.waitForFile(ReadyPath(dir), 10*time.Second)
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
			t.Fatalf("%s listener %q did not start with absent public_gateway config", name, addr)
		}
	}
	if logs := readIfExists(t, filepath.Join(dir, "log", "a2a.log")); strings.Contains(logs, "public A2A gateway") {
		t.Fatalf("absent public_gateway wrote gateway log noise: %s", logs)
	}
	if audit := readIfExists(t, filepath.Join(dir, "log", "audit.log")); strings.Contains(audit, "gateway_") {
		t.Fatalf("absent public_gateway wrote gateway audit noise: %s", audit)
	}
	if err := d.stop(); err != nil {
		t.Fatalf("daemon stop: %v", err)
	}
}

func TestPublicGatewayTLSRefusesPlaintextAndManagementRoutes(t *testing.T) {
	f := newGatewayTestFixture(t)
	if status := f.gw.evaluatePublicGateway(); status.State != "listening" {
		t.Fatalf("start status = %+v", status)
	}
	// A plaintext HTTP request on the TLS port is not an admitted gateway
	// request and creates no outbox row.
	conn, err := net.DialTimeout("tcp", f.addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(conn, "POST /rpc HTTP/1.1\r\nHost: gw.example.test\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
	reply, _ := io.ReadAll(io.LimitReader(conn, 4096))
	_ = conn.Close()
	// The only acceptable response is Go's fixed HTTP/1.0 400 plaintext
	// rejection from the TLS server; any successful or application-level
	// protocol response means the public gateway handled the plaintext request.
	const plaintextRefusal = "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n"
	if len(reply) > 0 && string(reply) != plaintextRefusal {
		t.Fatalf("plaintext HTTP request received a protocol response on the TLS listener: %q", reply)
	}
	if rows := gatewayOutboxRows(f.gw, true); len(rows) != 0 {
		t.Fatalf("plaintext attempt created %d outbox row(s)", len(rows))
	}

	// No local management, operator, inbox, ack, stop, or legacy route is
	// reachable through the public listener.
	paths := []string{
		"/", "/local/v1/send", "/local/v1/inbox", "/local/v1/ack", "/local/v1/complete",
		"/local/v1/stop", "/local/v1/status", "/local/v1/health", "/local/v1/peers",
		"/local/v1/credentials/issue", "/local/v1/roster", "/local/v1/keys",
		"/local/v1/agents", "/admin", "/metrics", "/healthz",
		"/.well-known/agent-card.json", "/.well-known/agent.json", "/test/ingress",
	}
	for _, path := range paths {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			var body io.Reader
			if method == http.MethodPost {
				body = strings.NewReader(`{}`)
			}
			req, err := http.NewRequest(method, "https://gw.example.test"+path, body)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = "gw.example.test"
			code, resp := f.do(t, req)
			if code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
				t.Fatalf("%s %s reached public listener with status %d (%s)", method, path, code, resp)
			}
		}
	}
	if rows := gatewayOutboxRows(f.gw, true); len(rows) != 0 {
		t.Fatalf("management route attempt created %d outbox row(s)", len(rows))
	}
}

func TestPublicGatewayReverseProxyRequiresTrustedSourceAndHTTPSAssertion(t *testing.T) {
	t.Run("trusted loopback proxy", func(t *testing.T) {
		f := newGatewayTestFixture(t)
		cfg := f.cfg
		cfg.TLS = config.PublicGatewayTLSConfig{Mode: "reverse_proxy"}
		cfg.Proxy = config.PublicGatewayProxyConfig{
			TrustedCIDRs: []string{"127.0.0.1/32"}, RequireHTTPSForwardedProto: true,
		}
		f.gw.cfg.PublicGateway = cfg
		if status := f.gw.evaluatePublicGateway(); status.State != "listening" {
			t.Fatalf("reverse_proxy start status = %+v", status)
		}
		plain := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, f.addr)
				},
				DisableKeepAlives: true,
			},
		}
		req := f.signedRequest(t, 30, gatewayRequestBody("via proxy", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"))
		req.URL.Scheme = "http"
		req.Host = "gw.example.test"
		req.Header.Set("X-Forwarded-Proto", "https")
		res, err := plain.Do(req)
		if err != nil {
			t.Fatalf("proxy request: %v", err)
		}
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("trusted proxy request status = %d (%s), want 200", res.StatusCode, body)
		}
		// The same source without the HTTPS assertion is refused before auth.
		req2 := f.signedRequest(t, 31, gatewayRequestBody("no proto", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"))
		req2.URL.Scheme = "http"
		req2.Host = "gw.example.test"
		res2, err := plain.Do(req2)
		if err != nil {
			t.Fatalf("proxy request without assertion: %v", err)
		}
		body2, _ := io.ReadAll(res2.Body)
		_ = res2.Body.Close()
		if res2.StatusCode != http.StatusForbidden {
			t.Fatalf("proxy request without HTTPS assertion = %d (%s), want 403", res2.StatusCode, body2)
		}
		if rows := gatewayOutboxRows(f.gw, true); len(rows) != 1 {
			t.Fatalf("proxy rows = %d, want 1", len(rows))
		}
	})

	t.Run("source outside trusted cidr", func(t *testing.T) {
		f := newGatewayTestFixture(t)
		cfg := f.cfg
		cfg.TLS = config.PublicGatewayTLSConfig{Mode: "reverse_proxy"}
		cfg.Proxy = config.PublicGatewayProxyConfig{
			TrustedCIDRs: []string{"192.0.2.0/24"}, RequireHTTPSForwardedProto: true,
		}
		f.gw.cfg.PublicGateway = cfg
		if status := f.gw.evaluatePublicGateway(); status.State != "listening" {
			t.Fatalf("reverse_proxy start status = %+v", status)
		}
		plain := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, f.addr)
				},
				DisableKeepAlives: true,
			},
		}
		req := f.signedRequest(t, 40, gatewayRequestBody("untrusted", "cccccccc-cccc-4ccc-8ccc-cccccccccccc"))
		req.URL.Scheme = "http"
		req.Host = "gw.example.test"
		req.Header.Set("X-Forwarded-Proto", "https")
		res, err := plain.Do(req)
		if err != nil {
			t.Fatalf("untrusted proxy request: %v", err)
		}
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("untrusted source status = %d (%s), want 403", res.StatusCode, body)
		}
		if rows := gatewayOutboxRows(f.gw, true); len(rows) != 0 {
			t.Fatalf("untrusted proxy source created %d outbox row(s)", len(rows))
		}
	})
}

func TestPublicGatewayAuditUnavailableFailsClosedBeforeOutbox(t *testing.T) {
	f := newGatewayTestFixture(t)
	if status := f.gw.evaluatePublicGateway(); status.State != "listening" {
		t.Fatalf("start status = %+v", status)
	}
	streamPath := filepath.Join(f.gw.dataDir, "log", "gateway.jsonl")
	if _, err := os.Stat(streamPath); err != nil {
		t.Fatalf("gateway audit stream was not opened at start: %v", err)
	}
	if err := os.Remove(streamPath); err != nil {
		t.Fatal(err)
	}
	code, resp := f.send(t, 50, "audit unavailable text", "dddddddd-dddd-4ddd-8ddd-dddddddddddd")
	if code != http.StatusServiceUnavailable {
		t.Fatalf("send with audit unavailable = %d (%s), want 503", code, resp)
	}
	if rows := gatewayOutboxRows(f.gw, true); len(rows) != 0 {
		t.Fatalf("audit-unavailable send created %d outbox row(s)", len(rows))
	}
}

func TestPublicGatewayPreAuthRejectionsAreRateLimitedAndAggregated(t *testing.T) {
	for _, tc := range []struct {
		name          string
		allowedStatus int
		request       func(t *testing.T) *http.Request
	}{
		{
			name: "transport refusal", allowedStatus: http.StatusForbidden,
			request: func(t *testing.T) *http.Request {
				body := gatewayRequestBody("pre-auth transport burst", "11111111-1111-4111-8111-111111111111")
				req, err := http.NewRequest(http.MethodPost, "https://evil.example.test/rpc", bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				req.Host = "evil.example.test"
				req.Header.Set("Content-Type", "application/json")
				return req
			},
		},
		{
			name: "contract refusal", allowedStatus: http.StatusBadRequest,
			request: func(t *testing.T) *http.Request {
				body := gatewayRequestBody("pre-auth contract burst", "22222222-2222-4222-8222-222222222222")
				req, err := http.NewRequest(http.MethodPost, "https://gw.example.test/rpc", bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				req.Host = "gw.example.test"
				return req
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGatewayTestFixture(t)
			limits := f.cfg.Limits
			limits.RateUnauthenticatedPerSourcePerMin = 2
			limits.BurstUnauthenticatedPerSource = 2
			f.cfg.Limits = limits
			f.gw.cfg.PublicGateway = f.cfg
			if status := f.gw.evaluatePublicGateway(); status.State != "listening" {
				t.Fatalf("start status = %+v", status)
			}
			const attempts = 20
			allowed, throttled := 0, 0
			for i := 0; i < attempts; i++ {
				code, resp := f.do(t, tc.request(t))
				switch code {
				case tc.allowedStatus:
					allowed++
				case http.StatusTooManyRequests:
					throttled++
				default:
					t.Fatalf("attempt %d status = %d (%s), want %d or 429", i, code, resp, tc.allowedStatus)
				}
			}
			if allowed != 2 || throttled != attempts-2 {
				t.Fatalf("pre-auth burst allowed=%d throttled=%d, want allowed=2 throttled=%d", allowed, throttled, attempts-2)
			}
			if rows := gatewayOutboxRows(f.gw, true); len(rows) != 0 {
				t.Fatalf("pre-auth burst created %d outbox row(s)", len(rows))
			}

			f.gw.stopPublicGatewayWithTimeout(5 * time.Second)
			raw := readIfExists(t, filepath.Join(f.gw.dataDir, "log", "gateway.jsonl"))
			decisions := 0
			var total uint64
			aggregated := false
			for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
				if line == "" {
					continue
				}
				var ev publicgateway.AuditEvent
				if err := json.Unmarshal([]byte(line), &ev); err != nil {
					t.Fatalf("decode gateway audit line: %v", err)
				}
				if ev.Event != publicgateway.AuditEventRequestDecision {
					continue
				}
				decisions++
				total += ev.Count
				if ev.Count > 1 {
					aggregated = true
				}
				if ev.SourceAddress != "127.0.0.1" {
					t.Fatalf("pre-auth refusal missing peer attribution: %+v", ev)
				}
				if ev.Count == 0 || ev.FirstEventTime == "" || ev.LastEventTime == "" {
					t.Fatalf("pre-auth refusal missing aggregate metadata: %+v", ev)
				}
			}
			if decisions == 0 || decisions >= attempts/2 || !aggregated {
				t.Fatalf("pre-auth burst produced %d durable decision records for %d attempts (aggregated=%v)",
					decisions, attempts, aggregated)
			}
			if total != attempts {
				t.Fatalf("aggregated pre-auth refusal count = %d, want %d", total, attempts)
			}
		})
	}
}

func TestPublicGatewayAgentCardAndCORSContract(t *testing.T) {
	f := newGatewayTestFixture(t)
	cfg := f.cfg
	cfg.Card = config.PublicGatewayCardConfig{Enabled: true, Name: "Public Gateway"}
	f.cfg = cfg
	f.gw.cfg.PublicGateway = cfg
	if status := f.gw.evaluatePublicGateway(); status.State != "listening" {
		t.Fatalf("start status = %+v", status)
	}
	req, err := http.NewRequest(http.MethodGet, "https://gw.example.test"+publicgateway.GatewayCardPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "gw.example.test"
	code, body := f.do(t, req)
	if code != http.StatusOK {
		t.Fatalf("agent card status = %d (%s)", code, body)
	}
	text := string(body)
	for _, want := range []string{`"protocolVersion":"1.0"`, `"name":"Public Gateway"`, `"message/send"`, `"url":"https://gw.example.test/"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("agent card lacks %s: %s", want, text)
		}
	}
	for _, unwanted := range []string{"gateway-a", "caller-one", "worker", "dataDir", "keys/"} {
		if strings.Contains(text, unwanted) {
			t.Fatalf("agent card leaked %q: %s", unwanted, text)
		}
	}
	// Host mismatch is refused before the card is served.
	badHost, err := http.NewRequest(http.MethodGet, "https://evil.example/"+strings.TrimPrefix(publicgateway.GatewayCardPath, "/"), nil)
	if err != nil {
		t.Fatal(err)
	}
	badHost.Host = "evil.example"
	if code, _ := f.do(t, badHost); code != http.StatusForbidden {
		t.Fatalf("host mismatch card status = %d, want 403", code)
	}

	preflight, err := http.NewRequest(http.MethodOptions, "https://gw.example.test/rpc", nil)
	if err != nil {
		t.Fatal(err)
	}
	preflight.Host = "gw.example.test"
	preflight.Header.Set("Origin", "https://app.example.test")
	preflight.Header.Set("Access-Control-Request-Method", "POST")
	res, err := f.client.Do(preflight)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusNoContent ||
		res.Header.Get("Access-Control-Allow-Origin") != "https://app.example.test" ||
		res.Header.Get("Access-Control-Allow-Methods") != "POST, OPTIONS" ||
		!strings.Contains(res.Header.Get("Access-Control-Allow-Headers"), publicgateway.HeaderKey) ||
		res.Header.Get("Vary") != "Origin" ||
		res.Header.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("preflight status=%d headers=%v", res.StatusCode, res.Header)
	}
	denied, err := http.NewRequest(http.MethodOptions, "https://gw.example.test/rpc", nil)
	if err != nil {
		t.Fatal(err)
	}
	denied.Host = "gw.example.test"
	denied.Header.Set("Origin", "https://other.example.test")
	denied.Header.Set("Access-Control-Request-Method", "POST")
	if code, _ := f.do(t, denied); code != http.StatusForbidden {
		t.Fatalf("disallowed origin preflight status = %d, want 403", code)
	}
}

func TestPublicGatewayRegistryReloadFailureFailsClosedAndRecovers(t *testing.T) {
	f := newGatewayTestFixture(t)
	if status := f.gw.evaluatePublicGateway(); status.State != "listening" {
		t.Fatalf("start status = %+v", status)
	}
	if err := os.WriteFile(f.registryPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(4 * time.Second)
	stale := false
	for time.Now().Before(deadline) {
		status := f.gw.PublicGatewayStatus()
		if status.State == "unavailable" && status.Code == "registry_unavailable" {
			stale = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !stale {
		t.Fatalf("unreadable registry was not reported in safe status: %+v", f.gw.PublicGatewayStatus())
	}
	audit := readIfExists(t, filepath.Join(f.gw.dataDir, "log", "gateway.jsonl"))
	if !strings.Contains(audit, "gateway_registry_reload_failed") {
		t.Fatalf("registry reload failure was not audited: %s", audit)
	}
	code, resp := f.send(t, 60, "registry stale text", "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")
	if code != http.StatusServiceUnavailable {
		t.Fatalf("send with stale registry = %d (%s), want 503", code, resp)
	}
	if rows := gatewayOutboxRows(f.gw, true); len(rows) != 0 {
		t.Fatalf("stale registry request created %d outbox row(s)", len(rows))
	}

	writeRegistryDoc(t, f.registryPath, f.doc)
	deadline = time.Now().Add(4 * time.Second)
	recovered := false
	for time.Now().Before(deadline) {
		if f.gw.PublicGatewayStatus().State == "listening" {
			recovered = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !recovered {
		t.Fatalf("restored registry did not restore listening status: %+v", f.gw.PublicGatewayStatus())
	}
	audit = readIfExists(t, filepath.Join(f.gw.dataDir, "log", "gateway.jsonl"))
	if !strings.Contains(audit, "gateway_registry_reloaded") {
		t.Fatalf("registry reload recovery was not audited: %s", audit)
	}
	code, resp = f.send(t, 61, "registry recovered text", "ffffffff-ffff-4fff-8fff-ffffffffffff")
	if code != http.StatusOK {
		t.Fatalf("send after registry recovery = %d (%s), want 200", code, resp)
	}
	if rows := gatewayOutboxRows(f.gw, true); len(rows) != 1 {
		t.Fatalf("recovered request rows = %d, want 1", len(rows))
	}
}
