package publicgateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/config"
)

func newContractFixture(t *testing.T) (*fixture, *RequestContract) {
	t.Helper()
	f := newFixture(t)
	c, err := NewRequestContract(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	return f, c
}

func contractRequest(method, target string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, target, body)
	r.Header.Set("Content-Type", "application/json")
	return r
}

func TestRequestContractRoutesAndMethods(t *testing.T) {
	f, c := newContractFixture(t)
	allowedOrigin := f.cfg.AllowedOrigins[0]

	valid := contractRequest(http.MethodPost, "/rpc", strings.NewReader(`{}`))
	if route, apiErr := c.Check(valid); apiErr != nil || route != RouteRPC {
		t.Fatalf("valid POST /rpc = %q, %v", route, apiErr)
	}
	preflight := httptest.NewRequest(http.MethodOptions, "/rpc", nil)
	preflight.Header.Set("Origin", allowedOrigin)
	if route, apiErr := c.Check(preflight); apiErr != nil || route != RoutePreflight {
		t.Fatalf("valid preflight = %q, %v", route, apiErr)
	}
	preflightBad := httptest.NewRequest(http.MethodOptions, "/rpc", nil)
	if _, apiErr := c.Check(preflightBad); apiErr == nil || apiErr.Status != 403 || apiErr.Code != ErrorCodeForbidden {
		t.Fatalf("missing origin preflight = %v", apiErr)
	}
	preflightBad.Header.Set("Origin", "https://evil.example.test")
	if _, apiErr := c.Check(preflightBad); apiErr == nil || apiErr.Status != 403 {
		t.Fatalf("disallowed origin preflight = %v", apiErr)
	}

	tests := []struct {
		name   string
		method string
		target string
		status int
	}{
		{"get rpc method not allowed", http.MethodGet, "/rpc", 405},
		{"put rpc method not allowed", http.MethodPut, "/rpc", 405},
		{"lowercase post not canonical", "post", "/rpc", 405},
		{"legacy root alias", http.MethodPost, "/", 404},
		{"legacy agent json alias", http.MethodGet, "/.well-known/agent.json", 404},
		{"trailing slash", http.MethodPost, "/rpc/", 404},
		{"double slash", http.MethodPost, "//rpc", 404},
		{"uppercase path", http.MethodPost, "/RPC", 404},
		{"query on rpc", http.MethodPost, "/rpc?x=1", 400},
		{"empty query on rpc", http.MethodPost, "/rpc?", 400},
		{"query on unknown", http.MethodGet, "/local/v1/health?x=1", 400},
		{"fragment target", http.MethodPost, "/rpc#frag", 400},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var body io.Reader
			if tc.method == http.MethodPost {
				body = strings.NewReader(`{}`)
			}
			r := contractRequest(tc.method, tc.target, body)
			route, apiErr := c.Check(r)
			if route == RouteRPC || route == RouteAgentCard || route == RoutePreflight {
				t.Fatalf("unexpected route %q", route)
			}
			if apiErr == nil || apiErr.Status != tc.status {
				t.Fatalf("status = %v, want %d", apiErr, tc.status)
			}
			if strings.Contains(apiErr.Message, tc.target) || strings.Contains(apiErr.Error(), tc.target) {
				t.Fatalf("error reflected target: %v", apiErr)
			}
		})
	}
}

func TestRequestContractPreflightAndCORSContract(t *testing.T) {
	f, c := newContractFixture(t)
	allowedOrigin := f.cfg.AllowedOrigins[0]
	preflight := httptest.NewRequest(http.MethodOptions, "/rpc", nil)
	preflight.Header.Set("Origin", allowedOrigin)
	preflight.Header.Set("Access-Control-Request-Method", http.MethodPost)
	preflight.Header.Set("Access-Control-Request-Headers", HeaderKey+", "+HeaderTimestamp+", "+HeaderNonce+", "+HeaderSignature+", content-type")
	if route, apiErr := c.Check(preflight); apiErr != nil || route != RoutePreflight {
		t.Fatalf("valid preflight = %q, %v", route, apiErr)
	}
	// A preflight carries no gateway auth headers or body and is only a route
	// classification, never an authenticated RPC admission.
	if route, apiErr := c.Check(preflight); route == RouteRPC || apiErr != nil {
		t.Fatalf("preflight became an RPC route: %q, %v", route, apiErr)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*http.Request)
		status int
	}{
		{"method GET rejected", func(r *http.Request) {
			r.Header.Set("Access-Control-Request-Method", http.MethodGet)
		}, 400},
		{"method HEAD rejected", func(r *http.Request) {
			r.Header.Set("Access-Control-Request-Method", http.MethodHead)
		}, 400},
		{"missing origin", func(r *http.Request) {
			r.Header.Del("Origin")
		}, 403},
		{"disallowed origin", func(r *http.Request) {
			r.Header.Set("Origin", "https://evil.example.test")
		}, 403},
		{"duplicate origin", func(r *http.Request) {
			r.Header.Add("Origin", allowedOrigin)
		}, 403},
		{"wildcard origin", func(r *http.Request) {
			r.Header.Set("Origin", "*")
		}, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodOptions, "/rpc", nil)
			r.Header.Set("Origin", allowedOrigin)
			tc.mutate(r)
			route, apiErr := c.Check(r)
			if route != "" || apiErr == nil || apiErr.Status != tc.status {
				t.Fatalf("preflight = %q, %v; want status %d", route, apiErr, tc.status)
			}
		})
	}
	query := httptest.NewRequest(http.MethodOptions, "/rpc?x=1", nil)
	query.Header.Set("Origin", allowedOrigin)
	if route, apiErr := c.Check(query); route != "" || apiErr == nil || apiErr.Status != 400 {
		t.Fatalf("query preflight = %q, %v", route, apiErr)
	}
}

func TestRequestContractManagementPathsDenied(t *testing.T) {
	_, c := newContractFixture(t)
	paths := []string{
		"/local/v1/send", "/local/v1/inbox", "/local/v1/ack", "/local/v1/complete",
		"/local/v1/stop", "/local/v1/status", "/local/v1/health", "/local/v1/peers",
		"/local/v1/credentials/issue", "/local/v1/credentials/revoke", "/local/v1/credentials/check",
		"/local/v1/roster", "/local/v1/keys", "/local/v1/agents", "/local/v1/agents/keygen",
		"/local/v1/blob/put", "/local/v1/blob/get", "/local/v1/relay", "/local/v1/delegation/grant",
		"/local/v1/delegation/record", "/local/v1/whoami", "/test/ingress", "/test/reset",
		"/admin", "/admin/keys", "/metrics", "/healthz",
	}
	methods := []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodOptions}
	for _, path := range paths {
		for _, method := range methods {
			var body io.Reader
			if method == http.MethodPost || method == http.MethodPut {
				body = strings.NewReader(`{}`)
			}
			r := contractRequest(method, path, body)
			if method == http.MethodOptions {
				r.Header.Set("Origin", "https://app.example.test")
			}
			route, apiErr := c.Check(r)
			if route != "" {
				t.Fatalf("%s %s reached route %q", method, path, route)
			}
			if apiErr == nil || apiErr.Status != 404 || apiErr.Code != ErrorCodeNotFound {
				t.Fatalf("%s %s = %v; want not found", method, path, apiErr)
			}
			if strings.Contains(apiErr.Message, "local") || strings.Contains(apiErr.Message, "admin") {
				t.Fatalf("error leaked route text: %v", apiErr)
			}
		}
	}
}

func TestRequestContractCardRoute(t *testing.T) {
	f, c := newContractFixture(t)
	r := httptest.NewRequest(http.MethodGet, GatewayCardPath, nil)
	if _, apiErr := c.Check(r); apiErr == nil || apiErr.Status != 404 {
		t.Fatalf("disabled card = %v, want 404", apiErr)
	}
	f.cfg.Card.Enabled = true
	f.cfg.Card.Name = "Gateway"
	c, err := NewRequestContract(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if route, apiErr := c.Check(r); apiErr != nil || route != RouteAgentCard {
		t.Fatalf("enabled card GET = %q, %v", route, apiErr)
	}
	post := httptest.NewRequest(http.MethodPost, GatewayCardPath, strings.NewReader(`{}`))
	post.Header.Set("Content-Type", "application/json")
	if _, apiErr := c.Check(post); apiErr == nil || apiErr.Status != 405 {
		t.Fatalf("card POST = %v, want 405", apiErr)
	}
}

func TestRequestContractHeadersAndBody(t *testing.T) {
	f, _ := newContractFixture(t)
	tests := []struct {
		name   string
		mutate func(*http.Request)
		limit  func(*config.PublicGatewayLimitsConfig)
		status int
	}{
		{"accept json", func(r *http.Request) { r.Header.Set("Accept", "application/json") }, nil, 0},
		{"accept wildcard", func(r *http.Request) { r.Header.Set("Accept", "*/*") }, nil, 0},
		{"accept json charset", func(r *http.Request) { r.Header.Set("Accept", "application/json; charset=utf-8") }, nil, 0},
		{"accept rejection", func(r *http.Request) { r.Header.Set("Accept", "text/plain") }, nil, 400},
		{"accept json q zero", func(r *http.Request) { r.Header.Set("Accept", "application/json;q=0, */*") }, nil, 400},
		{"accept malformed", func(r *http.Request) { r.Header.Set("Accept", "not a media range") }, nil, 400},
		{"content type charset parameter", func(r *http.Request) { r.Header.Set("Content-Type", "application/json; charset=utf-8") }, nil, 400},
		{"content type uppercase", func(r *http.Request) { r.Header.Set("Content-Type", "Application/JSON") }, nil, 400},
		{"content type missing", func(r *http.Request) { r.Header.Del("Content-Type") }, nil, 400},
		{"content type text", func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, nil, 400},
		{"content encoding identity", func(r *http.Request) { r.Header.Set("Content-Encoding", "identity") }, nil, 0},
		{"content encoding gzip", func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, nil, 400},
		{"content encoding multiple", func(r *http.Request) { r.Header.Set("Content-Encoding", "identity, gzip") }, nil, 400},
		{"transfer encoding gzip", func(r *http.Request) { r.Header.Set("Transfer-Encoding", "gzip") }, nil, 400},
		{"trailer header", func(r *http.Request) { r.Header.Set("Trailer", "X-Trailer") }, nil, 400},
		{"identity header caller", func(r *http.Request) { r.Header.Set("X-A2A-Caller", "c1") }, nil, 400},
		{"identity header agent", func(r *http.Request) { r.Header.Set("X-A2A-Agent", "operator") }, nil, 400},
		{"identity header admin", func(r *http.Request) { r.Header.Set("X-A2A-Admin", "true") }, nil, 400},
		{"forwarded identity remote user", func(r *http.Request) { r.Header.Set("X-Remote-User", "operator") }, nil, 400},
		{"forwarded identity authenticated user", func(r *http.Request) { r.Header.Set("X-Authenticated-User", "operator") }, nil, 400},
		{"bearer authorization", func(r *http.Request) { r.Header.Set("Authorization", "Bearer secret") }, nil, 400},
		{"unknown gateway auth header", func(r *http.Request) { r.Header.Set("X-A2A-Gateway-Admin", "1") }, nil, 400},
		{"empty gateway auth header", func(r *http.Request) { r.Header.Set(HeaderKey, "") }, nil, 400},
		{"duplicate gateway auth header", func(r *http.Request) {
			r.Header.Set(HeaderKey, "k1")
			r.Header.Add(HeaderKey, "k2")
		}, nil, 400},
		{"valid gateway auth headers", func(r *http.Request) {
			r.Header.Set(HeaderKey, "k1")
			r.Header.Set(HeaderTimestamp, "2026-12-26T12:00:00.000Z")
			r.Header.Set(HeaderNonce, strings.Repeat("a", 32))
			r.Header.Set(HeaderSignature, strings.Repeat("A", 88))
		}, nil, 0},
		{"disallowed origin on rpc", func(r *http.Request) { r.Header.Set("Origin", "https://evil.example.test") }, nil, 403},
		{"allowed origin on rpc", func(r *http.Request) { r.Header.Set("Origin", "https://app.example.test") }, nil, 0},
		{"header size bound", func(r *http.Request) { r.Header.Set("X-Filler", strings.Repeat("a", 20000)) }, nil, 413},
		{"declared body size bound", func(r *http.Request) {}, func(l *config.PublicGatewayLimitsConfig) { l.MaxBodyBytes = 2; l.MaxTextBytes = 2 }, 413},
		{"missing body", func(r *http.Request) { r.Body = nil }, nil, 400},
		{"invalid content length", func(r *http.Request) { r.ContentLength = -2 }, nil, 400},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := f.cfg
			if tc.limit != nil {
				tc.limit(&cfg.Limits)
			}
			cc, err := NewRequestContract(cfg)
			if err != nil {
				t.Fatal(err)
			}
			body := strings.NewReader(`{"x":"0123456789"}`)
			r := httptest.NewRequest(http.MethodPost, "/rpc", body)
			r.Header.Set("Content-Type", "application/json")
			tc.mutate(r)
			route, apiErr := cc.Check(r)
			if tc.status == 0 {
				if apiErr != nil || route != RouteRPC {
					t.Fatalf("unexpected refusal: route=%q err=%v", route, apiErr)
				}
				return
			}
			if apiErr == nil || apiErr.Status != tc.status || route != "" {
				t.Fatalf("status = %v, route=%q; want %d", apiErr, route, tc.status)
			}
		})
	}
}

func TestRequestContractDuplicateHeaderNameCaseInsensitive(t *testing.T) {
	_, c := newContractFixture(t)
	r := httptest.NewRequest(http.MethodPost, "/rpc", strings.NewReader(`{}`))
	r.Header["Content-Type"] = []string{"application/json"}
	r.Header["content-type"] = []string{"application/json"}
	if _, apiErr := c.Check(r); apiErr == nil || apiErr.Status != 400 {
		t.Fatalf("duplicate header = %v, want 400", apiErr)
	}
}

func TestRequestContractNonCanonicalEncodedPath(t *testing.T) {
	_, c := newContractFixture(t)
	r := httptest.NewRequest(http.MethodPost, "/rpc", strings.NewReader(`{}`))
	r.Header.Set("Content-Type", "application/json")
	r.URL.RawPath = "/%72pc"
	r.RequestURI = "/%72pc"
	if _, apiErr := c.Check(r); apiErr == nil || apiErr.Status != 400 {
		t.Fatalf("encoded path = %v, want 400", apiErr)
	}
	absolute := httptest.NewRequest(http.MethodPost, "/rpc", strings.NewReader(`{}`))
	absolute.Header.Set("Content-Type", "application/json")
	absolute.RequestURI = "http://example.test/rpc"
	if _, apiErr := c.Check(absolute); apiErr == nil || apiErr.Status != 400 {
		t.Fatalf("absolute target = %v, want 400", apiErr)
	}
}

func TestRequestContractDisabledGatewayReturnsNotFound(t *testing.T) {
	f, _ := newContractFixture(t)
	f.cfg.Enabled = false
	c, err := NewRequestContract(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := contractRequest(http.MethodPost, "/rpc", strings.NewReader(`{}`))
	if route, apiErr := c.Check(r); route != "" || apiErr == nil || apiErr.Status != 404 {
		t.Fatalf("disabled contract = %q, %v", route, apiErr)
	}
}
