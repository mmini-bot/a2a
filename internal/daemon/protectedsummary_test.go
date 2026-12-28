package daemon

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/localapi"
)

func TestProtectedSummaryLocalAPIReadOnlyAuthAndSchema(t *testing.T) {
	_, b, _, _ := receiptNodes(t)
	api := newProtectionAPI(t, b)
	get := func(token string, want int) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/local/v1/protected/summary", nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		api.mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("summary token=%q status=%d want %d body=%s", token, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	if body := get("", 401); !strings.Contains(body, "UNAUTHORIZED") {
		t.Fatalf("no-token body = %s", body)
	}
	if body := get(api.agent, 403); !strings.Contains(body, localapi.CodeAgentScope) {
		t.Fatalf("agent-token body = %s", body)
	}
	// No protected directory is created by reading the summary.
	if _, err := os.Lstat(filepath.Join(b.dataDir, "protected")); err == nil {
		t.Skip("fixture already has protected artifacts")
	}
	body := get(api.operator, 200)
	var sum struct {
		Mode      string         `json:"mode"`
		Ready     *bool          `json:"ready"`
		Stores    map[string]any `json:"stores"`
		Readiness *struct {
			Mode string `json:"mode"`
		} `json:"readiness"`
	}
	if err := json.Unmarshal([]byte(body), &sum); err != nil {
		t.Fatalf("summary JSON: %v\n%s", err, body)
	}
	if sum.Mode != "unprovisioned" || sum.Ready == nil || !*sum.Ready || sum.Readiness == nil || sum.Readiness.Mode != "unprovisioned" {
		t.Fatalf("summary = %s", body)
	}
	if _, err := os.Lstat(filepath.Join(b.dataDir, "protected")); err == nil {
		t.Fatal("summary endpoint created protected storage")
	}
	if strings.Contains(body, "PRIVATE KEY") {
		t.Fatal("summary endpoint leaked private key material")
	}
}

// Sentinel coverage: API responses (auth failures, authorization refusal, the
// summary body and internal failure) must never carry token or key material.
func TestProtectedSummaryAPISentinelCoverage(t *testing.T) {
	_, b, _, _ := receiptNodes(t)
	api := newProtectionAPI(t, b)
	secrets := []string{api.operator, api.agent}
	for _, path := range []string{
		filepath.Join(b.dataDir, "keys", "node.ed25519"),
		filepath.Join(b.dataDir, "run", "agents", "worker.token"),
	} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read secret fixture %s: %v", path, err)
		}
		secrets = append(secrets, string(raw), strings.TrimSpace(string(raw)))
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if len(line) >= 24 && !strings.HasPrefix(line, "-----") {
				secrets = append(secrets, line[:24])
			}
		}
	}
	get := func(token string, want int) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/local/v1/protected/summary", nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		api.mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("summary token=%q status=%d want %d body=%s", token, w.Code, want, w.Body.String())
		}
		body := w.Body.String()
		for _, s := range secrets {
			if s != "" && strings.Contains(body, s) {
				t.Fatalf("summary API response (status %d) leaked sentinel %q: %s", want, s, body)
			}
		}
		return body
	}
	_ = get("", 401)
	_ = get(api.agent, 403)
	_ = get(api.operator, 200)
	// A broken configuration makes the handler fail internally; the API error
	// must remain generic and carry no secret.
	if err := os.WriteFile(filepath.Join(b.dataDir, "config.json"), []byte("{broken config"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = get(api.operator, 500)
}
