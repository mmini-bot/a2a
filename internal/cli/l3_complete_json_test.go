package cli

// The responder reads `complete --json` to tell a refused completion (the row
// is still TAKEN) from a transport fault. That only works if the CLI prints the
// 422 status and code, while an adapter still sees exit 8 POLICY_REFUSED. The
// daemon side of the vocabulary is pinned in internal/daemon/l3_send_test.go.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompleteJSONShowsL3RefusalAndStaysExit8(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/local/v1/complete" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":   "L3_PAYLOAD_FORBIDDEN",
			"message": "completion of an L3 message carries one of the outcome codes",
		})
	}))
	defer server.Close()

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	addr := server.Listener.Addr().String()
	if err := os.WriteFile(filepath.Join(dir, "run", "api.addr"), []byte(addr+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run", "api.token"), []byte("test-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errs bytes.Buffer
	code := Run([]string{"complete", "m-l3", "--outcome", "done", "--text", "all finished",
		"--json", "--data-dir", dir}, &out, &errs)
	if code != ExitPolicyRefused {
		t.Fatalf("exit %d, want %d (exit 8 POLICY_REFUSED)\nstdout: %s\nstderr: %s",
			code, ExitPolicyRefused, out.String(), errs.String())
	}
	var body struct {
		Status int    `json:"status"`
		Code   string `json:"code"`
	}
	if err := json.Unmarshal(out.Bytes(), &body); err != nil {
		t.Fatalf("stdout is not the status JSON: %v\n%s", err, out.String())
	}
	if body.Status != http.StatusUnprocessableEntity || body.Code != "L3_PAYLOAD_FORBIDDEN" {
		t.Fatalf("body %+v, want status 422 and L3_PAYLOAD_FORBIDDEN", body)
	}
	if strings.Contains(errs.String(), "a2a complete:") {
		t.Fatalf("a policy refusal printed a second sentence: %s", errs.String())
	}
}
