package localapi

// Batch twenty-two, item 9: the client names the real reason it cannot reach
// the daemon, and it never sends the bearer token off this machine.

import (
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunFileErrorNamesTheReason(t *testing.T) {
	perm := &os.PathError{Op: "open", Path: "/d/run/api.token", Err: fs.ErrPermission}
	err := runFileError("/d/run/api.token", perm)
	if !errors.Is(err, ErrRunFilesUnreadable) {
		t.Fatalf("a permission error = %v, want ErrRunFilesUnreadable", err)
	}
	if errors.Is(err, ErrNoDaemon) {
		t.Fatal("a permission error was reported as a missing daemon: that sends the operator to the wrong fix")
	}
	missing := &os.PathError{Op: "open", Path: "/d/run/api.addr", Err: fs.ErrNotExist}
	err = runFileError("/d/run/api.addr", missing)
	if !errors.Is(err, ErrNoDaemon) {
		t.Fatalf("a missing file = %v, want ErrNoDaemon", err)
	}
	if !strings.Contains(err.Error(), "api.addr") {
		t.Fatalf("the error does not name the file: %v", err)
	}
}

// The address is re-checked on every call, so a Client whose Addr was changed
// after it was built cannot carry the token to another host.
func TestDoRefusesThatNonLoopbackAfterTheAddressChanges(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	t.Cleanup(srv.Close)

	dd := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dd, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	addr := srv.URL[len("http://"):]
	if err := os.WriteFile(filepath.Join(dd, "run", "api.addr"), []byte(addr), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dd, "run", "api.token"), []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(dd)
	if err != nil {
		t.Fatal(err)
	}
	c.Addr = "203.0.113.9:7442"
	if err := c.Do("GET", "/local/v1/peers", nil, nil); !errors.Is(err, ErrNotLoopback) {
		t.Fatalf("Do with a public address = %v, want ErrNotLoopback", err)
	}
	if hit {
		t.Fatal("the request was sent although the address was not loopback")
	}
}

// An IPv6 loopback is loopback; a name, even "localhost", is not accepted.
func TestLoopbackProblem(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:7442", "[::1]:7442", "127.5.6.7:1"} {
		if err := LoopbackProblem(ok); err != nil {
			t.Errorf("%q: %v, want accepted", ok, err)
		}
	}
	for _, bad := range []string{"localhost:7442", "0.0.0.0:7442", "203.0.113.9:7442", "127.0.0.1"} {
		if err := LoopbackProblem(bad); !errors.Is(err, ErrNotLoopback) {
			t.Errorf("%q: %v, want ErrNotLoopback", bad, err)
		}
	}
}
