package cli

// The read-only commands ask the running daemon, not the data directory.
//
// These tests stand a fake daemon in front of an empty (or contradictory) data
// directory: a command that answers by opening the node's files cannot pass
// them, and a command that falls back to the files while a daemon answered
// fails the "no silent fallback" assertion. The data directory is the daemon's;
// the operator gets the answer over the loopback API.

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeDaemon writes the two run files the CLI reads (run/api.addr and
// run/api.token) and answers the routes named. A route key ending in "/" is a
// prefix, so one handler can answer every message id.
func fakeDaemon(t *testing.T, dd string, routes map[string]http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for path, h := range routes {
			if r.URL.Path == path || (strings.HasSuffix(path, "/") && strings.HasPrefix(r.URL.Path, path)) {
				h(w, r)
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	run := filepath.Join(dd, "run")
	if err := os.MkdirAll(run, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(run, "api.addr"), []byte(strings.TrimPrefix(srv.URL, "http://")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(run, "api.token"), []byte("test-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return srv
}

// jsonRoute answers with a fixed body.
func jsonRoute(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, body)
	}
}

func cliRun(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Run(args, &out, &errb)
	return code, out.String(), errb.String()
}

// keys retained: the daemon holds the key history, so it answers. The data
// directory has no keys at all.
func TestKeysRetainedAsksTheDaemon(t *testing.T) {
	// Resolution is staged: on a host with an installed instance somewhere
	// else, the resolution note is on stderr too, and it says nothing about
	// which of the two sources answered (batch twenty-six, item 2).
	stageResolution(t)
	dd := t.TempDir()
	fakeDaemon(t, dd, map[string]http.HandlerFunc{
		"/local/v1/keys": jsonRoute(http.StatusOK, `{"current":"x25519:from-the-daemon",
			"keys":[{"key_id":"x25519:from-the-daemon","state":"current","usable":true}],
			"queued":[],"short_lived_ciphertext":0}`),
	})
	code, out, errs := cliRun(t, "keys", "retained", "--data-dir", dd)
	if code != ExitOK {
		t.Fatalf("keys retained: exit %d, stderr %q", code, errs)
	}
	if !strings.Contains(out, "x25519:from-the-daemon") {
		t.Fatalf("the daemon's key history is not what was printed:\n%s", out)
	}
	if strings.Contains(errs, "read from the files") {
		t.Fatalf("the command fell back to the files while a daemon answered: %s", errs)
	}
}

// delegation show: a daemon that refuses the chain is the answer. The data
// directory holds a whole chain, so a silent fallback would print it and exit 0.
func TestDelegationShowKeepsTheDaemonsRefusal(t *testing.T) {
	f := buildDelegationFixture(t)
	fakeDaemon(t, f.dd, map[string]http.HandlerFunc{
		"/local/v1/delegation/": jsonRoute(http.StatusConflict,
			`{"error":"CONFLICT","message":"the chain is not whole: hop 2 is missing"}`),
	})
	code, out, errs := cliRun(t, "delegation", "show", "0190c", "--data-dir", f.dd)
	if code == ExitOK {
		t.Fatalf("a refused chain exited 0:\n%s", out)
	}
	if !strings.Contains(errs, "hop 2 is missing") {
		t.Fatalf("the daemon's refusal was not the answer: %q", errs)
	}
	if strings.Contains(out, "chain:") {
		t.Fatalf("the command printed a chain of its own after the daemon refused it:\n%s", out)
	}
}

// roster show: the installed roster is what the daemon holds.
func TestRosterShowAsksTheDaemon(t *testing.T) {
	dd := t.TempDir()
	fakeDaemon(t, dd, map[string]http.HandlerFunc{
		"/local/v1/roster": jsonRoute(http.StatusOK,
			`{"path":"/nowhere/roster/current.json","document":{"seq":9,"roster_v":2},"verified":true,"seq":9,"epoch":0,"signers":["captain","mate"],"hash":"sha256:aa"}`),
	})
	code, out, errs := cliRun(t, "roster", "show", "--data-dir", dd)
	if code != ExitOK {
		t.Fatalf("roster show: exit %d, stderr %q", code, errs)
	}
	if !strings.Contains(out, `"seq":9`) && !strings.Contains(out, `"seq": 9`) {
		t.Fatalf("the daemon's roster document is not what was printed:\n%s", out)
	}
}

// doctor: the daemon reads its own files and dials its own peers, so its report
// is the report. The data directory has no node in it at all.
func TestDoctorAsksTheDaemon(t *testing.T) {
	dd := t.TempDir()
	fakeDaemon(t, dd, map[string]http.HandlerFunc{
		"/local/v1/doctor": jsonRoute(http.StatusOK,
			`{"node":"n1","checks":[{"name":"config","status":"fail","detail":"from the daemon"}],"fail":1}`),
	})
	code, out, errs := cliRun(t, "doctor", "--data-dir", dd)
	if code != ExitError {
		t.Fatalf("a failing daemon report exited %d, want %d: %s", code, ExitError, errs)
	}
	if !strings.Contains(out, "from the daemon") {
		t.Fatalf("the daemon's check detail is not what was printed:\n%s", out)
	}

	// The same route answering a clean report is a clean deployment gate.
	dd2 := t.TempDir()
	fakeDaemon(t, dd2, map[string]http.HandlerFunc{
		"/local/v1/doctor": jsonRoute(http.StatusOK,
			`{"node":"n1","checks":[{"name":"config","status":"pass","detail":"node n1"}],"fail":0}`),
	})
	if code, out, errs := cliRun(t, "doctor", "--data-dir", dd2); code != ExitOK {
		t.Fatalf("a clean daemon report exited %d: %s%s", code, out, errs)
	}
}

// With no daemon the command reads the files, and says so: the fallback is
// never silent.
func TestReadOnlyCommandsSayWhenTheyReadTheFiles(t *testing.T) {
	dd := initDataDir(t)
	code, out, errs := cliRun(t, "keys", "retained", "--data-dir", dd)
	if code != ExitOK {
		t.Fatalf("keys retained without a daemon: exit %d, stderr %q", code, errs)
	}
	if !strings.Contains(out, "CURRENT ") {
		t.Fatalf("the direct read printed no key table:\n%s", out)
	}
	if !strings.Contains(errs, "note:") || !strings.Contains(errs, "daemon") {
		t.Fatalf("the fallback did not say why it read the files: %q", errs)
	}
}

// A daemon that predates the endpoint is one of the reasons the files are read:
// there is no answer to get, and the note names that reason rather than
// reporting an HTTP 404 (batch twenty-six, item 2). This is the one case where
// a running process and a file read can disagree, and the note is why it is
// still allowed: the endpoint does not exist, so nothing was superseded.
func TestReadOnlyCommandsReadTheFilesPastAnOlderDaemon(t *testing.T) {
	dd := initDataDir(t)
	fakeDaemon(t, dd, map[string]http.HandlerFunc{
		"/local/v1/keys": func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r) // the pre-batch response for an unknown path
		},
	})
	code, out, errs := cliRun(t, "keys", "retained", "--data-dir", dd)
	if code != ExitOK {
		t.Fatalf("keys retained against an older daemon: exit %d, stderr %q", code, errs)
	}
	if !strings.Contains(out, "CURRENT ") {
		t.Fatalf("the direct read printed no key table:\n%s", out)
	}
	for _, want := range []string{"the daemon did not answer", "does not serve this endpoint", "read from the files in " + dd + " directly"} {
		if !strings.Contains(errs, want) {
			t.Fatalf("the note does not say %q, so an operator cannot tell which source answered and why: %q", want, errs)
		}
	}
}

// complete --json: a second complete of a row the caller already finished is a
// retry, and its code has to reach the responder. a2a_responder.py settles the
// row only when it reads ALREADY_COMPLETED from this answer; a generic 409 body
// would park the row in STUCK. The daemon answers 409 with that code, and this
// pins the CLI half of the path.
func TestCompleteAlreadyCompletedReachesTheResponder(t *testing.T) {
	stageResolution(t)
	dd := t.TempDir()
	fakeDaemon(t, dd, map[string]http.HandlerFunc{
		"/local/v1/complete": jsonRoute(http.StatusConflict,
			`{"error":"ALREADY_COMPLETED","message":"message m-1 is already COMPLETED with outcome done"}`),
	})
	code, out, errs := cliRun(t, "complete", "m-1", "--json", "--data-dir", dd)
	if code != ExitOK {
		t.Fatalf("complete --json: exit %d, stderr %q", code, errs)
	}
	for _, want := range []string{`"status": 409`, `"code": "ALREADY_COMPLETED"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("the responder cannot read the retry: %q missing from\n%s", want, out)
		}
	}
}
