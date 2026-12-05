package cli

// Batch twenty-six, items 1 and 2.
//
// Item 1: a command that offers --json puts one JSON document on stdout and
// nothing else. Every human sentence - the line that says which instance was
// resolved, the line that says the files answered instead of the daemon, a
// warning - goes to stderr. A consumer that parses stdout must break the moment
// a note leaks in, so the tests below put a note next to every command and
// parse stdout anyway.
//
// Item 2: the daemon is the authority. `keys retained` asks it first, a
// successful answer ends the command, and the files are read only when the
// daemon is genuinely absent - and then the note says so and says why.

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/service"
)

// oneJSONDocument is the contract: stdout parses as exactly one JSON value.
// encoding/json rejects anything after the first top-level value, so a note
// glued to the document fails here with the same "invalid character 'n' after
// top-level value" a consumer would see.
func oneJSONDocument(t *testing.T, what string, code int, out, errs string, wantCode int) {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("%s: stdout is not one JSON document (exit %d): %v\nstdout:\n%s\nstderr:\n%s",
			what, code, err, out, errs)
	}
	if code != wantCode {
		t.Fatalf("%s: exit %d, want %d\nstderr:\n%s", what, code, wantCode, errs)
	}
}

// TestJSONCommandsKeepStdoutASingleDocument runs every command that offers
// --json with a resolved-instance note guaranteed on stderr, and parses stdout.
func TestJSONCommandsKeepStdoutASingleDocument(t *testing.T) {
	cases := []struct {
		name string
		args func(t *testing.T, p service.Plan) []string
	}{
		{"audit verify", func(t *testing.T, p service.Plan) []string {
			f := buildDoctorFixture(t)
			return []string{"audit", "verify", "--json", "--data-dir", f.dd}
		}},
		{"keys retained", func(t *testing.T, p service.Plan) []string {
			return []string{"keys", "retained", "--json", "--data-dir", initDataDir(t)}
		}},
		{"peers", func(t *testing.T, p service.Plan) []string {
			dd := t.TempDir()
			fakeDaemon(t, dd, map[string]http.HandlerFunc{
				"/local/v1/peers": jsonRoute(http.StatusOK, `[{"peer":"node-b","mode":"DUPLEX"}]`),
			})
			return []string{"peers", "--json", "--data-dir", dd}
		}},
		{"inbox", func(t *testing.T, p service.Plan) []string {
			dd := t.TempDir()
			fakeDaemon(t, dd, map[string]http.HandlerFunc{
				"/local/v1/inbox": jsonRoute(http.StatusOK,
					`[{"msg_id":"01JX","from":"node-b","kind":"msg.text","state":"AVAILABLE"}]`),
			})
			return []string{"inbox", "--json", "--data-dir", dd}
		}},
		{"doctor", func(t *testing.T, p service.Plan) []string {
			f := buildDoctorFixture(t)
			writeStartRecord(t, f.dd, Version)
			return []string{"doctor", "--json", "--data-dir", f.dd}
		}},
		{"service status", func(t *testing.T, p service.Plan) []string {
			node := filepath.Join(filepath.Dir(p.Prefix), "node")
			if err := os.MkdirAll(node, 0o700); err != nil {
				t.Fatal(err)
			}
			unit, err := p.UnitPath()
			if err != nil {
				t.Fatal(err)
			}
			serviceFacts = &service.Facts{
				Units: []service.Unit{{Path: unit, Kind: service.KindLinuxUser, Installed: true, Loaded: true, PID: 4242,
					Proc: &service.ProcInfo{Binary: "/usr/local/bin/a2a", DataDir: node}}},
				Reach: service.Reach{Any: true, Peer: "node-b", EvidenceAgeS: 2, Peers: 1},
			}
			t.Cleanup(func() { serviceFacts = nil })
			return []string{"service", "status", "--json", "--prefix", p.Prefix, "--data-dir", node}
		}},
		{"delegation show", func(t *testing.T, p service.Plan) []string {
			f := buildDelegationFixture(t)
			return []string{"delegation", "show", "0190c", "--json", "--data-dir", f.dd}
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// An installed instance somewhere else: every one of these commands
			// then prints the batch-twenty-four resolution note, so the parse
			// below is a test of the stream split, not of an empty stderr.
			p := stageResolution(t)
			installed := filepath.Join(filepath.Dir(p.Prefix), "installed")
			if err := os.MkdirAll(installed, 0o700); err != nil {
				t.Fatal(err)
			}
			register(t, p, installed)

			args := tc.args(t, p)
			code, out, errs := cliRun(t, args...)
			oneJSONDocument(t, tc.name, code, out, errs, ExitOK)
			if !strings.Contains(errs, "differs from the installed instance") {
				t.Errorf("%s: the note about the resolved instance is not on stderr (%q); this test did not put a sentence next to the data",
					tc.name, errs)
			}
		})
	}
}

// --json with no node at all: the sentence goes to stderr and stdout carries no
// half-document.
func TestDoctorJSONKeepsTheNoInstanceSentenceOffStdout(t *testing.T) {
	stageResolution(t)
	code, out, errs := cliRun(t, "doctor", "--json")
	if code != ExitNoDaemon {
		t.Fatalf("doctor --json with no node: exit %d, want %d (stderr %q)", code, ExitNoDaemon, errs)
	}
	if out != "" {
		t.Fatalf("doctor --json put a human sentence on stdout:\n%s", out)
	}
	if !strings.Contains(errs, "no installed instance found") {
		t.Fatalf("the sentence a person needs is not on stderr: %q", errs)
	}
}

// The daemon answers, so its answer is the command's. The files hold a
// different, real key history, so reading them would show up.
func TestKeysRetainedTakesTheDaemonsAnswerAndDoesNotReadTheFiles(t *testing.T) {
	dd := initDataDir(t)
	code, out, errs := cliRun(t, "keys", "retained", "--data-dir", dd)
	if code != ExitOK {
		t.Fatalf("keys retained from the files: exit %d, stderr %q", code, errs)
	}
	if !strings.Contains(errs, "read from the files in "+dd+" directly") {
		t.Fatalf("with no daemon, the note does not say the files answered: %q", errs)
	}
	fileAnswer := out

	fakeDaemon(t, dd, map[string]http.HandlerFunc{
		"/local/v1/keys": jsonRoute(http.StatusOK,
			`{"current":"x25519:from-the-daemon","keys":[{"key_id":"x25519:from-the-daemon","state":"current","usable":true}],`+
				`"queued":[],"short_lived_ciphertext":0}`),
	})
	code, out, errs = cliRun(t, "keys", "retained", "--data-dir", dd)
	if code != ExitOK {
		t.Fatalf("keys retained with a daemon: exit %d, stderr %q", code, errs)
	}
	if !strings.Contains(out, "x25519:from-the-daemon") {
		t.Fatalf("the daemon's key history is not what was printed:\n%s", out)
	}
	if out == fileAnswer {
		t.Fatalf("the answer is the one the files give, so the files were read while a daemon answered:\n%s", out)
	}
	if strings.Contains(errs, "read from the files") {
		t.Fatalf("a note says the files answered while the daemon did: %q", errs)
	}
}

// No daemon is not a failure: the files answer, and the note says which of the
// two answered and why.
func TestKeysRetainedFallsBackToTheFilesAndSaysWhy(t *testing.T) {
	dd := initDataDir(t)
	code, out, errs := cliRun(t, "keys", "retained", "--json", "--data-dir", dd)
	if code != ExitOK {
		t.Fatalf("keys retained with no daemon: exit %d, stderr %q", code, errs)
	}
	oneJSONDocument(t, "keys retained (files)", code, out, errs, ExitOK)
	for _, want := range []string{"the daemon did not answer", "read from the files in " + dd + " directly"} {
		if !strings.Contains(errs, want) {
			t.Fatalf("the fallback note does not say %q: %q", want, errs)
		}
	}
}
