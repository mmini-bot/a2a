package cli

// Batch thirty-four, item 2: is this node running the roster it thinks it is?
// The daemon records the roster it loaded when it starts; the roster file on
// disk is what a restart would load. When they differ the node is serving a
// document nobody installed any more, and that is a real defect an operator
// can fix - so it is a failed check with both hashes in the sentence. A node
// with no roster has nothing to compare and says so.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/roster"
)

// writeStartRecordForRoster is the start record a daemon of this build writes:
// the binary, the process's time, the sequence and the hash of the roster it
// loaded. Laid down by hand so the check can be tested without a live process
// (batch twenty-five's rule for record files).
func writeStartRecordForRoster(t *testing.T, dd, version string, seq uint64, rosterHash string) {
	t.Helper()
	rec := struct {
		Version    string `json:"version"`
		At         string `json:"at"`
		PID        int    `json:"pid"`
		RosterSeq  uint64 `json:"roster_seq"`
		RosterHash string `json:"roster_hash,omitempty"`
	}{Version: version, At: time.Now().UTC().Format(time.RFC3339), PID: os.Getpid(),
		RosterSeq: seq, RosterHash: rosterHash}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dd, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dd, "state", "start.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDeploymentRosterComparesWhatTheDaemonLoadedWithTheFile(t *testing.T) {
	f := buildDoctorFixture(t)
	loaded, err := roster.Hash(f.raw)
	if err != nil {
		t.Fatal(err)
	}
	writeStartRecordForRoster(t, f.dd, Version, 1, loaded)

	rep, _, stderr := runDoctorJSON(t, f.dd)
	st, det, ok := statusOf(rep, "deployment_roster")
	if !ok {
		t.Fatalf("doctor ran no deployment_roster check (stderr %q): %+v", stderr, rep.Checks)
	}
	if st != "pass" {
		t.Fatalf("the daemon's roster and the file agree but the check is %q: %s", st, det)
	}
	if !strings.Contains(det, loaded) {
		t.Fatalf("the pass does not name the roster both sides hold: %s", det)
	}

	// A successor is installed on disk while the recorded start stays at the
	// roster the daemon loaded: the node is now serving a document that is no
	// longer installed, and the check has to say so with both hashes.
	f.reSign(t, func(n *roster.Node) {})
	now, err := roster.Hash(f.raw)
	if err != nil {
		t.Fatal(err)
	}
	if now == loaded {
		t.Fatal("the successor roster has the same identity as the base one")
	}
	rep, code, stderr := runDoctorJSON(t, f.dd)
	st, det, ok = statusOf(rep, "deployment_roster")
	if !ok {
		t.Fatalf("doctor ran no deployment_roster check after the install (stderr %q)", stderr)
	}
	if st != "fail" {
		t.Fatalf("the daemon loaded %s but the file is %s, and the check is %q: %s", loaded, now, st, det)
	}
	for _, want := range []string{loaded, now, "restart"} {
		if !strings.Contains(det, want) {
			t.Errorf("the failure does not name %q, so the operator cannot see which side is which: %s", want, det)
		}
	}
	if code == ExitOK {
		t.Fatalf("a failed deployment_roster check left the gate open (exit %d)", code)
	}
}
