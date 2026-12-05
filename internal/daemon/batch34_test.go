package daemon

// Batch thirty-four, item 3: the start record names the roster the process
// loaded, and doctor compares it with the file on disk. A roster installed
// while the daemon runs changes what the node answers with (the housekeeping
// scan, or a peer's segment), so the record has to follow it: a record left at
// the start's roster would make doctor's deployment_roster fail on a healthy
// node, which is exactly the kind of check people learn to scroll past.
//
// The record's other fields are the process's (build, start time, pid) and are
// kept as they were; only the roster fields move.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/roster"
)

func writeStartFileForTest(t *testing.T, dir, version string, seq uint64, hash string) string {
	t.Helper()
	at := time.Date(2026, 12, 4, 1, 2, 3, 0, time.UTC).Format(time.RFC3339)
	rec := struct {
		Version    string `json:"version"`
		At         string `json:"at"`
		PID        int    `json:"pid"`
		RosterSeq  uint64 `json:"roster_seq"`
		RosterHash string `json:"roster_hash"`
	}{Version: version, At: at, PID: 4242, RosterSeq: seq, RosterHash: hash}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state", "start.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return at
}

func readStartFileForTest(t *testing.T, dir string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "state", "start.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatalf("the start record is not JSON: %v (%s)", err, b)
	}
	return rec
}

func TestALiveRosterInstallMovesTheStartRecordWithIt(t *testing.T) {
	k := newRotKeys(t)
	r := newRotNode(t, k, time.Now())
	base, err := roster.Hash(r.raw)
	if err != nil {
		t.Fatal(err)
	}
	at := writeStartFileForTest(t, r.dir, "test", 1, base)

	succ := r.next(t, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: k.capNext},
		{KeyID: roster.KeyMate, Key: k.mate},
	}, r.raw)
	r.deliver(t, succ)

	cur, raw := r.rs.Current()
	if cur == nil || cur.Seq != 2 {
		t.Fatalf("the successor was not installed; the node is at %v", cur)
	}
	want, err := roster.Hash(raw)
	if err != nil {
		t.Fatal(err)
	}
	rec := readStartFileForTest(t, r.dir)
	if rec["roster_hash"] != want {
		t.Errorf("after a live install the start record names roster %v, want %s (the one the process now serves)", rec["roster_hash"], want)
	}
	if rec["roster_seq"] != float64(2) {
		t.Errorf("the start record says roster_seq %v, want 2", rec["roster_seq"])
	}
	if rec["version"] != "test" || rec["at"] != at {
		t.Errorf("the process's own fields moved: version=%v at=%v, want test / %s", rec["version"], rec["at"], at)
	}
}
