package cli

// Batch thirty-one: a platform that cannot sync a directory writes anyway and
// says so honestly.
//
// Found on a real Windows node: `a2a init` failed with "this platform cannot
// sync a directory" and the node could not be created at all, because every
// durable write returned an error every caller treated as a failed write.
//
// The rule: write, keep the file, and report the platform's promise -
// journal-only, a crash may undo the last rename - in `a2a health` and in one
// `a2a doctor` line that warns and never fails. The fake platform is the same
// seam the write helpers already use (fsutil.InjectNoDirSync), not a second
// one.

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/daemon"
	"github.com/mmini-bot/a2a/internal/fsutil"
)

// The sentence doctor must print on a journal-only platform, word for word.
const journalOnlySentence = "a crash may undo the last rename; the bytes are on disk"

// The whole mapping, on a fake platform with no directory sync: a durable
// write reports the degraded verdict, `init` succeeds, doctor warns with the
// sentence, and health reports the same word the write did.
func TestAPlatformWithoutDirSyncWritesAndSaysJournalOnly(t *testing.T) {
	restore := fsutil.InjectNoDirSync()
	defer restore()
	stageResolution(t)

	// Every durable write returns the degraded verdict, not an error.
	probe := t.TempDir()
	d, err := fsutil.WriteFileAtomic(filepath.Join(probe, "probe.json"), []byte("x"), 0o600)
	if err != nil {
		t.Fatalf("a durable write on a platform without a directory sync returned %v; it must land", err)
	}
	if d != fsutil.DurabilityJournalOnly {
		t.Fatalf("the write reported %q durability; want journal-only", d)
	}

	// init succeeds on that platform, and the node it leaves is usable: the
	// fixture is init plus a signed roster install.
	f := buildDoctorFixture(t)
	writeStartRecord(t, f.dd, Version)

	rep, code, stderr := runDoctorJSON(t, f.dd)
	if code != ExitOK {
		t.Fatalf("doctor on a journal-only node: exit %d, stderr %q (checks: %s)", code, stderr, checkNames(rep))
	}
	st, det, ok := statusOf(rep, "durability")
	if !ok {
		t.Fatalf("no durability check in the report: %s", checkNames(rep))
	}
	if st != "warn" {
		t.Fatalf("durability = %q (%s); want warn - journal-only is a platform property, never a failure", st, det)
	}
	if !strings.Contains(det, journalOnlySentence) {
		t.Fatalf("the durability warning does not carry %q: %s", journalOnlySentence, det)
	}
	if !strings.Contains(det, "journal-only") {
		t.Fatalf("the durability warning does not name the verdict: %s", det)
	}
	if rep.Fail != 0 {
		t.Fatalf("a journal-only platform failed the deployment gate: %d failing check(s) (%s); it must never be a FAIL", rep.Fail, checkNames(rep))
	}

	// health reports the same promise to whoever asks the daemon.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.Run(ctx, f.dd, Version, io.Discard) }()
	waitForRecord(t, f.dd, os.Getpid())
	waitForFile(t, filepath.Join(f.dd, "run", "api.addr"))
	_, out, errs := cliRun(t, "health", "--data-dir", f.dd)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("the daemon returned %v on a requested stop", err)
	}
	var h map[string]any
	if err := json.Unmarshal([]byte(out), &h); err != nil {
		t.Fatalf("health stdout is not JSON: %v\nstdout: %s\nstderr: %s", err, out, errs)
	}
	if got, _ := h["durability"].(string); got != "journal-only" {
		t.Fatalf("health reports durability %v; want \"journal-only\" on a platform that cannot sync a directory (health: %s)", h["durability"], out)
	}
}

// init on the degraded platform leaves a usable node: no roster yet, and the
// node says so; doctor runs; a second init refuses politely, as it does on a
// platform with a directory sync.
func TestInitOnAPlatformWithoutDirSyncLeavesAUsableNode(t *testing.T) {
	restore := fsutil.InjectNoDirSync()
	defer restore()
	stageResolution(t)

	dd := t.TempDir()
	code, out, errs := cliRun(t, "init", "--data-dir", dd, "--node", "a", "--api", freeAPIAddr(t))
	if code != ExitOK {
		t.Fatalf("init on a platform without a directory sync: exit %d (a2a init: %s%s)", code, out, errs)
	}
	for _, name := range []string{"a2a.marker", "config.json", "keys", "roster", "state", "run"} {
		if _, err := os.Stat(filepath.Join(dd, name)); err != nil {
			t.Errorf("init did not leave %s: %v", name, err)
		}
	}

	// No roster is installed, and the node answers that rather than failing to
	// read its own files.
	code, out, errs = cliRun(t, "roster", "show", "--data-dir", dd)
	if code == ExitOK {
		t.Fatalf("roster show on a node with no roster exited 0:\n%s", out)
	}
	if !strings.Contains(out+errs, "no roster is installed") {
		t.Fatalf("roster show does not say no roster is installed:\nstdout: %s\nstderr: %s", out, errs)
	}

	// doctor runs: a report comes back and the durability row is there.
	rep, _, stderr := runDoctorJSON(t, dd)
	if _, _, ok := statusOf(rep, "durability"); !ok {
		t.Fatalf("doctor did not report durability on a node init left behind (stderr %q, checks: %s)", stderr, checkNames(rep))
	}
	if st, det, _ := statusOf(rep, "durability"); st != "warn" || !strings.Contains(det, journalOnlySentence) {
		t.Fatalf("durability = %q (%s); want the warn with %q", st, det, journalOnlySentence)
	}

	// A second init refuses politely: the same message as today.
	code, out, errs = cliRun(t, "init", "--data-dir", dd, "--node", "a", "--api", freeAPIAddr(t))
	if code == ExitOK {
		t.Fatalf("a second init on the same data directory exited 0:\n%s", out)
	}
	if !strings.Contains(out+errs, "already initialised") {
		t.Fatalf("a second init does not refuse politely:\nstdout: %s\nstderr: %s", out, errs)
	}
}

// waitForFile waits for a file the daemon writes after its run record: a
// reader that asks the daemon too early is answered "no usable daemon", which
// would look like the health field missing for the wrong reason.
func waitForFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s was never written", path)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
