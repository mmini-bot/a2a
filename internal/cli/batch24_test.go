package cli

// Batch twenty-four, item A: with no --data-dir a command describes the node
// that is there, says where it got that answer, and says so once when there is
// no node at all - instead of printing a page of failures about an empty
// directory as if it were a sick node.

import (
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/service"
)

// stageResolution points resolution at a temporary root: its unit files, its
// default data directory and its registrations are all inside it, so no real
// system unit on the build host is read. The previous plan builder is restored
// when the test ends.
func stageResolution(t *testing.T) service.Plan {
	t.Helper()
	root := t.TempDir()
	p := service.Plan{OS: runtime.GOOS, Prefix: filepath.Join(root, "root"), Home: "/home/tester",
		UID: 501, DefaultDataDir: filepath.Join(root, "default")}
	if err := os.MkdirAll(p.DefaultDataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	old := instancePlan
	instancePlan = func() service.Plan { return p }
	t.Cleanup(func() { instancePlan = old })
	return p
}

// register writes the unit and the record `service install` would have
// written, without asking a supervisor anything.
func register(t *testing.T, p service.Plan, dataDir string) {
	t.Helper()
	path, err := p.UnitPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	unit := "[Service]\nExecStart=/usr/local/bin/a2a daemon --data-dir " + dataDir + "\n"
	if err := os.WriteFile(path, []byte(unit), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := service.WriteRecord(p, path, dataDir, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// No node anywhere: one line, and no report about an empty directory.
func TestDoctorSaysNoInstalledInstanceInsteadOfAWall(t *testing.T) {
	stageResolution(t)
	code, out, errs := cliRun(t, "doctor")
	if code != ExitNoDaemon {
		t.Fatalf("doctor with no node: exit %d, want %d (stderr %q)", code, ExitNoDaemon, errs)
	}
	lines := strings.Split(strings.TrimSpace(out+errs), "\n")
	if len(lines) != 1 || lines[0] != "no installed instance found" {
		t.Fatalf("doctor with no node said:\n%s\nwant the one line \"no installed instance found\"", out+errs)
	}
	if strings.Contains(out, "config") || strings.Contains(out, "WARN") || strings.Contains(out, "FAIL") {
		t.Fatalf("doctor described an empty directory as a sick node:\n%s", out)
	}
}

// An installed node and no daemon: the command names the instance it resolved
// and then says the daemon is not there, rather than reading the default path.
func TestCommandWithoutDataDirNamesTheInstanceItResolved(t *testing.T) {
	p := stageResolution(t)
	node := filepath.Join(filepath.Dir(p.Prefix), "node")
	if err := os.MkdirAll(node, 0o700); err != nil {
		t.Fatal(err)
	}
	register(t, p, node)

	code, _, errs := cliRun(t, "status")
	if !strings.Contains(errs, "using the installed instance at "+node) {
		t.Fatalf("the command did not say which instance it resolved: %q", errs)
	}
	if code != ExitNoDaemon {
		t.Fatalf("status with no daemon: exit %d, want %d (stderr %q)", code, ExitNoDaemon, errs)
	}
}

// --data-dir still wins, and a directory that is not the installed one is
// stated rather than refused: two instances on one host is legitimate.
func TestExplicitDataDirStatesItsDisagreementWithTheInstall(t *testing.T) {
	p := stageResolution(t)
	installed := filepath.Join(filepath.Dir(p.Prefix), "installed")
	other := filepath.Join(filepath.Dir(p.Prefix), "other")
	for _, d := range []string{installed, other} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	register(t, p, installed)

	_, _, errs := cliRun(t, "status", "--data-dir", other)
	if !strings.Contains(errs, "differs from the installed instance") || !strings.Contains(errs, other) {
		t.Fatalf("a --data-dir that is not the installed one was not stated: %q", errs)
	}
	if strings.Contains(errs, "using the installed instance at "+installed) {
		t.Fatalf("--data-dir did not win over the installed record: %q", errs)
	}
}

// The peers table ends with one line a script can read: how many messages are
// past the threshold and how old the oldest is (batch twenty-four, item B).
func TestPeersPrintsTheBacklogSummaryLine(t *testing.T) {
	dd := t.TempDir()
	fakeDaemon(t, dd, map[string]http.HandlerFunc{
		"/local/v1/peers": jsonRoute(http.StatusOK, `[{"peer":"node-b","mode":"DUPLEX"}]`),
		"/local/v1/backlog": jsonRoute(http.StatusOK,
			`{"threshold_s":43200,"count":3,"unacknowledged":5,"oldest_id":"01JX","oldest_from":"node-b","oldest_age_s":72000}`),
	})
	code, out, errs := cliRun(t, "peers", "--data-dir", dd)
	if code != ExitOK {
		t.Fatalf("peers: exit %d, stderr %q", code, errs)
	}
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	last := lines[len(lines)-1]
	for _, want := range []string{"backlog: 3", "12h0m", "20h0m", "01JX"} {
		if !strings.Contains(last, want) {
			t.Fatalf("the summary line %q does not carry %q", last, want)
		}
	}
}

// `inbox --stale` asks the daemon for the stale set and renders the sender,
// the kind and when the message became readable.
func TestInboxStaleShowsTheReadableTimeAndAge(t *testing.T) {
	dd := t.TempDir()
	var query string
	fakeDaemon(t, dd, map[string]http.HandlerFunc{
		"/local/v1/inbox": func(w http.ResponseWriter, r *http.Request) {
			query = r.URL.RawQuery
			jsonRoute(http.StatusOK,
				`[{"msg_id":"01JX","from":"node-b","kind":"msg.text","state":"AVAILABLE",`+
					`"readable_at":"2026-12-01T03:38:00Z","age_s":72000}]`)(w, r)
		},
	})
	code, out, errs := cliRun(t, "inbox", "--stale", "--data-dir", dd)
	if code != ExitOK {
		t.Fatalf("inbox --stale: exit %d, stderr %q", code, errs)
	}
	if !strings.Contains(query, "stale=1") {
		t.Fatalf("inbox --stale did not ask for the stale set: query %q", query)
	}
	for _, want := range []string{"READABLE", "01JX", "node-b", "2026-12-01T03:38:00Z", "20h0m"} {
		if !strings.Contains(out, want) {
			t.Fatalf("inbox --stale does not show %q:\n%s", want, out)
		}
	}
}

// `service status` asks about the node that is installed, not the OS default:
// a node in another directory used to be reported as "this status asked about
// X and pid N is using Y" - a mismatch made by the command's own default.
func TestServiceStatusDescribesTheInstalledInstance(t *testing.T) {
	p := stageResolution(t)
	node := filepath.Join(filepath.Dir(p.Prefix), "node")
	if err := os.MkdirAll(node, 0o700); err != nil {
		t.Fatal(err)
	}
	register(t, p, node)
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

	code, out, errs := cliRun(t, "service", "status", "--prefix", p.Prefix)
	if !strings.Contains(errs, "using the installed instance at "+node) {
		t.Fatalf("service status did not resolve the installed instance: %q", errs)
	}
	if strings.Contains(out, "asked about") {
		t.Fatalf("service status reported a mismatch its own default made:\n%s", out)
	}
	if code != ExitOK {
		t.Fatalf("service status: exit %d, stderr %q\n%s", code, errs, out)
	}
}
