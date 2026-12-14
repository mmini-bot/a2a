// a2a service through the command line: the exit code is the answer, and a
// running process with no peer reachable must not exit 0.
//
// Every state below is stated as the three facts the verdict is computed from
// (installed and where, loaded and which process, a peer reachable now), so
// this file names a state without launchd, systemd or a live socket and runs
// unchanged on Linux and macOS. Each state is checked twice: as text output and
// as --json, and the two must agree with each other and with the exit code.
// Each state is also checked against the same state with one fact flipped,
// which must make these very assertions fail; a row that passes either way is
// a row that says nothing about the machine it runs on.

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/service"
)

// fakeServiceRunner records the supervisor commands. Install and uninstall are
// driven through it; no status state depends on what it answers.
// fakeServiceRunner is a supervisor that remembers what it was told, so an
// install can be read back and an uninstall can be seen to take effect. A fake
// that answers "yes" to everything cannot tell the two apart (batch
// twenty-two, items 5 and 6).
// fakeServicePID is the pid the fake supervisor reports. It has to be one no process
// on the test host can hold, because verifyProcess reads the real /proc/<pid> to check
// what is running there: with a small number, the pid sometimes belonged to some
// unrelated process (on CI it was the test binary itself) and the install test failed
// with "the process pid 4242 runs .../cli.test, not the binary just installed".
// 8388607 is above Linux's default pid_max (4194304) and macOS's maximum (99998), so
// neither kernel can hand it out. A value inside the range would only be *usually*
// free - which is the same flaky test with a smaller chance of firing.
const fakeServicePID = 8388607

type fakeServiceRunner struct {
	calls  []string
	bin    string
	dd     string
	prefix string
	loaded map[string]bool
	active map[string]bool
	pid    int
}

func (f *fakeServiceRunner) unitPath(system bool) string {
	home, _ := os.UserHomeDir()
	p, _ := service.Plan{OS: runtime.GOOS, System: system, Home: home, Prefix: f.prefix}.UnitPath()
	return p
}

func (f *fakeServiceRunner) unitFilesGone() bool {
	for _, system := range []bool{false, true} {
		if _, err := os.Stat(f.unitPath(system)); err == nil {
			return false
		}
	}
	return true
}

func (f *fakeServiceRunner) Run(name string, args ...string) (string, error) {
	joined := strings.Join(append([]string{name}, args...), " ")
	f.calls = append(f.calls, joined)
	if f.loaded == nil {
		f.loaded, f.active, f.pid = map[string]bool{}, map[string]bool{}, fakeServicePID
	}
	domain := "user"
	if (name == "systemctl" && !strings.Contains(joined, "--user")) || (name == "launchctl" && strings.Contains(joined, " system/")) {
		domain = "system"
	}
	switch {
	case strings.Contains(joined, "bootstrap"), strings.Contains(joined, "enable"):
		f.loaded[domain], f.active[domain] = true, true
		return "", nil
	case strings.Contains(joined, "bootout"), strings.Contains(joined, "disable"):
		f.loaded[domain], f.active[domain] = false, false
		return "", nil
	case strings.Contains(joined, "daemon-reload"):
		if f.unitFilesGone() {
			f.loaded[domain], f.active[domain] = false, false
		}
		return "", nil
	}
	if name == "launchctl" {
		if !f.loaded[domain] {
			return "", fmt.Errorf("launchctl: no such job")
		}
		return fmt.Sprintf("program = %s\narguments = {\n\t%s\n\tdaemon\n\t--data-dir\n\t%s\n}\npid = %d\n",
			f.bin, f.bin, f.dd, f.pid), nil
	}
	if !f.loaded[domain] {
		return "LoadState=not-found\nActiveState=inactive\nMainPID=0", nil
	}
	state, pid := "inactive", 0
	if f.active[domain] {
		state, pid = "active", f.pid
	}
	out := fmt.Sprintf("LoadState=loaded\nActiveState=%s\nMainPID=%d", state, pid)
	if pid > 0 {
		out += "\nFragmentPath=" + f.unitPath(domain == "system")
		out += fmt.Sprintf("\nExecStart={ path=%s ; argv[]=%s daemon --data-dir %s ; ignore_errors=no ; }", f.bin, f.bin, f.dd)
	}
	return out, nil
}

type serviceBench struct {
	root   string
	prefix string
	dd     string
	bin    string
	unit   string
	runner *fakeServiceRunner
}

// newServiceBench stages a prefix, a data directory, a binary and the path a
// stated unit claims to be installed at.
func newServiceBench(t *testing.T) serviceBench {
	t.Helper()
	b := serviceBench{root: t.TempDir()}
	b.prefix = filepath.Join(b.root, "root")
	b.dd = filepath.Join(b.root, "data")
	b.bin = filepath.Join(b.root, "a2a")
	b.unit = filepath.Join(b.root, "stated", "org.a2a.daemon.plist")
	if err := os.MkdirAll(b.dd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.bin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	b.runner = &fakeServiceRunner{bin: b.bin, dd: b.dd, prefix: b.prefix}
	old := serviceRunner
	serviceRunner = b.runner
	t.Cleanup(func() { serviceRunner = old })
	return b
}

// statedFacts points the command at facts a test states instead of a host.
func statedFacts(t *testing.T, f *service.Facts) {
	t.Helper()
	old := serviceFacts
	serviceFacts = f
	t.Cleanup(func() { serviceFacts = old })
}

func runServiceCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Run(args, &out, &errb)
	return code, out.String(), errb.String()
}

// serviceRun is one observation of the command: the exit code, both streams,
// and the parsed --json status.
type serviceRun struct {
	code int
	out  string
	errs string
	st   service.Status
}

// runState asks for one state twice: the text form and --json. Both must exit
// with the same code, or the JSON output is not the same verdict as the text.
func runState(t *testing.T, b serviceBench, facts service.Facts) serviceRun {
	t.Helper()
	statedFacts(t, &facts)
	var r serviceRun
	r.code, r.out, r.errs = runServiceCLI(t, "service", "status", "--prefix", b.prefix, "--data-dir", b.dd)
	code, js, errs := runServiceCLI(t, "service", "status", "--json", "--prefix", b.prefix, "--data-dir", b.dd)
	if code != r.code {
		t.Fatalf("--json exited %d and the text form exited %d for the same state %+v", code, r.code, facts)
	}
	if err := json.Unmarshal([]byte(js), &r.st); err != nil {
		t.Fatalf("--json output is not a Status: %v (%q)", err, js)
	}
	if strings.TrimSpace(errs) != "" && r.code != 0 {
		r.errs += errs
	}
	return r
}

// serviceState is one state of the service and what the command must say about
// it. desc is the operator's claim, so a failure reads as the claim that broke.
type serviceState struct {
	name  string
	desc  string
	facts service.Facts
	code  int
	// out lists text the output must contain on every platform.
	out []string
	// darwin lists text the output must contain on macOS only.
	darwin []string
	// notDarwin lists text no other platform may print; it holds the macOS
	// cause out of a Linux operator's way.
	notDarwin []string
	// note is the Status.Note, compared as a prefix (macOS appends its cause).
	note string
	// problem is the first-reason sentence on stderr, for an unhealthy state.
	problem string
	// flip changes one fact. The assertions above must then fail.
	flip func(service.Facts) service.Facts
}

// serviceStates is the table. The five states are the ones an operator can be
// in; the flip of each one is a state where the same assertions must break.
func serviceStates(unit string) []serviceState {
	up := service.Reach{Any: true, Peer: "lin-01", EvidenceAgeS: 7, Peers: 2}
	silent := service.Reach{Any: false, EvidenceAgeS: -1, Peers: 2}
	running := service.Facts{UnitPath: unit, Installed: true, Loaded: true, PID: 4242}
	healthy := running
	healthy.Reach = up
	unreachable := running
	unreachable.Reach = silent
	noProcess := running
	noProcess.PID = 0
	noProcess.Reach = silent
	notLoaded := service.Facts{UnitPath: unit, Installed: true}
	notInstalled := service.Facts{UnitPath: unit}

	return []serviceState{
		{
			name:  "installed-running-reachable",
			desc:  "a reachable peer is a healthy service and exits 0",
			facts: healthy,
			code:  0,
			out: []string{
				"unit: installed " + unit,
				"loaded: yes, pid 4242",
				"reachable: yes, peer lin-01 (evidence 7s old)",
			},
			flip: func(f service.Facts) service.Facts { f.Reach = silent; return f },
		},
		{
			name:  "installed-running-unreachable",
			desc:  "a running process with no peer reachable is not healthy and exits non-zero",
			facts: unreachable,
			code:  1,
			out: []string{
				"loaded: yes, pid 4242",
				"reachable: no: no peer has been reachable since the last start",
			},
			darwin:    []string{"Local Network"},
			notDarwin: []string{"Local Network"},
			note:      service.NoteNoPeer,
			problem:   service.NoteNoPeer,
			flip:      func(f service.Facts) service.Facts { f.Reach = up; return f },
		},
		{
			name:  "installed-loaded-no-process",
			desc:  "a loaded unit with no process exits non-zero",
			facts: noProcess,
			code:  1,
			out: []string{
				"loaded: yes, no process",
				"reachable: no: the service is not running",
			},
			note:    service.NoteNoProcess,
			problem: service.NoteNoProcess,
			flip:    func(f service.Facts) service.Facts { f.PID = 4242; f.Reach = up; return f },
		},
		{
			name:  "installed-not-loaded",
			desc:  "an installed unit the supervisor does not have exits non-zero",
			facts: notLoaded,
			code:  1,
			out: []string{
				"unit: installed " + unit,
				"loaded: no",
				"reachable: no: the service is not running",
			},
			note:    service.NoteNotLoaded,
			problem: service.NoteNotLoaded,
			flip:    func(f service.Facts) service.Facts { f.Loaded = true; f.PID = 4242; f.Reach = up; return f },
		},
		{
			name:  "not-installed",
			desc:  "no unit file exits non-zero",
			facts: notInstalled,
			code:  1,
			out: []string{
				"unit: not installed (checked " + unit,
				"loaded: no",
				"reachable: no: the service is not installed",
			},
			problem: "the service is not installed",
			flip:    func(f service.Facts) service.Facts { f.Installed = true; return f },
		},
	}
}

// failures lists every way one observation differs from the state it claims.
// It is deliberately a plain function returning strings, so the same checks can
// be run against a flipped state and required to fail.
func (s serviceState) failures(r serviceRun) []string {
	var bad []string
	fail := func(format string, a ...any) { bad = append(bad, fmt.Sprintf(format, a...)) }

	if r.code != s.code {
		fail("%s: exit code %d, want %d; output %q", s.desc, r.code, s.code, r.out)
	}
	for _, want := range s.out {
		if !strings.Contains(r.out, want) {
			fail("%s: output lacks %q; output %q", s.desc, want, r.out)
		}
	}
	if runtime.GOOS == "darwin" {
		for _, want := range s.darwin {
			if !strings.Contains(r.out+r.errs, want) {
				fail("%s: macOS output does not name %q; output %q", s.desc, want, r.out)
			}
		}
	} else {
		for _, unwanted := range s.notDarwin {
			if strings.Contains(r.out, unwanted) {
				fail("%s: output names %q on %s; output %q", s.desc, unwanted, runtime.GOOS, r.out)
			}
		}
	}
	// The JSON answer must be the same verdict as the text answer.
	if r.st.Healthy() != (s.code == 0) {
		fail("%s: --json healthy=%v, but the exit code is %d", s.desc, r.st.Healthy(), s.code)
	}
	if r.st.ExitCode() != r.code {
		fail("%s: --json says exit %d, the command exited %d", s.desc, r.st.ExitCode(), r.code)
	}
	if r.st.Installed != s.facts.Installed {
		fail("%s: --json installed=%v, want %v", s.desc, r.st.Installed, s.facts.Installed)
	}
	if r.st.Path != s.facts.UnitPath {
		fail("%s: --json path=%q, want %q", s.desc, r.st.Path, s.facts.UnitPath)
	}
	if r.st.Kind == "" {
		fail("%s: --json has no unit kind", s.desc)
	}
	if s.note == "" {
		if r.st.Note != "" {
			fail("%s: --json note=%q on a state that has no reason to give", s.desc, r.st.Note)
		}
	} else if !strings.HasPrefix(r.st.Note, s.note) {
		fail("%s: --json note=%q, want %q", s.desc, r.st.Note, s.note)
	}
	if s.problem != "" {
		if !strings.Contains(r.errs, s.problem) {
			fail("%s: stderr %q does not say %q", s.desc, r.errs, s.problem)
		}
		if !strings.Contains(r.st.Problem(), s.problem) {
			fail("%s: --json problem=%q, want %q", s.desc, r.st.Problem(), s.problem)
		}
	} else if r.st.Problem() != "" {
		fail("%s: a healthy service has a problem (%q)", s.desc, r.st.Problem())
	}
	return bad
}

// TestServiceStatusStates is the requirement in one table: five states, each
// its own test, each checked as text and as JSON on whatever platform runs it.
func TestServiceStatusStates(t *testing.T) {
	b := newServiceBench(t)
	for _, s := range serviceStates(b.unit) {
		s := s
		t.Run(s.name, func(t *testing.T) {
			got := runState(t, b, s.facts)
			for _, f := range s.failures(got) {
				t.Error(f)
			}
			// The row has to be able to fail. One fact changed, and the
			// assertions above must report the difference.
			flipped := runState(t, b, s.flip(s.facts))
			if why := s.failures(flipped); len(why) == 0 {
				t.Fatalf("%s: the assertions pass on the flipped facts %+v as well; this row cannot tell the states apart",
					s.desc, s.flip(s.facts))
			} else {
				t.Logf("flipped facts break the assertions as they should: %s", why[0])
			}
		})
	}
}

// A state with no facts stated still has to work: an uninstalled service is
// answered from the file system alone, on either platform.
func TestServiceStatusNotInstalledExitsNonZero(t *testing.T) {
	b := newServiceBench(t)
	code, out, _ := runServiceCLI(t, "service", "status", "--prefix", b.prefix, "--data-dir", b.dd)
	if code == 0 {
		t.Fatalf("status of a missing service exited 0: %s", out)
	}
	if !strings.Contains(out, "unit: not installed") || !strings.Contains(out, "loaded: no") {
		t.Fatalf("output = %q", out)
	}
}

// install writes a unit for this platform and hands it to the supervisor. The
// macOS user install names the Local Network permission; nothing else differs.
func TestServiceInstallWritesAndLoadsTheUnit(t *testing.T) {
	b := newServiceBench(t)
	code, out, errs := runServiceCLI(t, "service", "install", "--prefix", b.prefix, "--data-dir", b.dd, "--binary", b.bin)
	if code != 0 {
		t.Fatalf("install exited %d: %s%s", code, out, errs)
	}
	if !strings.Contains(out, "unit: installed ") || !strings.Contains(out, "loaded: yes") {
		t.Fatalf("install output = %q", out)
	}
	if len(b.runner.calls) == 0 {
		t.Fatal("install did not hand the unit to the supervisor")
	}
	if runtime.GOOS == "darwin" && !strings.Contains(out, "Local Network") {
		t.Fatalf("the macOS user install did not warn about the Local Network permission: %q", out)
	}
}

func TestServiceUninstallRemovesAndThenReportsMissing(t *testing.T) {
	b := newServiceBench(t)
	if code, out, errs := runServiceCLI(t, "service", "install", "--prefix", b.prefix, "--data-dir", b.dd, "--binary", b.bin); code != 0 {
		t.Fatalf("install exited %d: %s%s", code, out, errs)
	}
	code, out, _ := runServiceCLI(t, "service", "uninstall", "--prefix", b.prefix, "--data-dir", b.dd)
	if code != 0 || !strings.Contains(out, "unit: removed") {
		t.Fatalf("uninstall exited %d: %q", code, out)
	}
	if code, _, _ := runServiceCLI(t, "service", "uninstall", "--prefix", b.prefix, "--data-dir", b.dd); code == 0 {
		t.Fatal("uninstalling twice exited 0")
	}
}
