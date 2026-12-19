package service_test

// Batch thirty: a Windows service that is a service, exercised against a fake
// Service Control Manager. The build host has no SCM, so every assertion here
// is about what this package asks the interface for and what it decides from
// the answer - never about a real Windows machine. The operator runs the real
// adapter on a Windows node and reports back.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/service"
	"github.com/mmini-bot/a2a/internal/service/servicetest"
)

// windowsPlan stages a Windows install under a temporary root: the definition
// and the registration are written there, the data directory holds a dummy
// binary, and the SCM is the caller's fake.
func windowsPlan(t *testing.T, scm service.SCM) service.Plan {
	t.Helper()
	root := t.TempDir()
	dd := filepath.Join(root, "data")
	bin := filepath.Join(root, "bin", "a2a.exe")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("MZ"), 0o755); err != nil {
		t.Fatal(err)
	}
	return service.Plan{OS: "windows", System: true, SystemSet: true, DataDir: dd, Binary: bin,
		Prefix: filepath.Join(root, "root"), SCM: scm, Home: "/home/tester"}
}

// Windows timing is shortened for every test in this file: the production
// values are the contract's, and the fake answers at once, so a test that
// waits is a test that would hide a hang behind ten seconds of patience.
func shortenWindowsWaits(t *testing.T) {
	t.Helper()
	restore := service.ShortenWindowsWaits(2*time.Second, 300*time.Millisecond, 5*time.Millisecond, 300*time.Millisecond)
	t.Cleanup(restore)
}

func TestWindowsInstallCreatesAServiceThatStartsAtBoot(t *testing.T) {
	shortenWindowsWaits(t)
	scm := servicetest.New()
	p := windowsPlan(t, scm)
	res, err := service.Install(p)
	if err != nil {
		t.Fatalf("service.Install: %v", err)
	}
	if !res.Loaded || res.Kind != service.KindWindowsService {
		t.Fatalf("service.Install reported loaded=%v kind=%q; want a loaded Windows service", res.Loaded, res.Kind)
	}
	svc, ok := scm.Snapshot(service.WindowsServiceName)
	if !ok {
		t.Fatalf("the SCM was never asked for a service named %q; calls: %v", service.WindowsServiceName, scm.Calls())
	}
	if svc.StartType != service.StartTypeAuto {
		t.Errorf("start type = %q; want %q (it has to start at boot)", svc.StartType, service.StartTypeAuto)
	}
	want := `"` + p.Binary + `" daemon --data-dir "` + p.DataDir + `" --service`
	if svc.ImagePath != want {
		t.Errorf("image path =\n  %s\nwant\n  %s", svc.ImagePath, want)
	}
	if svc.Spec.FailureCount != 3 || svc.Spec.FailureRestartDelay != 5*time.Second ||
		svc.Spec.FailureResetPeriod != 24*time.Hour {
		t.Errorf("failure actions = %d restarts after %s, reset %s; want 3 after 5s, reset 24h",
			svc.Spec.FailureCount, svc.Spec.FailureRestartDelay, svc.Spec.FailureResetPeriod)
	}
	if svc.Spec.Description == "" {
		t.Error("the service was installed with no description")
	}
	// The command line the SCM runs must be the one the definition names: a
	// second rendering is how the installed node and the recorded one drift.
	def, err := service.ReadWindowsDefinition(res.Path)
	if err != nil {
		t.Fatalf("the definition %s cannot be read back: %v", res.Path, err)
	}
	if def.Binary != p.Binary || filepath.Clean(def.DataDir) != filepath.Clean(p.DataDir) {
		t.Errorf("the definition names %s --data-dir %s; want %s --data-dir %s",
			def.Binary, def.DataDir, p.Binary, p.DataDir)
	}
	rec, ok := service.ReadRecord(res.Path)
	if !ok || filepath.Clean(rec.DataDir) != filepath.Clean(p.DataDir) {
		t.Errorf("the registration beside the definition = %+v (present %v); want data_dir %s", rec, ok, p.DataDir)
	}
	if !scm.Called("start " + service.WindowsServiceName) {
		t.Errorf("the service was installed but never started; calls: %v", scm.Calls())
	}
}

// The service's command line is quoted the way the contract spells it, and the
// parser that reads it back is CommandLineToArgvW's rule, not systemd's: a
// Windows path is full of backslashes, and a parser that treats them as
// escapes turns C:\Program Files\a2a into C:Program Filesa2a.
func TestWindowsImagePathSurvivesQuotingAndParsing(t *testing.T) {
	cases := []struct{ bin, dir string }{
		{`C:\a2a\a2a.exe`, `C:\a2a\data`},
		{`C:\Program Files\a2a\a2a.exe`, `C:\Program Files\a2a\data`},
		{`C:\dir with space\`, `C:\data ending in slash\`},
		{`C:\quote"dir\a2a.exe`, `C:\data`},
	}
	for _, c := range cases {
		line := service.WindowsImagePath(c.bin, c.dir)
		args := service.SplitWindowsArgs(line)
		if len(args) != 5 {
			t.Fatalf("%s parsed to %d args (%q); want 5", line, len(args), args)
		}
		if args[0] != c.bin || args[1] != "daemon" || args[2] != "--data-dir" || args[3] != c.dir || args[4] != "--service" {
			t.Errorf("%s parsed to %q; want [%q daemon --data-dir %q --service]", line, args, c.bin, c.dir)
		}
		if service.FlagValue(args, "--data-dir") != c.dir {
			t.Errorf("%s: --data-dir came back as %q, want %q", line, service.FlagValue(args, "--data-dir"), c.dir)
		}
	}
}

func TestWindowsInstallRefusesAServiceForAnotherDataDirectory(t *testing.T) {
	shortenWindowsWaits(t)
	scm := servicetest.New()
	other := t.TempDir()
	if err := scm.Install(service.ServiceSpec{Name: service.WindowsServiceName, Binary: "/other/a2a.exe", DataDir: other,
		ImagePath: service.WindowsImagePath("/other/a2a.exe", other)}); err != nil {
		t.Fatal(err)
	}
	p := windowsPlan(t, scm)
	_, err := service.Install(p)
	if err == nil {
		t.Fatal("service.Install replaced a service that names another data directory; want a refusal naming both")
	}
	if !strings.Contains(err.Error(), other) || !strings.Contains(err.Error(), p.DataDir) {
		t.Errorf("the refusal = %q; it must name both data directories (%s and %s)", err, other, p.DataDir)
	}
}

func TestWindowsReinstallSameDataDirectoryIsIdempotent(t *testing.T) {
	shortenWindowsWaits(t)
	scm := servicetest.New()
	p := windowsPlan(t, scm)
	if _, err := service.Install(p); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Install(p); err != nil {
		t.Fatalf("repeated install for the same data directory failed: %v", err)
	}
	if !scm.Called("update " + service.WindowsServiceName) {
		t.Fatalf("reinstall did not update the existing service; calls: %v", scm.Calls())
	}
}

func TestWindowsInstallInsistsOnSystem(t *testing.T) {
	scm := servicetest.New()
	p := windowsPlan(t, scm)
	p.System, p.SystemSet = false, false
	_, err := service.Install(p)
	if err == nil || !strings.Contains(err.Error(), "--system") {
		t.Fatalf("service.Install without --system = %v; want a refusal naming --system (a Windows service is machine-wide)", err)
	}
	if len(scm.Calls()) != 0 {
		t.Errorf("the SCM was asked something before the refusal: %v", scm.Calls())
	}
}

// A service that is RUNNING with a data directory other than the installed one
// is a failure that names both, not a healthy status.
func TestWindowsStatusNamesBothDataDirectoriesOfARunningService(t *testing.T) {
	shortenWindowsWaits(t)
	scm := servicetest.New()
	p := windowsPlan(t, scm)
	if _, err := service.Install(p); err != nil {
		t.Fatal(err)
	}
	wrong := filepath.Join(t.TempDir(), "wrong-data")
	scm.Restage(service.WindowsServiceName, func(s *servicetest.Service) {
		s.State, s.PID = service.StateRunning, 4242
		s.ImagePath = service.WindowsImagePath(p.Binary, wrong)
		s.ProcImage = p.Binary
	})
	st, err := service.StatusOf(p)
	if err != nil {
		t.Fatalf("service.StatusOf: %v", err)
	}
	if st.Healthy() {
		t.Fatal("a service running the wrong data directory was reported healthy")
	}
	if !strings.Contains(st.Mismatch, wrong) || !strings.Contains(st.Mismatch, p.DataDir) {
		t.Errorf("mismatch = %q; it must name both the configured data directory and the installed one (%s, %s)",
			st.Mismatch, wrong, p.DataDir)
	}
	if !strings.Contains(st.Problem(), wrong) {
		t.Errorf("Problem() = %q; it must carry the mismatch", st.Problem())
	}
}

func TestWindowsStatusQuotesTheRefusalAndItsServiceExitCode(t *testing.T) {
	shortenWindowsWaits(t)
	scm := servicetest.New()
	p := windowsPlan(t, scm)
	if _, err := service.Install(p); err != nil {
		t.Fatal(err)
	}
	rec := service.ConfigRefusal{
		At: time.Now().UTC().Format(time.RFC3339), PID: 99, Exit: service.ExitConfigError,
		Reason: "config.json names no node id", Service: service.WindowsServiceName, Code: service.ExitConfigError,
		Loop: "the service was disabled, so it will not start again until it is enabled",
	}
	if err := service.WriteConfigRefusal(p.DataDir, rec); err != nil {
		t.Fatal(err)
	}
	scm.Restage(service.WindowsServiceName, func(s *servicetest.Service) {
		s.State, s.PID, s.StartType = service.StateStopped, 0, service.StartTypeDisabled
	})
	st, err := service.StatusOf(p)
	if err != nil {
		t.Fatalf("service.StatusOf: %v", err)
	}
	if st.Refusal == "" || st.RefusalCode != service.ExitConfigError {
		t.Fatalf("status refusal = %q code = %d; want the recorded reason and code %d", st.Refusal, st.RefusalCode, service.ExitConfigError)
	}
	note := st.RefusalNote()
	for _, want := range []string{
		"stopped after configuration refusal: config.json names no node id",
		"service exit code 78",
		"disabled",
	} {
		if !strings.Contains(note, want) {
			t.Errorf("the refusal note = %q; it must contain %q", note, want)
		}
	}
	if st.Problem() != note {
		t.Errorf("Problem() = %q; want the refusal note %q", st.Problem(), note)
	}
}

// A definition file with no service behind it is a half-install, and says so in
// its own words instead of "the unit is installed but not loaded".
func TestWindowsStatusSaysWhenTheSCMHasNoServiceBehindTheDefinition(t *testing.T) {
	shortenWindowsWaits(t)
	scm := servicetest.New()
	p := windowsPlan(t, scm)
	if _, err := service.Install(p); err != nil {
		t.Fatal(err)
	}
	if err := scm.Delete(service.WindowsServiceName); err != nil {
		t.Fatal(err)
	}
	st, err := service.StatusOf(p)
	if err != nil {
		t.Fatalf("service.StatusOf: %v", err)
	}
	if st.Healthy() {
		t.Fatal("status was healthy over a definition file with no service")
	}
	if !strings.Contains(st.Note, "the SCM has no such service") {
		t.Errorf("note = %q; want it to say the SCM has no such service", st.Note)
	}
	if !strings.Contains(st.Note, windowsDefinitionPathOrFail(t, p)) {
		t.Errorf("note = %q; want it to name the definition file", st.Note)
	}
}

func windowsDefinitionPathOrFail(t *testing.T, p service.Plan) string {
	t.Helper()
	path, err := p.UnitPath()
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func TestWindowsUninstallStopsDeletesAndLeavesTheDataDirectory(t *testing.T) {
	shortenWindowsWaits(t)
	scm := servicetest.New()
	p := windowsPlan(t, scm)
	res, err := service.Install(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Uninstall(p); err != nil {
		t.Fatalf("service.Uninstall: %v", err)
	}
	if _, ok := scm.Snapshot(service.WindowsServiceName); ok {
		t.Error("the service is still in the SCM after uninstall")
	}
	if !scm.Called("stop "+service.WindowsServiceName) || !scm.Called("delete "+service.WindowsServiceName) {
		t.Errorf("uninstall did not stop and delete the service; calls: %v", scm.Calls())
	}
	if _, err := os.Stat(res.Path); !os.IsNotExist(err) {
		t.Errorf("the definition %s is still there after uninstall: %v", res.Path, err)
	}
	if _, ok := service.ReadRecord(res.Path); ok {
		t.Error("the registration beside the definition survived the uninstall")
	}
	if _, err := os.Stat(p.DataDir); err != nil {
		t.Errorf("uninstall touched the data directory %s: %v", p.DataDir, err)
	}
}

// A stop that does not take must be escalated, and the kill must be recorded:
// a forced stop is a finding, not a clean uninstall.
func TestWindowsUninstallRecordsAForcedKill(t *testing.T) {
	shortenWindowsWaits(t)
	scm := servicetest.New()
	p := windowsPlan(t, scm)
	if _, err := service.Install(p); err != nil {
		t.Fatal(err)
	}
	scm.Restage(service.WindowsServiceName, func(s *servicetest.Service) { s.State, s.PID = service.StateRunning, 4242 })
	scm.IgnoreStop = true // the stop request is accepted and the process does not go
	res, err := service.Uninstall(p)
	if err != nil {
		t.Fatalf("service.Uninstall after a kill it did perform: %v", err)
	}
	if !scm.Called("kill " + service.WindowsServiceName) {
		t.Errorf("no kill was attempted; calls: %v", scm.Calls())
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "killed pid 4242") || !strings.Contains(joined, "forced stop is a finding") {
		t.Errorf("warnings = %q; want the kill recorded as a finding", joined)
	}
}

func TestWindowsUninstallFailsWhenTheServiceWillNotStop(t *testing.T) {
	shortenWindowsWaits(t)
	scm := servicetest.New()
	p := windowsPlan(t, scm)
	if _, err := service.Install(p); err != nil {
		t.Fatal(err)
	}
	scm.Restage(service.WindowsServiceName, func(s *servicetest.Service) { s.State, s.PID = service.StateRunning, 4242 })
	scm.IgnoreStop, scm.IgnoreKill = true, true
	_, err := service.Uninstall(p)
	if err == nil {
		t.Fatal("uninstall succeeded over a service that is still running")
	}
	if !strings.Contains(err.Error(), "still running") {
		t.Errorf("the uninstall failure = %q; want it to say the service is still running", err)
	}
}

// The registration is what a command with no --data-dir resolves the node from
// (batch twenty-four's order, unchanged).
func TestWindowsRecordIsWhatResolutionReads(t *testing.T) {
	shortenWindowsWaits(t)
	scm := servicetest.New()
	p := windowsPlan(t, scm)
	if _, err := service.Install(p); err != nil {
		t.Fatal(err)
	}
	// Ask a plan with no --data-dir named at all.
	q := p
	q.DataDir = ""
	got := service.Resolve(q)
	if filepath.Clean(got.Dir) != filepath.Clean(p.DataDir) {
		t.Errorf("resolution found %q (source %s); want the installed data directory %q", got.Dir, got.Source, p.DataDir)
	}
}

// The definition file is a record an operator can read: the same four facts the
// SCM was given, in words.
func TestWindowsDefinitionShowsWhatWasInstalled(t *testing.T) {
	spec := windowsSpecFor(`C:\a2a\a2a.exe`, `C:\a2a\data`)
	text := service.RenderWindowsDefinition(spec)
	for _, want := range []string{
		"service=a2a",
		"start=auto",
		"failure=restart 5000ms x3 within 86400s",
		"image=" + spec.ImagePath,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the definition does not say %q:\n%s", want, text)
		}
	}
}

func windowsSpecFor(bin, dir string) service.ServiceSpec { return service.WindowsSpecFor(bin, dir) }

// A run record that landed but could not be proven durable (Windows) is not a
// failed write, and must not be reported as one: the record is how a command
// finds the node. Since batch thirty-one the write says which promise it got
// instead of returning an error, so the record path has no error to ignore.
func TestTheRunRecordIsWrittenWhateverTheDurabilityVerdict(t *testing.T) {
	dir := t.TempDir()
	path := service.RunRecordPath(dir)
	if err := service.WriteRunRecord(dir, service.RunRecord{PID: 1, DataDir: dir, APIAddr: "127.0.0.1:1"}); err != nil {
		t.Fatalf("service.WriteRunRecord: %v", err)
	}
	var rec service.RunRecord
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the record was not written: %v", err)
	}
	if err := json.Unmarshal(b, &rec); err != nil || rec.PID != 1 {
		t.Fatalf("the record does not read back: %v (%s)", err, b)
	}
	if d, err := fsutil.WriteJSONAtomic(filepath.Join(dir, "probe.json"), map[string]int{"a": 1}, 0o600); err != nil {
		t.Fatalf("a durable write on this host: %v", err)
	} else if d != fsutil.PlatformDurability() {
		t.Errorf("the write reported %q durability and the platform says %q", d, fsutil.PlatformDurability())
	}
}
