// The service commands through the package that answers the operator's three
// questions: is the unit installed, is it loaded, and can it reach a peer right
// now. A running process is not a healthy service, and these tests hold that
// line.

package service

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/localapi"
)

type fakeRunner struct {
	calls []string
	reply func(name string, args []string) (string, error)
}

func (f *fakeRunner) Run(name string, args ...string) (string, error) {
	f.calls = append(f.calls, strings.Join(append([]string{name}, args...), " "))
	if f.reply != nil {
		return f.reply(name, args)
	}
	return "", nil
}

func (f *fakeRunner) called(want string) bool {
	for _, c := range f.calls {
		if c == want {
			return true
		}
	}
	return false
}

// fakeSupervisor is the state a fake launchd/systemd keeps across calls: what
// an install, a stop and a removal do to it. A fake that answers the same way
// whatever it was told cannot tell an uninstall that took effect from one that
// did not (batch twenty-two, items 5 and 6).
type fakeSupervisor struct {
	loaded  bool
	active  bool
	pid     int
	program string
	args    string
}

func (f *fakeSupervisor) systemctl(p Plan, args []string) string {
	joined := strings.Join(args, " ")
	switch {
	case strings.Contains(joined, "daemon-reload"):
		// After the unit file is gone this is what makes the supervisor
		// forget it; the tests that remove a unit rely on that. Both
		// domains are checked, because uninstall removes the unit it finds,
		// not the one the flags name.
		if !anyUnitFileExists(p) {
			f.loaded, f.active, f.pid = false, false, 0
		}
	case strings.Contains(joined, "enable"):
		f.loaded, f.active, f.pid = true, true, 4242
		f.program, f.args = p.Binary, systemdArg(p.Binary)+" daemon --data-dir "+systemdArg(p.DataDir)
	case strings.Contains(joined, "disable"):
		f.active, f.pid = false, 0
	}
	if !f.loaded {
		return "LoadState=not-found\nActiveState=inactive\nMainPID=0"
	}
	out := fmt.Sprintf("LoadState=loaded\nActiveState=%s\nMainPID=%d", map[bool]string{true: "active", false: "inactive"}[f.active], f.pid)
	if f.active {
		out += "\nFragmentPath=" + mustPath(p)
		out += fmt.Sprintf("\nExecStart={ path=%s ; argv[]=%s ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=%d ; code=(null) ; status=0/0 }",
			f.program, f.args, f.pid)
	}
	return out
}

func (f *fakeSupervisor) launchctl(p Plan, args []string) (string, error) {
	joined := strings.Join(args, " ")
	switch {
	case strings.HasPrefix(joined, "bootstrap"):
		f.loaded, f.active, f.pid = true, true, 4242
		f.program, f.args = p.Binary, p.Binary+" daemon --data-dir "+p.DataDir
		return "", nil
	case strings.HasPrefix(joined, "bootout"):
		f.loaded, f.active, f.pid = false, false, 0
		return "", nil
	}
	if !f.loaded {
		return "", fmt.Errorf("launchctl: no such job")
	}
	return fmt.Sprintf("program = %s\narguments = {\n	%s\n	daemon\n	--data-dir\n	%s\n}\npid = %d\n",
		f.program, f.program, p.DataDir, f.pid), nil
}

func anyUnitFileExists(p Plan) bool {
	for _, c := range p.unitCandidates() {
		if _, err := os.Stat(c.Path); err == nil {
			return true
		}
	}
	return false
}

func mustPath(p Plan) string {
	path, _ := p.UnitPath()
	return path
}

// planFor stages one install under a temporary root: the unit file is written
// there, the supervisor is a fake that records the commands, and the data
// directory holds a dummy binary and a log directory.
func planFor(t *testing.T, osName string, system bool) (Plan, *fakeRunner) {
	t.Helper()
	root := t.TempDir()
	dd := filepath.Join(root, "data")
	bin := filepath.Join(root, "bin", "a2a")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := Plan{OS: osName, System: system, DataDir: dd, Binary: bin,
		Prefix: filepath.Join(root, "root"), Home: "/home/tester", UID: 501, EUID: 0}
	sup := &fakeSupervisor{}
	r := &fakeRunner{}
	r.reply = func(name string, args []string) (string, error) {
		switch name {
		case "systemctl":
			return sup.systemctl(p, args), nil
		case "launchctl":
			return sup.launchctl(p, args)
		}
		return "", nil
	}
	p.Runner = r
	return p, r
}

// servePeers writes run/api.addr and run/api.token and answers /local/v1/peers
// with the given rows, so the reachability probe runs its real code path.
func servePeers(t *testing.T, dd string, peers []localapi.PathInfo) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/local/v1/peers" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(peers)
	}))
	t.Cleanup(srv.Close)
	if err := os.MkdirAll(filepath.Join(dd, "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dd, "run", "api.addr"), []byte(strings.TrimPrefix(srv.URL, "http://")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dd, "run", "api.token"), []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func activeReply(name string, args []string) (string, error) {
	for _, a := range args {
		if a == "show" {
			return "LoadState=loaded\nActiveState=active\nMainPID=4242", nil
		}
	}
	return "", nil
}

func TestStatusNotInstalled(t *testing.T) {
	p, _ := planFor(t, "linux", false)
	st, err := StatusOf(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Installed {
		t.Fatal("status says installed with no unit file")
	}
	if st.Healthy() {
		t.Fatal("a service that is not installed is healthy")
	}
	if st.ExitCode() != 1 {
		t.Fatalf("exit code = %d, want 1", st.ExitCode())
	}
	if !strings.Contains(st.Problem(), "not installed") {
		t.Fatalf("problem = %q, want it to say not installed", st.Problem())
	}
	if !strings.HasSuffix(st.Path, filepath.FromSlash("systemd/user/a2a.service")) {
		t.Fatalf("path = %q", st.Path)
	}
}

func TestStatusInstalledLoadedAndReachable(t *testing.T) {
	p, r := planFor(t, "linux", false)
	if _, err := Install(p); err != nil {
		t.Fatal(err)
	}
	r.reply = activeReply
	servePeers(t, p.DataDir, []localapi.PathInfo{
		{Peer: "lin-02", Verdict: "SILENT", EvidenceAgeS: 400},
		{Peer: "lin-01", Verdict: "UP", EvidenceAgeS: 12},
		{Peer: "lin-03", Verdict: "UP", EvidenceAgeS: 40},
	})
	st, err := StatusOf(p)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Installed || !st.Loaded || st.PID != 4242 {
		t.Fatalf("installed=%v loaded=%v pid=%d, want true true 4242", st.Installed, st.Loaded, st.PID)
	}
	if !st.Reachable || st.Peer != "lin-01" || st.EvidenceAgeS != 12 {
		t.Fatalf("reach = %v peer=%q age=%d, want the freshest up peer", st.Reachable, st.Peer, st.EvidenceAgeS)
	}
	if !st.Healthy() || st.ExitCode() != 0 {
		t.Fatalf("healthy=%v exit=%d, want 0", st.Healthy(), st.ExitCode())
	}
}

// The case the operator hit on three macOS machines: the process is up, the
// API answers, and every peer is silent. Status must say so in those words.
func TestStatusInstalledLoadedButNoPeerReachable(t *testing.T) {
	p, r := planFor(t, "linux", false)
	if _, err := Install(p); err != nil {
		t.Fatal(err)
	}
	r.reply = activeReply
	servePeers(t, p.DataDir, []localapi.PathInfo{
		{Peer: "lin-01", Verdict: "SILENT", EvidenceAgeS: -1},
		{Peer: "lin-02", Verdict: "SILENT", EvidenceAgeS: 900},
	})
	st, err := StatusOf(p)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Installed || !st.Loaded || st.PID <= 0 {
		t.Fatalf("installed=%v loaded=%v pid=%d, want a running service", st.Installed, st.Loaded, st.PID)
	}
	if st.Reachable {
		t.Fatal("status calls a service with no peer reachable 'reachable'")
	}
	if st.Note != "no peer has been reachable since the last start" {
		t.Fatalf("note = %q, want the exact operator sentence", st.Note)
	}
	if st.ExitCode() != 1 {
		t.Fatalf("exit code = %d, want 1", st.ExitCode())
	}
}

// A node with no peers has nothing to reach; that is a different sentence from
// "no peer has been reachable", and saying the wrong one would send an operator
// looking for a network fault that cannot exist.
func TestStatusWithNoPeersSaysThereIsNothingToReach(t *testing.T) {
	p, r := planFor(t, "linux", false)
	if _, err := Install(p); err != nil {
		t.Fatal(err)
	}
	r.reply = activeReply
	servePeers(t, p.DataDir, nil)
	st, err := StatusOf(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Reachable {
		t.Fatal("a node with no peers reported reachable")
	}
	if st.Note != "this node has no peers in the roster, so there is nothing to reach" {
		t.Fatalf("note = %q", st.Note)
	}
	if st.ExitCode() != 1 {
		t.Fatalf("exit code = %d, want 1", st.ExitCode())
	}
}

func TestStatusInstalledButNotLoaded(t *testing.T) {
	p, r := planFor(t, "linux", false)
	if _, err := Install(p); err != nil {
		t.Fatal(err)
	}
	r.reply = func(name string, args []string) (string, error) {
		return "LoadState=loaded\nActiveState=inactive\nMainPID=0", nil
	}
	st, err := StatusOf(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Loaded || st.Reachable {
		t.Fatalf("loaded=%v reachable=%v, want false false", st.Loaded, st.Reachable)
	}
	if st.ExitCode() != 1 {
		t.Fatalf("exit code = %d, want 1", st.ExitCode())
	}
}

func TestInstallRefusesAnotherUnitForTheSameDataDirectory(t *testing.T) {
	p, _ := planFor(t, "linux", true)
	dir := filepath.Join(p.Prefix, "etc", "systemd", "system")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "a2a-old.service")
	body := "[Service]\nExecStart=/usr/local/bin/a2a daemon --data-dir " + p.DataDir + "\n"
	if err := os.WriteFile(other, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Install(p)
	if err == nil {
		t.Fatal("install accepted a second unit for the same data directory")
	}
	if !strings.Contains(err.Error(), "a2a-old.service") {
		t.Fatalf("error = %v; want it to name the unit that already exists", err)
	}
	path, err := p.UnitPath()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("the refused install wrote its own unit anyway")
	}
}

// The other domain counts too: a user unit and a system unit for one data
// directory are two daemons and one lock.
func TestInstallRefusesAUnitInTheOtherDomain(t *testing.T) {
	p, _ := planFor(t, "linux", false)
	user, err := Install(p)
	if err != nil {
		t.Fatal(err)
	}
	p.System = true
	_, err = Install(p)
	if err == nil {
		t.Fatal("a system install accepted a data directory that already has a user unit")
	}
	if !strings.Contains(err.Error(), user.Path) {
		t.Fatalf("error = %v; want it to name %s", err, user.Path)
	}
}

// The duplicate-install check parses the unit for its arguments, so it must
// recognise every shape this package writes: a whole argument, a prefix of a
// longer path, the = form, a quoted path with a space, and a doubled %.
func TestUnitParseReadsWhatTheWriterWrote(t *testing.T) {
	spec, err := parseUnitText("linux", "ExecStart=/bin/a2a daemon --data-dir=/var/lib/a2a\n")
	if err != nil || spec.DataDir != "/var/lib/a2a" {
		t.Fatalf("the = form: spec=%+v err=%v", spec, err)
	}
	spec, err = parseUnitText("linux", "ExecStart=/bin/a2a daemon --data-dir /var/lib/a2a2\n")
	if err != nil || spec.DataDir != "/var/lib/a2a2" {
		t.Fatalf("a longer path must read as its whole value: spec=%+v err=%v", spec, err)
	}
	p, _ := planFor(t, "linux", true)
	p.DataDir = filepath.Join(filepath.Dir(p.DataDir), "a2a 100% data")
	if err := os.MkdirAll(filepath.Join(p.DataDir, "log"), 0o755); err != nil {
		t.Fatal(err)
	}
	unit := readRendered(t, p)
	spec, err = parseUnitText("linux", unit)
	if err != nil {
		t.Fatalf("the unit this package wrote does not parse: %v\n%s", err, unit)
	}
	if spec.DataDir != p.DataDir {
		t.Fatalf("parsed data directory %q, want %q\n%s", spec.DataDir, p.DataDir, unit)
	}
	plist, err := parseUnitText("darwin", readRendered(t, mustPlan(t, "darwin")))
	if err != nil {
		t.Fatalf("the plist this package wrote does not parse: %v", err)
	}
	if plist.DataDir == "" {
		t.Fatal("the plist's --data-dir was not read")
	}
}

func mustPlan(t *testing.T, osName string) Plan {
	p, _ := planFor(t, osName, false)
	return p
}

func TestUninstallRemovesTheUnitFile(t *testing.T) {
	p, r := planFor(t, "linux", false)
	res, err := Install(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(res.Path); err != nil {
		t.Fatalf("install did not write %s: %v", res.Path, err)
	}
	ures, err := Uninstall(p)
	if err != nil {
		t.Fatal(err)
	}
	if ures.Path != res.Path {
		t.Fatalf("uninstall path = %q, want %q", ures.Path, res.Path)
	}
	if _, err := os.Stat(res.Path); !os.IsNotExist(err) {
		t.Fatalf("the unit file survived uninstall (stat error %v)", err)
	}
	if !r.called("systemctl --user disable --now a2a.service") {
		t.Fatalf("uninstall did not stop the unit; calls: %v", r.calls)
	}
	if _, err := Uninstall(p); err == nil {
		t.Fatal("uninstalling twice did not report that nothing is installed")
	}
}

func TestReachFromPeersNeedsUpEvidence(t *testing.T) {
	got := ReachFromPeers([]localapi.PathInfo{
		{Peer: "a", Verdict: "STALE", EvidenceAgeS: 200},
		{Peer: "b", Verdict: "SILENT", EvidenceAgeS: -1},
	})
	if got.Any {
		t.Fatalf("reach = %+v, want none", got)
	}
	got = ReachFromPeers([]localapi.PathInfo{
		{Peer: "a", Verdict: "UP", EvidenceAgeS: 40},
		{Peer: "b", Verdict: "UP", EvidenceAgeS: 3},
	})
	if !got.Any || got.Peer != "b" || got.EvidenceAgeS != 3 {
		t.Fatalf("reach = %+v, want peer b at 3s", got)
	}
}

func TestUnsupportedOSIsRefused(t *testing.T) {
	p, _ := planFor(t, "windows", false)
	if _, err := Install(p); err == nil {
		t.Fatal("install accepted a platform this build has no adapter for")
	}
	if _, err := StatusOf(p); err == nil {
		t.Fatal("status accepted a platform this build has no adapter for")
	}
}

// Observed facts and stated facts are one input, not two implementations: the
// same state reached through the real probes (unit file, supervisor, local API)
// and the same state stated by hand must produce the same Status, field for
// field. This is what makes the stated-facts tests in internal/cli tests of the
// product rather than of a mock.
func TestStatedFactsAreTheSameInputAsObservedFacts(t *testing.T) {
	cases := []struct {
		name    string
		osName  string
		peers   []localapi.PathInfo
		serve   bool
		reply   func(name string, args []string) (string, error)
		install bool
		healthy bool
	}{
		{
			name: "running-and-reachable", osName: "linux", install: true, healthy: true,
			serve: true,
			peers: []localapi.PathInfo{
				{Peer: "lin-01", Verdict: "UP", EvidenceAgeS: 7},
				{Peer: "lin-02", Verdict: "SILENT", EvidenceAgeS: 300},
			},
			reply: activeReply,
		},
		{
			name: "running-and-silent", osName: "darwin", install: true,
			serve: true,
			peers: []localapi.PathInfo{
				{Peer: "lin-01", Verdict: "SILENT", EvidenceAgeS: -1},
				{Peer: "lin-02", Verdict: "SILENT", EvidenceAgeS: 900},
			},
			reply: activeReply,
		},
		{
			name: "running-with-no-peers", osName: "linux", install: true, serve: true,
			reply: activeReply,
		},
		{
			name: "installed-but-not-loaded", osName: "linux", install: true,
			reply: func(string, []string) (string, error) {
				return "LoadState=loaded\nActiveState=inactive\nMainPID=0", nil
			},
		},
		{
			name: "not-installed", osName: "darwin",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			p, r := planFor(t, tc.osName, false)
			if tc.install {
				if _, err := Install(p); err != nil {
					t.Fatal(err)
				}
			}
			r.reply = tc.reply
			if tc.serve {
				servePeers(t, p.DataDir, tc.peers)
			}
			observed, err := StatusOf(p)
			if err != nil {
				t.Fatal(err)
			}
			if observed.Healthy() != tc.healthy {
				t.Fatalf("observed healthy=%v, want %v (status %+v)", observed.Healthy(), tc.healthy, observed)
			}

			// The same facts, stated: every unit the host reported, with the
			// same answers, and the same peer evidence.
			stated := Facts{
				Units: append([]Unit(nil), observed.Units...),
				Reach: Reach{
					Any:          observed.Reachable,
					Peer:         observed.Peer,
					EvidenceAgeS: observed.EvidenceAgeS,
					Peers:        len(tc.peers),
				},
			}
			p.Facts = &stated
			got, err := StatusOf(p)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(observed, got) {
				t.Fatalf("stated facts gave a different status than the probes\nobserved: %+v\nstated:   %+v", observed, got)
			}
		})
	}
}

// The platform may change the words and the unit path; it must not change the
// verdict. Both OS values are exercised on whichever host runs the tests, so a
// rule that only works on the build host fails here.
func TestVerdictDoesNotDependOnThePlatform(t *testing.T) {
	up := Reach{Any: true, Peer: "lin-01", EvidenceAgeS: 7, Peers: 2}
	silent := Reach{Any: false, EvidenceAgeS: -1, Peers: 2}
	states := []struct {
		name    string
		facts   Facts
		healthy bool
		note    string
	}{
		{"running-and-reachable", Facts{UnitPath: "/u", Installed: true, Loaded: true, PID: 42, Reach: up}, true, ""},
		{"running-and-unreachable", Facts{UnitPath: "/u", Installed: true, Loaded: true, PID: 42, Reach: silent}, false, NoteNoPeer},
		{"no-process", Facts{UnitPath: "/u", Installed: true, Loaded: true, Reach: silent}, false, NoteNoProcess},
		{"not-loaded", Facts{UnitPath: "/u", Installed: true}, false, NoteNotLoaded},
		{"not-installed", Facts{UnitPath: "/u"}, false, ""},
	}
	for _, s := range states {
		s := s
		for _, osName := range []string{"linux", "darwin"} {
			osName := osName
			t.Run(s.name+"/"+osName, func(t *testing.T) {
				f := s.facts
				p := Plan{OS: osName, DataDir: "/var/lib/a2a", Home: "/home/tester", Facts: &f}
				st, err := StatusOf(p)
				if err != nil {
					t.Fatal(err)
				}
				if st.Healthy() != s.healthy || st.ExitCode() != boolCode(s.healthy) {
					t.Fatalf("%s: healthy=%v exit=%d, want %v/%d", osName, st.Healthy(), st.ExitCode(), s.healthy, boolCode(s.healthy))
				}
				if !strings.HasPrefix(st.Note, s.note) {
					t.Fatalf("%s: note = %q, want %q", osName, st.Note, s.note)
				}
				names := strings.Contains(st.Note, "Local Network")
				if names != (osName == "darwin" && s.name == "running-and-unreachable") {
					t.Fatalf("%s: note %q mentions the Local Network permission = %v, want %v", osName, st.Note, names, osName == "darwin")
				}
			})
		}
	}
}

func boolCode(healthy bool) int {
	if healthy {
		return 0
	}
	return 1
}

// Both unit formats are rendered from one contract. This runs on every
// platform, so a change to either renderer is checked on Linux CI even though
// only one of them is ever loaded here.
func TestRenderBothPlatformsAgreeOnTheContract(t *testing.T) {
	lp, _ := planFor(t, "linux", true)
	l, err := Render(lp)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ExecStart=" + lp.Binary + " daemon --data-dir " + lp.DataDir,
		"Restart=on-failure",
		"RestartSec=10",
		"RestartPreventExitStatus=78",
		"TimeoutStopSec=10",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(l, want) {
			t.Errorf("systemd unit lacks %q:\n%s", want, l)
		}
	}

	dp, _ := planFor(t, "darwin", false)
	d, err := Render(dp)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"<key>Label</key>\n\t<string>org.a2a.daemon</string>",
		"<string>" + dp.Binary + "</string>",
		"<string>--data-dir</string>",
		"<string>" + dp.DataDir + "</string>",
		"<key>RunAtLoad</key>\n\t<true/>",
		"<key>KeepAlive</key>\n\t<dict>\n\t\t<key>PathState</key>\n\t\t<dict>\n\t\t\t<key>" + dp.RunMarker() + "</key>\n\t\t\t<true/>\n\t\t</dict>\n\t</dict>",
		"<key>ThrottleInterval</key>\n\t<integer>10</integer>",
		filepath.Join(dp.DataDir, "log", "a2a.out.log"),
	} {
		if !strings.Contains(d, want) {
			t.Errorf("launchd unit lacks %q:\n%s", want, d)
		}
	}
	if strings.Contains(d, "<key>UserName</key>") {
		t.Error("a user LaunchAgent names an account; it must run as the installing user")
	}
}

// read and readRendered are shared by the per-platform unit tests.
func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func readRendered(t *testing.T, p Plan) string {
	t.Helper()
	s, err := Render(p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
