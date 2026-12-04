// A node has two places a unit can live - the per-user one and the
// per-system one - and `a2a service status` must answer for the node, not for
// the flag it happened to be given. A node installed with `--system` and asked
// by a plain `a2a service status` used to answer "not installed", because the
// command only looked where its own flags would install; the operator then
// reinstalled a unit that was already there, or concluded the service was gone.
//
// These tests hold four states - user unit only, system unit only, both,
// neither - observed from a staged tree (no launchd, no systemd) and stated as
// facts. Each row's verdict is checked, and each row is re-run with one fact
// flipped, where the same assertions must fail.

package service

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// supervisor is a fake launchd/systemd that answers `print`/`show` for the
// domains named, and "not loaded" for every other domain.
type supervisor struct {
	pid int
	// loaded is the set of domains that have the unit: "system" or "user".
	loaded map[string]bool
	calls  []string
	// plan, when set, lets the fake forget a unit whose file is gone after a
	// reload - what a real supervisor does, and what uninstall checks.
	plan *Plan
}

func (s *supervisor) Run(name string, args ...string) (string, error) {
	joined := strings.Join(append([]string{name}, args...), " ")
	s.calls = append(s.calls, joined)
	system := false
	switch name {
	case "launchctl":
		system = strings.Contains(joined, " system/") || strings.Contains(joined, " system ")
	case "systemctl":
		system = !strings.Contains(joined, "--user")
	}
	domain := "user"
	if system {
		domain = "system"
	}
	known := s.loaded[domain]
	switch {
	case strings.Contains(joined, "disable") || strings.Contains(joined, "bootout"):
		if !known {
			return "", fmt.Errorf("%s: no such service", joined)
		}
		s.loaded[domain] = false
		return "", nil
	case strings.Contains(joined, "daemon-reload"):
		if s.plan != nil && !anyUnitFileExists(*s.plan) {
			s.loaded[domain] = false
		}
		return "", nil
	}
	if !known {
		if name == "systemctl" && strings.Contains(joined, "show") {
			// systemctl answers for a unit it does not have; it does not
			// fail the question.
			return "LoadState=not-found\nActiveState=inactive\nMainPID=0", nil
		}
		return "", fmt.Errorf("%s: no such service", joined)
	}
	if name == "launchctl" {
		return fmt.Sprintf("pid = %d", s.pid), nil
	}
	return fmt.Sprintf("LoadState=loaded\nActiveState=active\nMainPID=%d", s.pid), nil
}

func (s *supervisor) called(want string) bool {
	for _, c := range s.calls {
		if strings.Contains(c, want) {
			return true
		}
	}
	return false
}

// stagedUnit writes one unit file under a staged prefix and returns its path and
// the kind and --system flag that name it.
func stagedUnit(t *testing.T, p Plan, system bool) (string, string) {
	t.Helper()
	switch p.os() {
	case "darwin":
		if system {
			path := p.rooted("/Library/LaunchDaemons/" + DarwinLabel + ".plist")
			writeFile(t, path)
			return path, KindDarwinSyst
		}
		path := p.rooted(filepath.Join(p.Home, "Library/LaunchAgents", DarwinLabel+".plist"))
		writeFile(t, path)
		return path, KindDarwinUser
	default:
		if system {
			path := p.rooted("/etc/systemd/system/" + LinuxUnitName)
			writeFile(t, path)
			return path, KindLinuxSystem
		}
		path := p.rooted(filepath.Join(p.Home, ".config/systemd/user", LinuxUnitName))
		writeFile(t, path)
		return path, KindLinuxUser
	}
}

func writeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("unit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The bug, as it was reported: a loaded LaunchDaemon and a plain
// `a2a service status` (no --system) said "not installed".
func TestStatusFindsTheSystemUnitWithoutTheFlag(t *testing.T) {
	for _, osName := range []string{"linux", "darwin"} {
		t.Run(osName, func(t *testing.T) {
			p, _ := planFor(t, osName, false) // no --system on the command line
			path, kind := stagedUnit(t, p, true)
			sup := &supervisor{pid: 4242, loaded: map[string]bool{"system": true}}
			p.Runner = sup

			st, err := StatusOf(p)
			if err != nil {
				t.Fatal(err)
			}
			if !st.Installed {
				t.Fatalf("a unit installed with --system is reported as not installed: %+v", st)
			}
			if st.Kind != kind || st.Path != path {
				t.Fatalf("found %q at %q, want %q at %q", st.Kind, st.Path, kind, path)
			}
			if !st.Loaded || st.PID != 4242 {
				t.Fatalf("loaded=%v pid=%d, want loaded with pid 4242", st.Loaded, st.PID)
			}
			// The reachability answer is the same question either way: a daemon
			// answering the local API, or no daemon at all.
			if !sup.called(printOrShow(osName, true)) {
				t.Fatalf("status did not ask the supervisor about the system unit; calls: %v", sup.calls)
			}
		})
	}
}

// printOrShow is the supervisor command that reports one domain's unit.
func printOrShow(osName string, system bool) string {
	domain := "system"
	if !system {
		domain = fmt.Sprintf("gui/%d", 501)
	}
	if osName == "darwin" {
		return "launchctl print " + domain + "/"
	}
	if system {
		return "systemctl show a2a.service"
	}
	return "systemctl --user show a2a.service"
}

// The four states, stated as facts, each with the verdict it must produce and
// a flip that must break that verdict.
func TestStatusNamesTheUnitItFound(t *testing.T) {
	up := Reach{Any: true, Peer: "lin-01", EvidenceAgeS: 4, Peers: 1}
	for _, osName := range []string{"linux", "darwin"} {
		t.Run(osName, func(t *testing.T) {
			p := Plan{OS: osName, DataDir: "/var/lib/a2a", Home: "/home/op", UID: 501}
			c := p.unitCandidates()
			if len(c) != 2 {
				t.Fatalf("want a user and a system candidate, got %+v", c)
			}
			user, system := c[0], c[1]

			cases := []struct {
				name     string
				units    []Unit
				wantKind string
				wantPath string
				wantInst bool
				conflict bool
				problem  string
			}{
				{
					name: "user only",
					units: []Unit{
						{Path: user.Path, Kind: user.Kind, Installed: true, Loaded: true, PID: 7},
						{Path: system.Path, Kind: system.Kind, System: true},
					},
					wantKind: user.Kind, wantPath: user.Path, wantInst: true,
				},
				{
					name: "system only",
					units: []Unit{
						{Path: user.Path, Kind: user.Kind},
						{Path: system.Path, Kind: system.Kind, System: true, Installed: true, Loaded: true, PID: 9},
					},
					wantKind: system.Kind, wantPath: system.Path, wantInst: true,
				},
				{
					name: "both",
					units: []Unit{
						{Path: user.Path, Kind: user.Kind, Installed: true, Loaded: true, PID: 7},
						{Path: system.Path, Kind: system.Kind, System: true, Installed: true},
					},
					wantKind: user.Kind, wantPath: user.Path, wantInst: true, conflict: true,
					problem: "two units are installed",
				},
				{
					name: "neither",
					units: []Unit{
						{Path: user.Path, Kind: user.Kind},
						{Path: system.Path, Kind: system.Kind, System: true},
					},
					wantInst: false, problem: "the service is not installed",
				},
			}
			for _, tc := range cases {
				tc := tc
				t.Run(tc.name, func(t *testing.T) {
					check := func(st Status) {
						t.Helper()
						if st.Installed != tc.wantInst {
							t.Errorf("installed=%v, want %v (units %+v)", st.Installed, tc.wantInst, st.Units)
						}
						if tc.wantInst {
							if st.Kind != tc.wantKind || st.Path != tc.wantPath {
								t.Errorf("reported %q at %q, want %q at %q", st.Kind, st.Path, tc.wantKind, tc.wantPath)
							}
						}
						if st.Conflict != tc.conflict {
							t.Errorf("conflict=%v, want %v", st.Conflict, tc.conflict)
						}
						if len(st.Units) != 2 {
							t.Errorf("status looked at %d unit(s), want both candidates", len(st.Units))
						}
						if tc.problem != "" && !strings.Contains(st.Problem(), tc.problem) {
							t.Errorf("problem = %q, want it to contain %q", st.Problem(), tc.problem)
						}
					}
					f := Facts{Units: tc.units, Reach: up}
					pp := p
					pp.Facts = &f
					st, err := StatusOf(pp)
					if err != nil {
						t.Fatal(err)
					}
					check(st)

					// The row has to be able to fail: flip the first installed
					// unit (or, when none is installed, install the user one)
					// and the same assertions must disagree.
					flipped := Facts{Units: append([]Unit(nil), tc.units...), Reach: up}
					for i := range flipped.Units {
						if flipped.Units[i].Installed {
							flipped.Units[i].Installed = false
							flipped.Units[i].Loaded, flipped.Units[i].PID = false, 0
							break
						}
						if i == len(flipped.Units)-1 {
							flipped.Units[0].Installed, flipped.Units[0].Loaded, flipped.Units[0].PID = true, true, 7
						}
					}
					pf := p
					pf.Facts = &flipped
					fst, err := StatusOf(pf)
					if err != nil {
						t.Fatal(err)
					}
					if fst.Installed == st.Installed && fst.Conflict == st.Conflict {
						t.Fatalf("the flipped facts %+v produce the same verdict; this row cannot tell the states apart", flipped.Units)
					}
				})
			}
		})
	}
}

// Both units installed is two daemons and one lock: not a healthy service,
// whatever the supervisors say about either one.
func TestStatusWithBothUnitsIsNotHealthy(t *testing.T) {
	p := Plan{OS: "darwin", DataDir: "/var/lib/a2a", Home: "/home/op", UID: 501}
	c := p.unitCandidates()
	f := Facts{Units: []Unit{
		{Path: c[0].Path, Kind: c[0].Kind, Installed: true, Loaded: true, PID: 1},
		{Path: c[1].Path, Kind: c[1].Kind, System: true, Installed: true, Loaded: true, PID: 2},
	}, Reach: Reach{Any: true, Peer: "p", EvidenceAgeS: 1, Peers: 1}}
	st, err := StatusOf(Plan{OS: p.OS, DataDir: p.DataDir, Home: p.Home, UID: p.UID, Facts: &f})
	if err != nil {
		t.Fatal(err)
	}
	if st.Healthy() {
		t.Fatal("two installed units with a reachable peer is reported healthy")
	}
	if !strings.Contains(st.Problem(), c[0].Path) || !strings.Contains(st.Problem(), c[1].Path) {
		t.Fatalf("the conflict does not name both units: %q", st.Problem())
	}
}

// Uninstall removes the unit that is installed, not the one the flags would
// have installed - and refuses when both are there instead of guessing.
func TestUninstallRemovesTheUnitThatIsInstalled(t *testing.T) {
	for _, osName := range []string{"linux", "darwin"} {
		t.Run(osName, func(t *testing.T) {
			p, _ := planFor(t, osName, false)
			path, kind := stagedUnit(t, p, true)
			sup := &supervisor{pid: 1, loaded: map[string]bool{"system": true, "user": true}}
			sup.plan = &p
			p.Runner = sup

			res, err := Uninstall(p)
			if err != nil {
				t.Fatalf("uninstall of a --system install: %v", err)
			}
			if res.Path != path || res.Kind != kind {
				t.Fatalf("removed %q (%s), want %q (%s)", res.Path, res.Kind, path, kind)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("the system unit survived (stat error %v)", err)
			}
			if !sup.called(stopCall(osName, true)) {
				t.Fatalf("uninstall did not stop the system unit; calls: %v", sup.calls)
			}
		})
	}
}

func stopCall(osName string, system bool) string {
	if osName == "darwin" {
		if system {
			return "launchctl bootout system/" + DarwinLabel
		}
		return "launchctl bootout gui/501/" + DarwinLabel
	}
	if system {
		return "systemctl disable --now a2a.service"
	}
	return "systemctl --user disable --now a2a.service"
}

func TestUninstallRefusesWhenBothUnitsAreInstalled(t *testing.T) {
	for _, osName := range []string{"linux", "darwin"} {
		t.Run(osName, func(t *testing.T) {
			p, _ := planFor(t, osName, false)
			userPath, _ := stagedUnit(t, p, false)
			sysPath, _ := stagedUnit(t, p, true)

			if _, err := Uninstall(p); err == nil || !strings.Contains(err.Error(), "two units") {
				t.Fatalf("uninstall with both units installed returned %v, want a refusal naming both", err)
			}
			for _, path := range []string{userPath, sysPath} {
				if _, err := os.Stat(path); err != nil {
					t.Fatalf("a refusal removed %s: %v", path, err)
				}
			}
			// Naming one is enough: --system removes the system unit.
			p.System, p.SystemSet = true, true
			if res, err := Uninstall(p); err != nil || res.Path != sysPath {
				t.Fatalf("uninstall --system = %+v, %v; want the system unit %s", res, err, sysPath)
			}
			if _, err := os.Stat(userPath); err != nil {
				t.Fatalf("uninstall --system removed the user unit too: %v", err)
			}
		})
	}
}
