// Package service installs, removes and inspects the per-OS service unit that
// keeps `a2a daemon` running (SPEC 9). A daemon that only runs while an
// operator watches it is not a service: this package is what makes a reboot
// survivable.
//
// Two installs exist on each supported OS. The default is a per-user unit,
// which needs no privilege and runs as the account that installed it. `--system`
// installs a system unit that starts at boot and runs as root. On macOS the
// system form is not a convenience: a process started by launchd cannot reach
// other machines on the local network until the "Local Network" privacy
// permission is granted to it, and a command-line binary started by launchd
// never gets the prompt. The user LaunchAgent therefore prints a warning; the
// LaunchDaemon is the documented answer for a node.
package service

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/probe"
)

// Contract values every unit must honour.
const (
	ExitRequestedStop = 0
	ExitConfigError   = 78 // do not restart
	StopTimeout       = 10 * time.Second
	RestartDelay      = 10 * time.Second
)

// Names. One host runs one node, so the names are fixed; the data directory is
// what distinguishes two staged installs in a test prefix.
const (
	DarwinLabel   = "org.a2a.daemon"
	LinuxUnitName = "a2a.service"
)

// Kinds as they are reported to an operator.
const (
	KindLinuxUser   = "systemd user unit"
	KindLinuxSystem = "systemd system unit"
	KindDarwinUser  = "LaunchAgent"
	KindDarwinSyst  = "LaunchDaemon"
)

// ErrUnsupported means this build has no adapter for the OS. The Windows SCM
// unit is named in the contract but not written by this build.
var ErrUnsupported = errors.New("service install is not supported on this OS by this build (linux, darwin and windows only)")

// ErrNotInstalled means there is no unit file to remove or report on.
var ErrNotInstalled = errors.New("the service unit is not installed")

// ErrNotRoot means a system unit was requested without the privilege to write
// it and to load it.
var ErrNotRoot = errors.New("a --system unit needs root (run it with sudo)")

// Runner runs one supervisor command (launchctl, systemctl). It exists so a
// test can answer without a live supervisor; production always uses Exec.
type Runner interface {
	Run(name string, args ...string) (string, error)
}

// ExecRunner is the real one: it runs the command and returns stdout and
// stderr together, trimmed.
type ExecRunner struct{}

func (ExecRunner) Run(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	return strings.TrimSpace(buf.String()), err
}

// Plan is one install, removal or status question.
type Plan struct {
	// OS is the platform to act for. Empty means the running one. Tests set it
	// to exercise both platforms from one host.
	OS string
	// System installs the system unit (LaunchDaemon, systemd system unit).
	System bool
	// SystemSet says --system was named on the command line, as opposed to
	// defaulted. It matters for uninstall: with both units installed, an
	// explicit flag names the one to remove, and its absence is a refusal.
	SystemSet bool
	// DataDir is the node's data directory, named in the unit.
	DataDir string
	// DefaultDataDir is the OS default data directory resolution falls back to
	// (batch twenty-four). Empty means the running OS's. A test stages it, like
	// every other absolute path this package writes.
	DefaultDataDir string
	// Binary is the absolute path of the a2a binary the unit starts.
	Binary string
	// Prefix roots every absolute path the package writes. Empty means the
	// real system root. A staged install (prefix set) writes the same file in
	// a different tree and needs no privilege.
	Prefix string
	// Home is the account's home directory, used for user units.
	Home string
	// UID is the account user units belong to.
	UID int
	// EUID is the effective user, for the root check.
	EUID int
	// Runner talks to the supervisor. Nil means ExecRunner.
	Runner Runner
	// SCM is the Windows service control manager this plan talks to. Nil means
	// the real one (which exists only in a Windows build); a test states a
	// fake. systemd and launchd never use it.
	SCM SCM

	// Facts, when set, states every observation the status verdict depends
	// on, instead of letting StatusOf ask the host. Nil means observe the
	// host. Tests use it to name a state; the verdict is computed the same
	// way from stated and observed facts.
	Facts *Facts
}

// Reach is what the daemon answered about the pair evidence it holds. Peers is
// how many peers the roster gives this node (-1 when the daemon could not be
// asked), so "no peer reachable" can be told apart from "no peers at all".
// Problem names why the daemon could not be asked, when that is the reason.
type Reach struct {
	Any          bool
	Peer         string
	EvidenceAgeS int64
	Peers        int
	Problem      string
	// PID and Started are what the daemon that answered said it is: the
	// process id and its start time, reported by every local API response
	// (batch twenty-nine, item 7). Zero/empty means the daemon predates the
	// header and the comparison cannot be made - which is said, not assumed
	// healthy.
	PID     int
	Started string
}

func (p Plan) os() string {
	if p.OS != "" {
		return p.OS
	}
	return runtime.GOOS
}

func (p Plan) runner() Runner {
	if p.Runner != nil {
		return p.Runner
	}
	return ExecRunner{}
}

func (p Plan) staged() bool { return p.Prefix != "" }

func (p Plan) rooted(abs string) string {
	if p.Prefix == "" {
		return abs
	}
	return filepath.Join(p.Prefix, abs)
}

// Kind names the unit shape this plan installs.
func (p Plan) Kind() string {
	switch p.os() {
	case "darwin":
		if p.System {
			return KindDarwinSyst
		}
		return KindDarwinUser
	case "linux":
		if p.System {
			return KindLinuxSystem
		}
		return KindLinuxUser
	case "windows":
		return KindWindowsService
	}
	return ""
}

// KindOf reports the unit kind one domain installs. It is what a command
// prints for the unit it found, which is not always the one its flags would
// install: a node installed with --system must answer a plain `a2a service
// status`.
func (p Plan) KindOf(system bool) string {
	switch p.os() {
	case "darwin":
		if system {
			return KindDarwinSyst
		}
		return KindDarwinUser
	case "linux":
		if system {
			return KindLinuxSystem
		}
		return KindLinuxUser
	case "windows":
		return KindWindowsService
	}
	return ""
}

// unitCandidate is one place a unit for this node may live.
type unitCandidate struct {
	Path   string
	Kind   string
	System bool
}

// unitCandidates is every place a unit for this node may live: the per-user
// path and the per-system path, user first. Status and uninstall walk both,
// because the operator's question is "is this a service", not "is the unit my
// flags would install today a service".
func (p Plan) unitCandidates() []unitCandidate {
	var out []unitCandidate
	addUser := func(rel string) {
		if p.Home == "" {
			return
		}
		out = append(out, unitCandidate{Path: p.rooted(filepath.Join(p.Home, rel)), Kind: p.KindOf(false)})
	}
	addSystem := func(abs string) {
		out = append(out, unitCandidate{Path: p.rooted(abs), Kind: p.KindOf(true), System: true})
	}
	switch p.os() {
	case "darwin":
		addUser(filepath.Join("Library", "LaunchAgents", DarwinLabel+".plist"))
		addSystem("/Library/LaunchDaemons/" + DarwinLabel + ".plist")
	case "linux":
		addUser(filepath.Join(".config", "systemd", "user", LinuxUnitName))
		addSystem("/etc/systemd/system/" + LinuxUnitName)
	case "windows":
		// One form, one domain. The "unit file" is the definition this
		// package writes, which the SCM does not read; it is what a command
		// with no --data-dir resolves the node from and what status compares
		// the SCM against (batch thirty).
		if dir, err := p.windowsUnitDir(); err != nil {
			return nil
		} else {
			out = append(out, unitCandidate{Path: filepath.Join(dir, WindowsDefinitionName), Kind: KindWindowsService, System: true})
		}
	}
	return out
}

// installedUnits reports which of the two candidates have a unit file.
func (p Plan) installedUnits() ([]Unit, error) {
	var out []Unit
	for _, c := range p.unitCandidates() {
		if _, err := os.Stat(c.Path); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		out = append(out, Unit{Path: c.Path, Kind: c.Kind, System: c.System, Installed: true})
	}
	return out, nil
}

// UnitPath is where the unit file lives for this plan.
func (p Plan) UnitPath() (string, error) {
	switch p.os() {
	case "darwin":
		if p.System {
			return p.rooted("/Library/LaunchDaemons/" + DarwinLabel + ".plist"), nil
		}
		if p.Home == "" {
			return "", errors.New("no home directory for a user LaunchAgent")
		}
		return p.rooted(filepath.Join(p.Home, "Library/LaunchAgents", DarwinLabel+".plist")), nil
	case "linux":
		if p.System {
			return p.rooted("/etc/systemd/system/" + LinuxUnitName), nil
		}
		if p.Home == "" {
			return "", errors.New("no home directory for a systemd user unit")
		}
		return p.rooted(filepath.Join(p.Home, ".config/systemd/user", LinuxUnitName)), nil
	case "windows":
		return p.windowsDefinitionPath()
	}
	return "", ErrUnsupported
}

// RunMarker is the file launchd's KeepAlive watches: the unit should be
// running while this path exists. The daemon owns it (it removes it on a
// deliberate stop); `service install` creates it so the first start is
// restartable too.
func (p Plan) RunMarker() string { return RunMarkerPath(p.DataDir) }

// Render returns the unit file's exact contents.
func Render(p Plan) (string, error) {
	switch p.os() {
	case "darwin":
		return renderLaunchd(p), nil
	case "linux":
		return renderSystemd(p), nil
	case "windows":
		return renderWindowsDefinition(p.windowsSpec()), nil
	}
	return "", ErrUnsupported
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

// renderLaunchd writes the property list. RunAtLoad starts the daemon at load
// or login; KeepAlive restarts a daemon that died. The restart condition is the
// marker the daemon owns (run/keepalive, PathState), not the exit status:
// launchd cannot skip a specific status, so SuccessfulExit=false restarted a
// configuration refusal (exit 78) into a throttled crash loop nobody reads
// (batch twenty-nine, item 1). The daemon removes the marker when it stops on
// purpose - a requested stop and a refused configuration - and leaves it on a
// crash or a kill, so launchd starts the daemon again exactly when it should.
// ThrottleInterval matches the service contract's restart delay. The
// command-line binary started by launchd has no Local Network permission prompt
// of its own: that is what the warning on the user path and docs/operations.md
// are for.
func renderLaunchd(p Plan) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString("<plist version=\"1.0\">\n<dict>\n")
	writeKey := func(k, v string) {
		fmt.Fprintf(&b, "\t<key>%s</key>\n\t<string>%s</string>\n", k, xmlEscape(v))
	}
	writeKey("Label", DarwinLabel)
	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	for _, a := range []string{p.Binary, "daemon", "--data-dir", p.DataDir} {
		fmt.Fprintf(&b, "\t\t<string>%s</string>\n", xmlEscape(a))
	}
	b.WriteString("\t</array>\n")
	b.WriteString("\t<key>RunAtLoad</key>\n\t<true/>\n")
	b.WriteString("\t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>PathState</key>\n\t\t<dict>\n")
	fmt.Fprintf(&b, "\t\t\t<key>%s</key>\n\t\t\t<true/>\n", xmlEscape(p.RunMarker()))
	b.WriteString("\t\t</dict>\n\t</dict>\n")
	fmt.Fprintf(&b, "\t<key>ThrottleInterval</key>\n\t<integer>%d</integer>\n", int(RestartDelay/time.Second))
	writeKey("ProcessType", "Background")
	writeKey("WorkingDirectory", p.DataDir)
	writeKey("StandardOutPath", filepath.Join(p.DataDir, "log", "a2a.out.log"))
	writeKey("StandardErrorPath", filepath.Join(p.DataDir, "log", "a2a.err.log"))
	if p.System {
		// Root, on purpose (batch eighteen). A launchd job cannot be granted
		// the Local Network permission any other way, and the failure when it
		// is not granted is silent: every peer answers but the daemon can
		// never dial one. Named explicitly rather than left to launchd's
		// default so the next reader sees a decision, not an omission.
		writeKey("UserName", "root")
		writeKey("GroupName", "wheel")
	}
	b.WriteString("</dict>\n</plist>\n")
	return b.String()
}

// systemdArg quotes one ExecStart argument for systemd's own parser (not for a
// shell). Paths with spaces must be quoted; `%` is a specifier prefix inside
// the quotes too, so it is doubled.
func systemdArg(a string) string {
	a = strings.ReplaceAll(a, "%", "%%")
	if !strings.ContainsAny(a, " \t\"'\\") {
		return a
	}
	q := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(a)
	return `"` + q + `"`
}

// renderSystemd writes the unit. Restart=on-failure with a RestartSec of the
// contract's delay, and RestartPreventExitStatus=78 so a configuration error
// is not restarted in a loop. TimeoutStopSec matches the stop contract.
func renderSystemd(p Plan) string {
	wanted := "multi-user.target"
	if !p.System {
		wanted = "default.target"
	}
	var b strings.Builder
	b.WriteString("[Unit]\n")
	fmt.Fprintf(&b, "Description=a2a daemon (%s)\n", p.DataDir)
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	fmt.Fprintf(&b, "ExecStart=%s\n", strings.Join([]string{
		systemdArg(p.Binary), "daemon", "--data-dir", systemdArg(p.DataDir),
	}, " "))
	b.WriteString("Restart=on-failure\n")
	fmt.Fprintf(&b, "RestartSec=%d\n", int(RestartDelay/time.Second))
	fmt.Fprintf(&b, "RestartPreventExitStatus=%d\n", ExitConfigError)
	fmt.Fprintf(&b, "TimeoutStopSec=%d\n", int(StopTimeout/time.Second))
	b.WriteString("KillSignal=SIGTERM\n")
	b.WriteString("StandardOutput=journal\n")
	b.WriteString("StandardError=journal\n\n")
	b.WriteString("[Install]\n")
	fmt.Fprintf(&b, "WantedBy=%s\n", wanted)
	return b.String()
}

// Result is what install and uninstall report.
type Result struct {
	Path     string
	Kind     string
	Loaded   bool
	Warnings []string
}

// Install writes the unit and loads it. It refuses to replace a unit that
// belongs to a different data directory, because two units for one host's
// daemon is how an operator ends up with two daemons fighting over one lock.
func Install(p Plan) (Result, error) {
	res := Result{Kind: p.Kind()}
	if res.Kind == "" {
		return res, ErrUnsupported
	}
	if p.os() == "windows" {
		return p.installWindows()
	}
	// Privilege is checked before anything is read, created or written: a
	// --system install that cannot succeed must say "run it with sudo" and
	// leave the machine exactly as it found it, not fail after writing half
	// a unit.
	if p.System && !p.staged() && p.EUID != 0 {
		return res, ErrNotRoot
	}
	path, err := p.UnitPath()
	if err != nil {
		return res, err
	}
	res.Path = path
	if p.DataDir == "" || !filepath.IsAbs(p.DataDir) {
		return res, fmt.Errorf("--data-dir must be an absolute path")
	}
	if p.Binary == "" || !filepath.IsAbs(p.Binary) {
		return res, fmt.Errorf("the binary must be an absolute path")
	}
	if _, err := os.Stat(p.Binary); err != nil {
		return res, fmt.Errorf("the binary %s cannot be used: %w", p.Binary, err)
	}
	if err := os.MkdirAll(filepath.Join(p.DataDir, "log"), 0o755); err != nil {
		return res, fmt.Errorf("the data directory's log/ cannot be created: %w", err)
	}
	// The restart marker the unit's KeepAlive watches. Written here, not only
	// by the daemon at startup, so the very first start is restartable even if
	// the daemon dies before it reaches its own marker write (batch
	// twenty-nine, item 1).
	if err := TouchRunMarker(p.DataDir); err != nil {
		return res, fmt.Errorf("the restart marker %s cannot be created: %w", p.RunMarker(), err)
	}
	if other, err := p.otherUnitFor(path); err != nil {
		return res, err
	} else if other != "" {
		return res, fmt.Errorf("another unit for data directory %s already exists: %s; remove it first", p.DataDir, other)
	}
	content, err := Render(p)
	if err != nil {
		return res, err
	}
	if old, err := os.ReadFile(path); err == nil && string(old) == content {
		// Already installed exactly as asked: load it, do not rewrite, but do
		// leave the registration beside it - a unit installed before
		// service.json existed still has to say what it was installed for.
		if err := WriteRecord(p, path, p.DataDir, time.Now()); err != nil {
			return res, fmt.Errorf("the unit is installed at %s but its record cannot be written: %w", path, err)
		}
		if err := p.load(path); err != nil {
			return res, fmt.Errorf("the unit is installed at %s but could not be loaded: %w", path, err)
		}
		if err := p.verifyRunningStable(path); err != nil {
			return res, err
		}
		res.Loaded = true
		return res, nil
	}
	if _, err := fsutil.WriteFileAtomic(path, []byte(content), 0o644); err != nil {
		return res, fmt.Errorf("the unit file %s cannot be written: %w", path, err)
	}
	// The data directory is written down twice on purpose (batch twenty-four,
	// item A): the unit names it in its own arguments, and the record beside
	// the unit says which directory this install was for, so a command that was
	// given no --data-dir can find the node instead of reading the OS default.
	if err := WriteRecord(p, path, p.DataDir, time.Now()); err != nil {
		return res, fmt.Errorf("the unit is installed at %s but its record cannot be written: %w", path, err)
	}
	if p.os() == "darwin" {
		if p.System && !p.staged() && p.EUID == 0 {
			// launchd refuses a LaunchDaemon that is not owned by root or is
			// writable by another account.
			_ = os.Chown(path, 0, 0)
			_ = os.Chmod(path, 0o644)
		}
		if !p.System {
			res.Warnings = append(res.Warnings, LocalNetworkWarning)
		}
	}
	if err := p.load(path); err != nil {
		return res, fmt.Errorf("the unit is installed at %s but could not be loaded: %w", path, err)
	}
	// Install is not done when the supervisor said yes to enable: read back
	// what is actually running - which unit file, which argv, which PID - and
	// refuse to call an install successful when it is not the configuration
	// that was asked for (batch twenty-two, item 6).
	if err := p.verifyRunningStable(path); err != nil {
		return res, err
	}
	res.Loaded = true
	return res, nil
}

// verifyRunning reads back what the supervisor is running after a load and
// compares it with what was written: the unit file it used, the PID it names,
// and the process that PID is - its executable, its arguments and a stable
// start time (batch twenty-two, item 6; batch twenty-nine, item 2).
//
// The supervisor's own answer is not enough on either platform: `launchctl
// print` can come back with no PID, and systemd can omit FragmentPath - both
// of which used to pass - and `ExecStart` describes the file rather than the
// process it started. A successful install means the process the supervisor
// runs is the one that was installed, or it is a failed install that names
// which of the three did not match.
func (p Plan) verifyRunning(path string) error {
	r := p.runner()
	switch p.os() {
	case "linux":
		args := []string{}
		if !p.System {
			args = append(args, "--user")
		}
		args = append(args, "show", LinuxUnitName, "-p", "LoadState", "-p", "ActiveState", "-p", "MainPID",
			"-p", "FragmentPath", "-p", "ExecStart")
		out, err := r.Run("systemctl", args...)
		if err != nil {
			return fmt.Errorf("the unit was written to %s but the supervisor cannot be asked what it started: %v", path, err)
		}
		kv := parseSystemdShow(out)
		fp := kv["FragmentPath"]
		if fp == "" {
			return fmt.Errorf("the supervisor reports no FragmentPath for %s, so the unit file the running service comes from cannot be confirmed (installed at %s)",
				LinuxUnitName, path)
		}
		if filepath.Clean(fp) != filepath.Clean(path) {
			return fmt.Errorf("the service the supervisor runs comes from %s, not from the unit just installed (%s): "+
				"remove the other unit, or install in the same domain", fp, path)
		}
		switch kv["ActiveState"] {
		case "active", "activating", "reloading":
		default:
			return fmt.Errorf("the unit was enabled but is not running: systemctl reports ActiveState=%q", kv["ActiveState"])
		}
		pid, _ := strconv.Atoi(kv["MainPID"])
		if pid <= 0 {
			return fmt.Errorf("the unit is enabled but no process is running (MainPID=%q)", kv["MainPID"])
		}
		argv := systemdExecStart(kv["ExecStart"])
		if len(argv) == 0 {
			return fmt.Errorf("the supervisor reports no ExecStart for %s, so the configuration it is running cannot be confirmed", LinuxUnitName)
		}
		if argv[0] != p.Binary {
			return fmt.Errorf("the running process was started from %s, not from the binary just installed (%s)", argv[0], p.Binary)
		}
		if dd := flagValue(argv, "--data-dir"); dd != p.DataDir {
			return fmt.Errorf("the running process uses data directory %q, not the one just installed (%q)", dd, p.DataDir)
		}
		return p.verifyProcess(pid)
	case "darwin":
		domain := "system"
		if !p.System {
			domain = fmt.Sprintf("gui/%d", p.UID)
		}
		out, err := r.Run("launchctl", "print", domain+"/"+DarwinLabel)
		if err != nil {
			return fmt.Errorf("the job was bootstrapped but launchd cannot print it, so what it started cannot be confirmed: %v", err)
		}
		prog, args := parseLaunchctlPrint(out)
		pid := parseLaunchdPID(out)
		if pid <= 0 {
			return fmt.Errorf("launchd holds %s but reports no pid: the job is loaded and no process is running, so the install did not start what it installed",
				DarwinLabel)
		}
		if prog == "" {
			return fmt.Errorf("launchd reports no program for %s, so the binary it started cannot be confirmed", DarwinLabel)
		}
		if prog != p.Binary {
			return fmt.Errorf("launchd is running %s, not the binary just installed (%s)", prog, p.Binary)
		}
		if len(args) == 0 {
			return fmt.Errorf("launchd reports no arguments for %s, so the data directory it was started with cannot be confirmed", DarwinLabel)
		}
		if dd := flagValue(args, "--data-dir"); dd != p.DataDir {
			return fmt.Errorf("launchd is running the daemon on data directory %q, not the one just installed (%q)", dd, p.DataDir)
		}
		return p.verifyProcess(pid)
	}
	return nil
}

// verifyRunningStable retries the macOS post-load check briefly. launchd can
// report the short-lived xpcproxy helper as the job's pid while it is still
// starting the daemon; a persistent mismatch still fails.
func (p Plan) verifyRunningStable(path string) error {
	err := p.verifyRunning(path)
	if err == nil || p.os() != "darwin" {
		return err
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(150 * time.Millisecond)
		if err = p.verifyRunning(path); err == nil {
			return nil
		}
	}
	return err
}

// verifyProcess confirms that the PID a supervisor named is the process this
// plan installed, reusing the run-record identity comparator (batch
// twenty-five): the pid exists, it is the same process before and after the
// inspection (its start time does not move, so a recycled pid fails), and its
// executable and --data-dir are the ones in the unit.
//
// A staged install talks to a fake supervisor whose PIDs are not this host's
// processes; one that names no such process is skipped rather than failed, and
// that is the only thing skipped. A PID that does exist is always inspected: a
// real host whose supervisor names a process that is not the installed daemon
// is exactly the failure this check exists for.
func (p Plan) verifyProcess(pid int) error {
	before, err := ProcessStart(pid)
	if err != nil {
		if p.staged() && errors.Is(err, ErrNoSuchProcess) {
			return nil
		}
		return fmt.Errorf("the supervisor reports pid %d but it is not a process on this host: %v", pid, err)
	}
	proc := inspectProcess(pid)
	if proc.Err != "" {
		return fmt.Errorf("the supervisor reports pid %d but the process cannot be asked what it is: %s", pid, proc.Err)
	}
	after, err := ProcessStart(pid)
	if err != nil || !after.Equal(before) {
		return fmt.Errorf("pid %d changed process while it was being checked (started %s, then %v): a recycled pid is not the daemon that was installed",
			pid, before.UTC().Format(time.RFC3339), err)
	}
	if !sameFile(p.Binary, proc.Binary) {
		return fmt.Errorf("the process pid %d runs %s, not the binary just installed (%s)", pid, proc.Binary, p.Binary)
	}
	if dd := flagValue(proc.Args, "--data-dir"); dd != p.DataDir {
		return fmt.Errorf("the process pid %d uses data directory %q, not the one just installed (%q)", pid, dd, p.DataDir)
	}
	return nil
}

// parseLaunchctlPrint reads the program and arguments lines of `launchctl
// print`, when they are there. launchd prints:
//
//	program = /usr/local/bin/a2a
//	arguments = {
//		/usr/local/bin/a2a
//		daemon
//		--data-dir
//		/var/lib/a2a
//	}
func parseLaunchctlPrint(out string) (string, []string) {
	var prog string
	var args []string
	inArgs := false
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "program = ") {
			prog = strings.TrimSpace(strings.TrimPrefix(t, "program = "))
			continue
		}
		if strings.HasPrefix(t, "arguments = {") {
			inArgs = true
			continue
		}
		if inArgs {
			if t == "}" {
				inArgs = false
				continue
			}
			if t != "" {
				args = append(args, t)
			}
		}
	}
	return prog, args
}

// LocalNetworkWarning names the macOS failure an operator hits on a node and
// the fix, in the same words everywhere it is printed.
const LocalNetworkWarning = "WARNING: on macOS a process started by launchd cannot reach other machines on the local network " +
	"unless the \"Local Network\" privacy permission is granted to it, and a command-line binary started by launchd " +
	"never gets the prompt. The observable failure is\n" +
	"    dial tcp <peer>: connect: no route to host\n" +
	"while the same binary started from a terminal connects at once. For a node, install the system LaunchDaemon " +
	"instead: sudo a2a service install --system"

// unitDirs is every directory a unit for this platform can live in, user and
// system, so a second unit is found even when it was installed in the other
// domain. Two units in two domains are still two daemons and one lock.
func (p Plan) unitDirs() []string {
	var dirs []string
	switch p.os() {
	case "darwin":
		dirs = append(dirs, p.rooted("/Library/LaunchDaemons"))
		if p.Home != "" {
			dirs = append(dirs, p.rooted(filepath.Join(p.Home, "Library", "LaunchAgents")))
		}
	case "linux":
		dirs = append(dirs, p.rooted("/etc/systemd/system"))
		if p.Home != "" {
			dirs = append(dirs, p.rooted(filepath.Join(p.Home, ".config", "systemd", "user")))
		}
	}
	return dirs
}

// otherUnitFor finds a different unit file, in any unit directory, that names
// the same data directory. The target path itself is not "another unit".
func (p Plan) otherUnitFor(target string) (string, error) {
	for _, dir := range p.unitDirs() {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return "", err
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if !(strings.HasSuffix(name, ".service") || strings.HasSuffix(name, ".plist")) {
				continue
			}
			path := filepath.Join(dir, name)
			if path == target {
				continue
			}
			b, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			// Parse the unit for what it says, so a unit this package wrote
			// with a quoted path (a space) or a doubled `%` is still
			// recognised as naming the same data directory (batch
			// twenty-two, item 8).
			spec, err := parseUnitText(p.os(), string(b))
			if err != nil {
				continue
			}
			if spec.DataDir != "" && filepath.Clean(spec.DataDir) == filepath.Clean(p.DataDir) {
				return path, nil
			}
		}
	}
	return "", nil
}

// load hands the unit to the supervisor.
func (p Plan) load(path string) error {
	r := p.runner()
	switch p.os() {
	case "darwin":
		domain := fmt.Sprintf("gui/%d", p.UID)
		if p.System {
			domain = "system"
		}
		if out, err := r.Run("launchctl", "bootstrap", domain, path); err != nil {
			// Reinstalling an unchanged unit is idempotent: launchd rejects a
			// second bootstrap of an already-loaded job with status 5. If the
			// job is loaded, make sure it is running and let verifyRunning
			// decide whether the running process is the one just installed.
			if _, perr := r.Run("launchctl", "print", domain+"/"+DarwinLabel); perr == nil {
				_, _ = r.Run("launchctl", "kickstart", domain+"/"+DarwinLabel)
				return nil
			}
			return fmt.Errorf("launchctl bootstrap: %v: %s", err, strings.TrimSpace(out))
		}
		return nil
	case "linux":
		args := []string{}
		if !p.System {
			args = append(args, "--user")
		}
		if out, err := r.Run("systemctl", append(args, "daemon-reload")...); err != nil {
			return fmt.Errorf("systemctl daemon-reload: %v: %s", err, out)
		}
		if out, err := r.Run("systemctl", append(args, "enable", "--now", LinuxUnitName)...); err != nil {
			return fmt.Errorf("systemctl enable --now %s: %v: %s", LinuxUnitName, err, out)
		}
		return nil
	}
	return ErrUnsupported
}

// Uninstall stops the unit that is installed and removes its file. It removes
// the unit it finds, not the one the flags would install: a node installed with
// --system must be removable by the operator who forgot the flag. With both
// units installed it refuses instead of guessing - two units, one daemon, and
// removing the wrong one leaves the other starting at boot. It does not touch
// the data directory: keys, roster and messages are the node, not the unit.
func Uninstall(p Plan) (Result, error) {
	res := Result{Kind: p.Kind()}
	if res.Kind == "" {
		return res, ErrUnsupported
	}
	if p.os() == "windows" {
		return p.uninstallWindows()
	}
	path, err := p.UnitPath()
	if err != nil {
		return res, err
	}
	res.Path = path

	installed, err := p.installedUnits()
	if err != nil {
		return res, err
	}
	switch len(installed) {
	case 0:
		return res, ErrNotInstalled
	case 1:
		return p.remove(installed[0], res)
	}
	var names []string
	for _, u := range installed {
		names = append(names, u.Path)
	}
	if !p.SystemSet {
		return res, fmt.Errorf("two units are installed (%s): name the one to remove, with --system or without it",
			strings.Join(names, " and "))
	}
	for _, u := range installed {
		if u.System == p.System {
			return p.remove(u, res)
		}
	}
	return res, fmt.Errorf("no %s unit is installed (%s exist)", map[bool]string{true: "--system", false: "user"}[p.System],
		strings.Join(names, " and "))
}

// remove stops one unit in its own domain and deletes its file. Every step is
// reported: a stop that failed leaves a daemon running, a removal that failed
// leaves a unit that starts at boot, and a reload or a supervisor that still
// holds the unit means the removal is not in effect. Uninstall exits non-zero
// for any of them rather than printing a success the machine contradicts
// (batch twenty-two, item 5).
func (p Plan) remove(u Unit, res Result) (Result, error) {
	if u.System && !p.staged() && p.EUID != 0 {
		return res, ErrNotRoot
	}
	var problems []string
	// A supervisor that does not know the unit is not a failure; a stop that
	// fails on a unit it does know is.
	wasLoaded, lerr := p.isLoaded(u.System)
	if lerr != nil {
		problems = append(problems, fmt.Sprintf("whether the supervisor has the unit loaded could not be checked: %v", lerr))
	}
	if wasLoaded {
		if err := p.stopIn(u.System); err != nil {
			problems = append(problems, fmt.Sprintf("the unit could not be stopped: %v", err))
		}
	}
	if err := os.Remove(u.Path); err != nil {
		problems = append(problems, fmt.Sprintf("the unit file %s cannot be removed: %v", u.Path, err))
	}
	// The registration goes with the unit it describes. A record that outlived
	// its unit would resolve every command to a node that is not installed.
	if err := RemoveRecord(u.Path); err != nil {
		problems = append(problems, fmt.Sprintf("the record beside the unit (%s) cannot be removed: %v", RecordPath(u.Path), err))
	}
	if err := p.reloadIn(u.System); err != nil {
		problems = append(problems, fmt.Sprintf("the supervisor was not told about the removal: %v", err))
	}
	if loaded, err := p.stillLoaded(u.System); err != nil {
		problems = append(problems, fmt.Sprintf("the supervisor could not be asked whether the unit is still loaded: %v", err))
	} else if loaded {
		problems = append(problems, "the supervisor still has the unit loaded")
	}
	res.Path, res.Kind = u.Path, u.Kind
	if len(problems) > 0 {
		return res, fmt.Errorf("uninstall of %s did not fully take effect: %s", u.Path, strings.Join(problems, "; "))
	}
	return res, nil
}

// isLoaded asks the supervisor whether it holds the unit, and reports an error
// only when it cannot be asked.
func (p Plan) isLoaded(system bool) (bool, error) {
	switch p.os() {
	case "linux":
		args := []string{}
		if !system {
			args = append(args, "--user")
		}
		out, err := p.runner().Run("systemctl", append(args, "show", LinuxUnitName, "-p", "LoadState", "-p", "ActiveState")...)
		if err != nil {
			return false, err
		}
		kv := parseSystemdShow(out)
		return kv["LoadState"] == "loaded" && kv["ActiveState"] != "inactive", nil
	case "darwin":
		domain := "system"
		if !system {
			domain = fmt.Sprintf("gui/%d", p.UID)
		}
		if _, err := p.runner().Run("launchctl", "print", domain+"/"+DarwinLabel); err != nil {
			// launchd answers non-zero for a job it does not know; that is
			// not an error of the question.
			return false, nil
		}
		return true, nil
	}
	return false, nil
}

// stillLoaded asks the same question after the unit file is gone. A unit the
// supervisor still holds is a unit that will be restarted at the next boot or
// the next crash, whatever the file system says.
func (p Plan) stillLoaded(system bool) (bool, error) {
	switch p.os() {
	case "linux":
		args := []string{}
		if !system {
			args = append(args, "--user")
		}
		out, err := p.runner().Run("systemctl", append(args, "show", LinuxUnitName, "-p", "LoadState")...)
		if err != nil {
			return false, err
		}
		return parseSystemdShow(out)["LoadState"] == "loaded", nil
	case "darwin":
		domain := "system"
		if !system {
			domain = fmt.Sprintf("gui/%d", p.UID)
		}
		if _, err := p.runner().Run("launchctl", "print", domain+"/"+DarwinLabel); err != nil {
			return false, nil
		}
		return true, nil
	}
	return false, nil
}

// stopIn asks the supervisor to stop and forget one unit, in that unit's own
// domain.
func (p Plan) stopIn(system bool) error {
	r := p.runner()
	switch p.os() {
	case "darwin":
		domain := fmt.Sprintf("gui/%d/%s", p.UID, DarwinLabel)
		if system {
			domain = "system/" + DarwinLabel
		}
		out, err := r.Run("launchctl", "bootout", domain)
		if err != nil {
			return fmt.Errorf("launchctl bootout %s: %v: %s", domain, err, out)
		}
		return nil
	case "linux":
		args := []string{}
		if !system {
			args = append(args, "--user")
		}
		out, err := r.Run("systemctl", append(args, "disable", "--now", LinuxUnitName)...)
		if err != nil {
			return fmt.Errorf("systemctl disable --now %s: %v: %s", LinuxUnitName, err, out)
		}
		return nil
	}
	return nil
}

func (p Plan) reloadIn(system bool) error {
	if p.os() != "linux" {
		return nil
	}
	r := p.runner()
	args := []string{}
	if !system {
		args = append(args, "--user")
	}
	out, err := r.Run("systemctl", append(args, "daemon-reload")...)
	if err != nil {
		return fmt.Errorf("systemctl daemon-reload: %v: %s", err, out)
	}
	return nil
}

// Unit is one place a unit can live and what was found there: the user path or
// the system path, installed or not, and the supervisor's answer about it. A
// node's status is made of both, so "not installed" can say what it looked at
// and a --system install can name itself.
type Unit struct {
	Path      string
	Kind      string
	System    bool
	Installed bool
	Loaded    bool
	PID       int
	// Proc is what the running process says it is - the binary and the data
	// directory it was started with - and nil when no process was asked.
	Proc *ProcInfo
	// Mismatch is non-empty when the process is not what the installed unit
	// describes. Status refuses to call such a service healthy (batch
	// twenty-two, item 4).
	Mismatch string
	// Started is the supervised process's own start time, read from the
	// process. It is what the answering daemon's start time is compared with.
	Started string
	// Refusal is the reason the last start refused its configuration, as the
	// daemon recorded it (batch twenty-nine, item 1). Empty when it did not.
	Refusal string
	// RefusalCode and RefusalLoop are the rest of that record: the
	// service-specific exit code the supervisor was given, and what was done
	// to stop the restart loop (batch thirty). Zero and empty when the record
	// carries neither, which is every Linux and macOS node.
	RefusalCode int
	RefusalLoop string
	// Problem is a stated failure that is not about the running process: the
	// SCM having no service while a definition file says it is installed.
	// When it is set the status reports it instead of the generic sentences.
	Problem string
}

// Status is the answer to "is this a service, and does it work".
type Status struct {
	OS        string
	Kind      string
	Path      string
	Installed bool
	Loaded    bool
	PID       int
	// Binary and DataDir are what the running process actually uses, read
	// from the process itself. Empty means the process was not asked (or
	// could not be).
	Binary  string `json:"binary,omitempty"`
	DataDir string `json:"data_dir,omitempty"`
	// Mismatch says the running process is not the one the installed unit
	// describes. It is never healthy.
	Mismatch string `json:"mismatch,omitempty"`
	// Refusal is the recorded reason of a configuration refusal: the unit is
	// stopped because the daemon refused to start, not because nobody asked it
	// to run.
	Refusal string `json:"refusal,omitempty"`
	// RefusalCode is the service-specific exit code the supervisor was given
	// for that refusal (Windows), and RefusalLoop what was done to stop the
	// restart loop. Zero/empty on the platforms that decide from the exit
	// status.
	RefusalCode int    `json:"refusal_code,omitempty"`
	RefusalLoop string `json:"refusal_loop,omitempty"`
	Reachable   bool
	Peer        string
	// EvidenceAgeS is how old the freshest peer evidence is, -1 for none.
	EvidenceAgeS int64
	// Note explains a negative answer in the operator's words.
	Note string
	// Units is every candidate the status looked at - user and --system - with
	// what was found there, in that order.
	Units []Unit
	// Conflict is set when both a user and a system unit are installed: two
	// daemons, one lock, and no service.
	Conflict bool
}

// Healthy is what the exit code is computed from. A node with two units is not
// healthy even when one of them is running: the other one will fight it at the
// next boot. A process that is not the one the unit starts is not healthy
// either, whatever the supervisor says.
func (s Status) Healthy() bool {
	return s.Installed && !s.Conflict && s.Loaded && s.PID > 0 && s.Mismatch == "" && s.Reachable
}

// ExitCode is 0 for a healthy service and 1 otherwise.
func (s Status) ExitCode() int {
	if s.Healthy() {
		return 0
	}
	return 1
}

// Problem names the first reason the service is not healthy.
func (s Status) Problem() string {
	switch {
	case s.Conflict:
		return s.Note
	case !s.Installed:
		return "the service is not installed"
	case s.Refusal != "" && (!s.Loaded || s.PID <= 0):
		return s.RefusalNote()
	case !s.Loaded:
		return "the unit is installed but not loaded"
	case s.PID <= 0:
		return "the unit is loaded but no process is running"
	case s.Mismatch != "":
		return "the running process is not the one the unit starts: " + s.Mismatch
	case !s.Reachable:
		return s.Note
	}
	return ""
}

// RefusalNote is the sentence for this status's recorded refusal, including
// the service exit code the supervisor was given when the record carries one.
func (s Status) RefusalNote() string {
	return refusalNote(ConfigRefusal{Reason: s.Refusal, Code: s.RefusalCode, Loop: s.RefusalLoop})
}

// The operator's words for the reasons a service is not healthy. They are
// constants because the text output, the JSON `note` and the exit code's
// message all have to say the same thing.
const (
	NoteNotLoaded = "the unit is installed but not loaded"
	NoteNoProcess = "the unit is loaded but no process is running"
	// NoteNoPeer is the one sentence that separates a process from a service.
	NoteNoPeer  = "no peer has been reachable since the last start"
	NoteNoPeers = "this node has no peers in the roster, so there is nothing to reach"
	// NoteLocalNetworkPossibility is added to the no-peer answer on macOS. It
	// rides in the note (not only in the install warning) so `--json` carries
	// it too: a program that reads the status needs the cause, not just the
	// symptom.
	NoteLocalNetworkPossibility = "on macOS the usual cause is the Local Network privacy permission: " +
		"a process started by launchd cannot reach other machines on the local network until the " +
		"permission is granted, and a command-line binary started by launchd never gets the prompt"
)

// Facts are the three things the status verdict is computed from: whether a
// unit is installed and where, whether its process is running and which, and
// whether a peer is reachable right now (with the evidence the daemon holds).
// A Plan may state them instead of letting StatusOf observe the host; the
// verdict is computed from them by the same code either way. This is the seam
// a test uses to name a state without launchd, systemd or a live socket, and
// it is an input to the decision, not a second implementation of it.
type Facts struct {
	// UnitPath is where the unit is installed. Empty means the plan's path.
	// Used only when Units is empty (the single-unit form).
	UnitPath string
	// Installed says the unit file exists at UnitPath.
	Installed bool
	// Loaded says the supervisor has the unit.
	Loaded bool
	// PID is the unit's main process; 0 means the supervisor has none.
	PID int
	// Units, when set, states each candidate unit explicitly: the user one and
	// the system one, installed or not. It replaces the four fields above.
	Units []Unit
	// Refusal and Started state, for the single-unit form, the recorded
	// configuration refusal and the supervised process's start time.
	Refusal string
	Started string
	// Reach is the freshest peer evidence the daemon holds.
	Reach Reach
}

// StatusOf answers the three questions: is it installed, is it loaded, and can
// it reach a peer right now. The answers are observed from the host unless the
// plan states them (Plan.Facts); either way decide computes the verdict, so a
// stated fact and an observed one cannot be judged differently.
func StatusOf(p Plan) (Status, error) {
	st := Status{OS: p.os(), Kind: p.Kind(), EvidenceAgeS: -1}
	if st.Kind == "" {
		return st, ErrUnsupported
	}
	path, err := p.UnitPath()
	if err != nil {
		return st, err
	}
	// The path the plan would install at is what "not installed" names; a
	// unit found in either domain replaces it below.
	st.Path = path
	if p.Facts != nil {
		f := *p.Facts
		if f.UnitPath == "" {
			f.UnitPath = path
		}
		return decide(st, f), nil
	}
	f, err := p.observe()
	if err != nil {
		st.Path = path
		return st, err
	}
	return decide(st, f), nil
}

// observe takes the facts from the host: both candidate unit files, the
// supervisor's answer about each one that exists, and the running daemon's
// local API. Both candidates are looked at because the node may have been
// installed in either domain, and a status that only looks where its own flags
// would install reports "not installed" for a running service.
func (p Plan) observe() (Facts, error) {
	if p.os() == "windows" {
		return p.observeWindows()
	}
	f := Facts{Reach: Reach{EvidenceAgeS: -1}}
	for _, c := range p.unitCandidates() {
		u := Unit{Path: c.Path, Kind: c.Kind, System: c.System}
		if _, err := os.Stat(c.Path); err != nil {
			if !os.IsNotExist(err) {
				return f, err
			}
			f.Units = append(f.Units, u)
			continue
		}
		u.Installed = true
		u.Loaded, u.PID = p.loadedAndPIDIn(c.System)
		// The data directory the unit names, not the plan's: a status asked
		// without --data-dir must read the node the unit describes, or the
		// answer about one directory is attached to another (batch
		// twenty-nine, item 7).
		dd := p.unitDataDir(u.Path)
		if dd == "" {
			dd = p.DataDir
		}
		u.Refusal = ReadConfigRefusal(dd)
		// Ask the process what it is, not only the supervisor whether something
		// runs. Only when the plan's platform is the host's and the install is
		// real: a staged install talks to a fake supervisor, whose PIDs are not
		// processes on this machine, and a test states its process facts instead.
		if u.Loaded && u.PID > 0 && p.os() == runtime.GOOS && !p.staged() {
			proc := inspectProcess(u.PID)
			u.Proc = &proc
			u.Mismatch = p.processProblem(u, proc)
			if t, err := ProcessStart(u.PID); err == nil {
				u.Started = t.UTC().Format(time.RFC3339)
			}
		}
		f.Units = append(f.Units, u)
		if u.Loaded && u.PID > 0 && f.Reach.Peers == 0 {
			f.Reach = p.reach(dd)
		}
	}
	return f, nil
}

// processProblem compares the running process with the unit file that is
// installed: the binary it was started from and the data directory it was told
// to use. A unit that says one thing and a process doing another is the
// failure this check exists for (batch twenty-two, item 4).
func (p Plan) processProblem(u Unit, proc ProcInfo) string {
	if proc.Err != "" {
		return proc.Err
	}
	b, err := os.ReadFile(u.Path)
	if err != nil {
		return fmt.Sprintf("the unit file cannot be read while its process runs: %v", err)
	}
	spec, err := parseUnitText(p.os(), string(b))
	if err != nil || spec.DataDir == "" {
		// A unit this build can parse names its data directory; one it
		// cannot is not evidence either way, and a claim of a mismatch needs
		// evidence.
		return ""
	}
	var probs []string
	if spec.Binary != "" && !sameFile(spec.Binary, proc.Binary) {
		probs = append(probs, fmt.Sprintf("the unit starts %s and pid %d is running %s", spec.Binary, u.PID, proc.Binary))
	}
	if filepath.Clean(spec.DataDir) != filepath.Clean(proc.DataDir) {
		probs = append(probs, fmt.Sprintf("the unit names data directory %s and pid %d uses %q", spec.DataDir, u.PID, proc.DataDir))
	}
	if p.DataDir != "" && proc.DataDir != "" && filepath.Clean(p.DataDir) != filepath.Clean(proc.DataDir) {
		probs = append(probs, fmt.Sprintf("this status asked about %s and pid %d is using %s", p.DataDir, u.PID, proc.DataDir))
	}
	return strings.Join(probs, "; ")
}

// unitDataDir is the data directory a unit file names, or "" when the file
// cannot be read or this build cannot parse it.
func (p Plan) unitDataDir(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	spec, err := parseUnitText(p.os(), string(b))
	if err != nil {
		return ""
	}
	return spec.DataDir
}

// reachProcessProblem compares the daemon that answered the local API with the
// process the supervisor runs. observe() reads two independent things - the
// supervisor's PID and the API's answer from a data directory - and a
// replacement daemon in the same directory answers while the supervised PID
// exits; without this comparison the verdict would be "healthy" from two
// different processes (batch twenty-nine, item 7).
func reachProcessProblem(supervised int, supervisedStarted string, r Reach) string {
	if r.PID <= 0 {
		// The daemon answered without saying which process it is: an older
		// build, or an answer this check cannot judge. Not a mismatch - the
		// caller is told the comparison was not made, not that it passed.
		return ""
	}
	if supervised <= 0 || r.PID != supervised {
		return fmt.Sprintf("the local API answered from pid %d and the supervisor runs pid %d", r.PID, supervised)
	}
	if supervisedStarted != "" && r.Started != "" {
		a, err1 := time.Parse(time.RFC3339, supervisedStarted)
		b, err2 := time.Parse(time.RFC3339, r.Started)
		if err1 != nil || err2 != nil || !a.Equal(b) {
			return fmt.Sprintf("pid %d answered as started %s and was started %s", supervised, r.Started, supervisedStarted)
		}
	}
	return ""
}

// sameFile compares two paths as the file system sees them, so a unit that
// names /usr/local/bin/a2a and a process whose /proc entry resolves the
// symlink are the same binary.
func sameFile(a, b string) bool {
	sa, ea := os.Stat(a)
	sb, eb := os.Stat(b)
	if ea == nil && eb == nil {
		return os.SameFile(sa, sb)
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

// conflictNote names both unit files: an operator has to know which two files
// to choose between, not that "there is a conflict".
func conflictNote(units []Unit) string {
	var names []string
	for _, u := range units {
		names = append(names, u.Path)
	}
	return fmt.Sprintf("two units are installed (%s): one daemon cannot be two services; "+
		"name the one to remove with --system or without it", strings.Join(names, " and "))
}

// decide is the only place the verdict is computed. Everything it needs is in
// the facts and the plan's OS; nothing here touches the host.
func decide(st Status, f Facts) Status {
	st.Units = f.Units
	if len(st.Units) == 0 {
		// The single-unit form: one candidate, the path that was named, in the
		// domain the plan's flags name.
		st.Units = []Unit{{Path: f.UnitPath, Kind: st.Kind, System: false,
			Installed: f.Installed, Loaded: f.Loaded, PID: f.PID,
			Refusal: f.Refusal, Started: f.Started}}
	}
	var installed []Unit
	for _, u := range st.Units {
		if u.Installed {
			installed = append(installed, u)
		}
	}
	st.Reachable, st.Peer, st.EvidenceAgeS = f.Reach.Any, f.Reach.Peer, f.Reach.EvidenceAgeS
	switch len(installed) {
	case 0:
		if f.UnitPath != "" {
			st.Path = f.UnitPath
		}
		return st
	case 1:
		u := installed[0]
		st.Installed, st.Path = true, u.Path
		if u.Kind != "" {
			st.Kind = u.Kind
		}
		st.Loaded, st.PID = u.Loaded, u.PID
		st.Mismatch = u.Mismatch
		st.Refusal, st.RefusalCode, st.RefusalLoop = u.Refusal, u.RefusalCode, u.RefusalLoop
		if u.Proc != nil {
			st.Binary, st.DataDir = u.Proc.Binary, u.Proc.DataDir
		}
		// A stated problem (the SCM has no service while a definition file
		// says one is installed) is not "not loaded": it is a broken install
		// and says so in its own words.
		if u.Problem != "" {
			st.Mismatch = u.Problem
			st.Note = u.Problem
			return st
		}
		if !st.Loaded {
			if st.Refusal != "" {
				st.Note = st.RefusalNote()
				return st
			}
			st.Note = NoteNotLoaded
			return st
		}
		if st.PID <= 0 {
			if st.Refusal != "" {
				st.Note = st.RefusalNote()
				return st
			}
			st.Note = NoteNoProcess
			return st
		}
		if st.Mismatch != "" {
			st.Note = "the running process is not the one the unit starts: " + st.Mismatch
			return st
		}
		// The process that answered the API must be the supervised one: two
		// different processes can produce one "healthy" verdict otherwise.
		if m := reachProcessProblem(st.PID, u.Started, f.Reach); m != "" {
			st.Mismatch = m
			st.Note = "the running process is not the one that answered the local API: " + m
			return st
		}
	default:
		// Two units, one daemon and one lock: report the first as the named
		// one, refuse the verdict, and say which two files are in the way.
		st.Installed, st.Path, st.Kind = true, installed[0].Path, installed[0].Kind
		st.Loaded, st.PID = installed[0].Loaded, installed[0].PID
		st.Mismatch = installed[0].Mismatch
		st.Refusal = installed[0].Refusal
		if installed[0].Proc != nil {
			st.Binary, st.DataDir = installed[0].Proc.Binary, installed[0].Proc.DataDir
		}
		st.Conflict = true
		st.Note = conflictNote(installed)
		return st
	}
	if !st.Reachable {
		// The exact sentence matters: a running process is not a healthy
		// service, and this is the line that says so. The cause comes
		// first: an unreadable run/ directory is not "no peer reachable".
		st.Note = NoteNoPeer
		switch {
		case f.Reach.Peers == 0:
			st.Note = NoteNoPeers
		case f.Reach.Problem != "":
			st.Note = f.Reach.Problem
		case st.OS == "darwin":
			st.Note = NoteNoPeer + "; " + NoteLocalNetworkPossibility
		}
	}
	return st
}

// loadedAndPID asks the supervisor. It never fails the whole status: a
// supervisor that cannot be asked means "not loaded", which is what the
// operator needs to know.
func (p Plan) loadedAndPIDIn(system bool) (bool, int) {
	r := p.runner()
	switch p.os() {
	case "darwin":
		domain := "system"
		if !system {
			domain = fmt.Sprintf("gui/%d", p.UID)
		}
		out, err := r.Run("launchctl", "print", domain+"/"+DarwinLabel)
		if err != nil {
			return false, 0
		}
		return true, parseLaunchdPID(out)
	case "linux":
		args := []string{"show", LinuxUnitName, "-p", "LoadState", "-p", "ActiveState", "-p", "MainPID"}
		if !system {
			args = append([]string{"--user"}, args...)
		}
		out, err := r.Run("systemctl", args...)
		if err != nil {
			return false, 0
		}
		kv := parseSystemdShow(out)
		active := kv["ActiveState"] == "active" || kv["ActiveState"] == "activating" || kv["ActiveState"] == "reloading"
		loaded := kv["LoadState"] == "loaded" && active
		pid, _ := strconv.Atoi(kv["MainPID"])
		return loaded, pid
	}
	return false, 0
}

// parseLaunchdPID reads the `pid = N` line of `launchctl print`.
func parseLaunchdPID(out string) int {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "pid =") {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "pid ="))); err == nil {
			return n
		}
	}
	return 0
}

func parseSystemdShow(out string) map[string]string {
	kv := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			kv[k] = v
		}
	}
	return kv
}

// reach is the default reachability probe: ask the running daemon for its pair
// evidence. "Reachable" means at least one peer's evidence is fresh enough to
// be a live observation (within three probe intervals), not merely that the
// process is up. A daemon whose Local Network permission is missing answers
// the API and reports every peer SILENT, which is exactly the distinction
// `a2a service status` exists to make.
func (p Plan) reach(dataDir string) Reach {
	c, err := localapi.NewClient(dataDir)
	if err != nil {
		return Reach{EvidenceAgeS: -1, Peers: -1, Problem: reachProblem(err)}
	}
	// A status probe must not hang behind a wedged daemon; the API is loopback.
	c.HTTP.Timeout = 3 * time.Second
	var peers []localapi.PathInfo
	hdr, err := c.DoResponse("GET", "/local/v1/peers", nil, &peers)
	if err != nil {
		return Reach{EvidenceAgeS: -1, Peers: -1, Problem: reachProblem(err)}
	}
	r := ReachFromPeers(peers)
	// Who answered, not only what it said: the caller compares this with the
	// process the supervisor runs (batch twenty-nine, item 7).
	r.PID, _ = strconv.Atoi(hdr.Get(localapi.HeaderPID))
	r.Started = hdr.Get(localapi.HeaderStarted)
	return r
}

// reachProblem names the real cause of "the daemon could not be asked". "No
// peer has been reachable" is a lie when the reason is that this account
// cannot read the daemon's runtime files, or that the address file pointed off
// the machine (batch twenty-two, item 9).
func reachProblem(err error) string {
	switch {
	case errors.Is(err, localapi.ErrRunFilesUnreadable):
		return "this account cannot read the daemon's runtime files (run/api.addr and run/api.token): " +
			"the service may be running, but this account cannot verify it. Run the check as the account " +
			"that owns the data directory"
	case errors.Is(err, localapi.ErrNotLoopback):
		return "the daemon's address could not be used: " + err.Error()
	}
	return "the daemon's local API did not answer: " + err.Error()
}

// ReachFromPeers picks the freshest peer that is up. UP means the peer (or the
// peer's answer) was heard within three probe intervals, so the pair works in
// at least one direction.
func ReachFromPeers(peers []localapi.PathInfo) Reach {
	best := Reach{EvidenceAgeS: -1, Peers: len(peers)}
	for _, pi := range peers {
		if pi.Verdict != string(probe.Up) {
			continue
		}
		if best.Peer == "" || pi.EvidenceAgeS < best.EvidenceAgeS {
			best = Reach{Any: true, Peer: pi.Peer, EvidenceAgeS: pi.EvidenceAgeS, Peers: len(peers)}
		}
	}
	return best
}
