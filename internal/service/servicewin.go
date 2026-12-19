package service

// A Windows service that is a service: the SCM's database entry, a definition
// file this package writes so the node can be found and compared later, and
// the same `<unit>.json` registration the other platforms write.
//
// What is different from systemd and launchd, and why this file exists at all:
//
//   - There is no unit file the supervisor reads. The SCM holds the command
//     line, the start type and the recovery actions; a file on disk is this
//     package's record of what it asked for, not what the supervisor acts on.
//     Every status therefore reads the SCM back and compares it with the
//     record, instead of reading the file and believing it.
//   - There is one domain. A Windows service runs as LocalSystem and starts at
//     boot; there is no per-user form, so `install` insists on --system and
//     `status`/`uninstall` do not need it.
//   - Recovery actions cannot be told to skip one exit code. A configuration
//     refusal is a *clean stop with a service-specific code*, which the SCM
//     does not count as a failure at all (its recovery actions run only for a
//     service that terminates without reporting SERVICE_STOPPED); on top of
//     that the service is disabled, so a start after the refusal fails at once
//     instead of looping. See servicemode.go.
//
// None of this can be run on the build host. The SCM calls go through the SCM
// interface; these functions are exercised against a fake, and the operator
// runs the real adapter on a Windows node.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

const (
	// WindowsDefinitionName is the file `service install` leaves in the unit
	// directory: the command line, start type, description and recovery
	// actions it asked the SCM for. `<definition>.json` beside it is the
	// registration every platform writes.
	WindowsDefinitionName = "a2a.service"
	// WindowsUnitDirName is where both live, under %ProgramData% (or under the
	// staging prefix in a test).
	WindowsUnitDirName = "a2a"
)

// Windows timing. Both are variables so a test can shorten them; the
// production values are the contract's: a start that has not reached running
// in fifteen seconds is a failed install, and a stop that has not completed in
// StopTimeout is escalated (and recorded).
var (
	windowsStartWait  = 15 * time.Second
	windowsStopWait   = StopTimeout
	windowsPollPeriod = 50 * time.Millisecond
	windowsDeleteWait = 2 * time.Second
)

// windowsUnitDir is where the definition and its registration live. A staged
// plan roots it like every other absolute path this package writes; a real
// Windows host uses %ProgramData%\a2a.
func (p Plan) windowsUnitDir() (string, error) {
	if p.Prefix != "" {
		return p.rooted("/ProgramData/" + WindowsUnitDirName), nil
	}
	if runtime.GOOS != "windows" {
		// Without a prefix there is no Windows file system to write to, and
		// guessing a path relative to the working directory would put a
		// service definition somewhere nothing looks for it.
		return "", fmt.Errorf("a Windows service is managed on Windows: this plan names no staging prefix and this host is %s", runtime.GOOS)
	}
	pd := os.Getenv("ProgramData")
	if pd == "" {
		return "", errors.New("%ProgramData% is not set, so there is nowhere to write the service definition")
	}
	return filepath.Join(pd, WindowsUnitDirName), nil
}

// windowsDefinitionPath is the file this package writes and reads back.
func (p Plan) windowsDefinitionPath() (string, error) {
	dir, err := p.windowsUnitDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, WindowsDefinitionName), nil
}

// scm is the service control manager this plan talks to: a test's fake when it
// states one, the real one otherwise.
func (p Plan) scm() SCM {
	if p.SCM != nil {
		return p.SCM
	}
	return RealSCM()
}

// windowsSpec is what an install asks the SCM for. The command line is built
// here, once, and everything else (the definition file, the verification, the
// status comparison) reads it back from the SCM rather than re-deriving it.
func (p Plan) windowsSpec() ServiceSpec {
	return ServiceSpec{
		Name:                WindowsServiceName,
		DisplayName:         "a2a node daemon",
		Description:         "a2a node daemon (data directory " + p.DataDir + ")",
		ImagePath:           windowsImagePath(p.Binary, p.DataDir),
		Binary:              p.Binary,
		DataDir:             p.DataDir,
		FailureRestartDelay: 5 * time.Second,
		FailureCount:        3,
		FailureResetPeriod:  24 * time.Hour,
		LogDir:              filepath.Join(p.DataDir, "log"),
	}
}

// windowsImagePath is the command line the SCM runs: the binary, then the
// daemon arguments in the contract's order, both quoted as the contract
// spells them, so a path with a space or a trailing backslash survives the
// SCM's own parsing.
func windowsImagePath(binary, dataDir string) string {
	return quoteWindowsArg(binary) + " daemon --data-dir " + quoteWindowsArg(dataDir) + " --service"
}

// quoteWindowsArg quotes one argument for CommandLineToArgvW: always quoted
// here (the contract writes "<exe>" and "<dir>" quoted), with backslashes
// doubled only where they precede the closing quote or an embedded quote -
// which is what makes a path ending in a backslash survive.
func quoteWindowsArg(a string) string {
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for i := 0; i < len(a); i++ {
		c := a[i]
		switch c {
		case '\\':
			slashes++
			continue
		case '"':
			// 2n backslashes then an escaped quote: 2n+1 backslashes, one quote.
			for ; slashes > 0; slashes-- {
				b.WriteString(`\\`)
			}
			b.WriteString(`\"`)
			continue
		}
		for ; slashes > 0; slashes-- {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	// A trailing backslash is doubled: a single one would escape the closing
	// quote and swallow it.
	for ; slashes > 0; slashes-- {
		b.WriteString(`\\`)
	}
	b.WriteByte('"')
	return b.String()
}

// splitWindowsArgs parses a command line the way CommandLineToArgvW does: the
// rule the SCM applies to the image path it starts. It is deliberately not
// tokenizeArgv (which is systemd's): a Windows path is full of backslashes,
// and a parser that treats them as escapes turns C:\Program Files\a2a into
// C:Program Filesa2a. The two functions are kept apart for that reason.
//
// Rules implemented: whitespace outside quotes separates arguments; 2n
// backslashes before a quote mean n backslashes and a quote delimiter; 2n+1
// mean n backslashes and a literal quote; "" inside quotes is a literal
// quote; an empty quoted string is an (empty) argument.
func splitWindowsArgs(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote, started := false, false
	flush := func() {
		if started {
			out = append(out, cur.String())
			cur.Reset()
			started = false
		}
	}
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == '\\':
			n := 0
			for i < len(s) && s[i] == '\\' {
				n++
				i++
			}
			if i < len(s) && s[i] == '"' {
				for k := 0; k < n/2; k++ {
					cur.WriteByte('\\')
				}
				if n%2 == 1 {
					cur.WriteByte('"')
					i++
				}
			} else {
				for k := 0; k < n; k++ {
					cur.WriteByte('\\')
				}
			}
			started = true
		case c == '"':
			if inQuote && i+1 < len(s) && s[i+1] == '"' {
				cur.WriteByte('"')
				i += 2
				started = true
				continue
			}
			inQuote = !inQuote
			started = true
			i++
		case !inQuote && (c == ' ' || c == '\t'):
			flush()
			i++
		default:
			cur.WriteByte(c)
			started = true
			i++
		}
	}
	flush()
	return out
}

// renderWindowsDefinition is the file an operator can read to see what was
// installed, and the file a command with no --data-dir resolves the node
// from (batch twenty-four's order, unchanged: the registration record first,
// the unit's own arguments after it).
func renderWindowsDefinition(spec ServiceSpec) string {
	var b strings.Builder
	b.WriteString("# a2a service definition: what `a2a service install` asked the Windows\n")
	b.WriteString("# Service Control Manager for. The SCM holds the copy it acts on; this\n")
	b.WriteString("# file is the record the a2a commands read, and `a2a service status`\n")
	b.WriteString("# compares the two.\n")
	fmt.Fprintf(&b, "service=%s\n", spec.Name)
	fmt.Fprintf(&b, "image=%s\n", spec.ImagePath)
	fmt.Fprintf(&b, "start=auto\n")
	fmt.Fprintf(&b, "description=%s\n", spec.Description)
	fmt.Fprintf(&b, "failure=restart %dms x%d within %ds\n",
		spec.FailureRestartDelay.Milliseconds(), spec.FailureCount, int(spec.FailureResetPeriod/time.Second))
	fmt.Fprintf(&b, "logs=%s\n", spec.LogDir)
	return b.String()
}

// parseWindowsUnit reads the `image=` line back into the argument vector the
// SCM runs. It is the same reader the other platforms' units get, so the
// duplicate check, the resolver and `processProblem` cannot disagree about
// which data directory a service names.
func parseWindowsUnit(text string) (unitSpec, error) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || k != "image" {
			continue
		}
		args := splitWindowsArgs(strings.TrimSpace(v))
		if len(args) == 0 {
			return unitSpec{}, fmt.Errorf("the service definition names an empty image path")
		}
		return specFromArgs(args), nil
	}
	return unitSpec{}, fmt.Errorf("the service definition names no image path")
}

// readWindowsDefinition reads one definition file.
func readWindowsDefinition(path string) (unitSpec, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return unitSpec{}, err
	}
	return parseWindowsUnit(string(b))
}

// Install on Windows: write the definition and the registration, create the
// service, start it, and read back what the SCM is actually running.
func (p Plan) installWindows() (Result, error) {
	res := Result{Kind: KindWindowsService}
	path, err := p.UnitPath()
	if err != nil {
		return res, err
	}
	res.Path = path
	if !p.System {
		return res, errors.New("a Windows service is machine-wide, because it runs as LocalSystem and starts at boot: " +
			"install it with --system")
	}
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
	// The restart marker the daemon owns. Written before the first start, so a
	// daemon that dies before it reaches its own marker write is restartable,
	// exactly as on the other two platforms (batch twenty-nine).
	if err := TouchRunMarker(p.DataDir); err != nil {
		return res, fmt.Errorf("the restart marker %s cannot be created: %w", p.RunMarker(), err)
	}
	scm := p.scm()
	// One host runs one node. A service that already exists is only a
	// re-install when it names the same data directory; a different one is two
	// daemons fighting over one lock, so it is refused with both paths named.
	existing := false
	if q, err := scm.Query(WindowsServiceName); err == nil {
		dd := flagValue(splitWindowsArgs(q.ImagePath), "--data-dir")
		if dd != "" && filepath.Clean(dd) != filepath.Clean(p.DataDir) {
			return res, fmt.Errorf("a service named %s is already installed for data directory %s; "+
				"uninstall it before installing one for %s", WindowsServiceName, dd, p.DataDir)
		}
		existing = true
	} else if !errors.Is(err, ErrNoService) {
		return res, fmt.Errorf("whether a service is already installed could not be checked: %w", err)
	}
	spec := p.windowsSpec()
	// The definition and the registration go down before the service is
	// created: they are what a command with no --data-dir resolves this node
	// from, and an install that dies between the two steps leaves a file an
	// operator can read rather than a service nothing describes.
	if _, err := fsutil.WriteFileAtomic(path, []byte(renderWindowsDefinition(spec)), 0o644); err != nil {
		return res, fmt.Errorf("the service definition %s cannot be written: %w", path, err)
	}
	if err := WriteRecord(p, path, p.DataDir, time.Now()); err != nil {
		_ = os.Remove(path)
		return res, fmt.Errorf("the registration beside %s cannot be written: %w", path, err)
	}
	if existing {
		if err := scm.Update(spec); err != nil {
			return res, err
		}
	} else if err := scm.Install(spec); err != nil {
		_ = os.Remove(path)
		_ = RemoveRecord(path)
		return res, err
	}
	// Best effort: a missing Event Log duplicate does not fail an install the
	// service itself survived (see eventlog.go).
	if err := InstallEventSource(WindowsServiceName); err != nil {
		res.Warnings = append(res.Warnings, "the Windows Event Log source could not be registered, so a refused start "+
			"will be reported in run/config_refusal.json and stderr only: "+err.Error())
	}
	q, err := p.startWindowsAndWait(scm)
	if err != nil {
		return res, err
	}
	if err := p.verifyWindowsService(spec, q); err != nil {
		return res, err
	}
	res.Loaded = true
	return res, nil
}

// startWindowsAndWait starts the service and waits for the SCM to report a
// running process. A start that ends in stopped is not waited out: its reason
// is read from the refusal record the daemon wrote, and the install says it.
func (p Plan) startWindowsAndWait(scm SCM) (QueryState, error) {
	if err := scm.Start(WindowsServiceName); err != nil {
		return QueryState{}, fmt.Errorf("the service was installed but could not be started: %w", err)
	}
	deadline := time.Now().Add(windowsStartWait)
	var q QueryState
	for {
		var err error
		q, err = scm.Query(WindowsServiceName)
		if err != nil {
			return q, fmt.Errorf("the service was started but the SCM cannot be asked what it is doing: %w", err)
		}
		switch q.State {
		case StateRunning:
			if q.PID > 0 {
				return q, nil
			}
		case StateStopped:
			return q, fmt.Errorf("the service was installed but started and stopped again: %s", p.windowsStopReason())
		}
		if time.Now().After(deadline) {
			return q, fmt.Errorf("the service was installed but did not reach running within %s (the SCM reports %s)",
				windowsStartWait, q.State)
		}
		time.Sleep(windowsPollPeriod)
	}
}

// windowsStopReason is why a service that was just started is stopped: the
// recorded refusal when there is one, and the plain fact otherwise.
func (p Plan) windowsStopReason() string {
	rec, ok := ReadConfigRefusalRecord(p.DataDir)
	if !ok {
		return "the SCM reports it stopped and no reason was recorded"
	}
	return refusalNote(rec)
}

// verifyWindowsService proves the three facts an install has to prove: the
// start type in effect, the command line the SCM holds, and the process that
// is actually running. Each failure names what was asked for and what was
// found.
func (p Plan) verifyWindowsService(spec ServiceSpec, q QueryState) error {
	if q.StartType != StartTypeAuto {
		return fmt.Errorf("the service is installed with start type %q, not %q: it would not start at boot",
			q.StartType, StartTypeAuto)
	}
	argv := splitWindowsArgs(q.ImagePath)
	if len(argv) == 0 {
		return fmt.Errorf("the SCM reports no image path for %s, so the command line it runs cannot be confirmed", spec.Name)
	}
	if !sameWindowsFile(argv[0], spec.Binary) {
		return fmt.Errorf("the SCM is configured to run %s, not the binary just installed (%s)", argv[0], spec.Binary)
	}
	if dd := flagValue(argv, "--data-dir"); dd == "" || !sameWindowsPath(dd, spec.DataDir) {
		return fmt.Errorf("the SCM is configured to run the daemon on data directory %q, not the one just installed (%q)",
			dd, spec.DataDir)
	}
	if q.PID <= 0 {
		return fmt.Errorf("the SCM says %s is running but names no process", spec.Name)
	}
	if q.ProcImage != "" && !sameWindowsFile(q.ProcImage, spec.Binary) {
		return fmt.Errorf("the process the SCM started (pid %d) is %s, not the binary just installed (%s)",
			q.PID, q.ProcImage, spec.Binary)
	}
	return nil
}

// observeWindows states the facts a status decides from: whether the SCM has
// the service, what it says it is doing, what command line it holds, and what
// the process actually is. A service that is RUNNING with a data directory
// other than the installed one is a mismatch that names both.
func (p Plan) observeWindows() (Facts, error) {
	f := Facts{Reach: Reach{EvidenceAgeS: -1}}
	path, err := p.UnitPath()
	if err != nil {
		return f, err
	}
	u := Unit{Path: path, Kind: KindWindowsService, System: true}
	rec, haveRec := ReadRecord(path)
	def, defErr := readWindowsDefinition(path)
	defOK := defErr == nil
	q, qerr := p.scm().Query(WindowsServiceName)
	switch {
	case qerr == nil:
		u.Installed = true
	case errors.Is(qerr, ErrNoService):
		// The SCM has no such service. If a definition file is there, the
		// node is half-installed and that is a failure with words, not "the
		// service is not installed" over a file that says it is.
		if defOK {
			u.Installed = true
			u.Problem = fmt.Sprintf("the service definition %s says %s is installed and the SCM has no such service: "+
				"install it again, or remove the file", path, WindowsServiceName)
		}
		f.Units = append(f.Units, u)
		return f, nil
	default:
		return f, fmt.Errorf("the service control manager could not be asked: %w", qerr)
	}
	u.Loaded = q.Running()
	u.PID = q.PID
	// The data directory the SCM's own command line names, falling back to the
	// definition and then the registration: the refusal record lives there.
	dd := flagValue(splitWindowsArgs(q.ImagePath), "--data-dir")
	if dd == "" {
		dd = def.DataDir
	}
	if dd == "" && haveRec {
		dd = rec.DataDir
	}
	if rec2, ok := ReadConfigRefusalRecord(dd); ok {
		u.Refusal, u.RefusalCode, u.RefusalLoop = rec2.Reason, rec2.Code, rec2.Loop
	}
	if u.Loaded && q.PID > 0 {
		// What the process says it is: the executable the process table
		// reports, compared with the command line the SCM holds and with
		// the installed record.
		u.Proc = &ProcInfo{Binary: q.ProcImage, DataDir: dd}
		u.Mismatch = windowsProcessProblem(rec, haveRec, def, defOK, q)
	}
	f.Units = append(f.Units, u)
	if u.Loaded && u.PID > 0 {
		f.Reach = p.reach(dd)
	}
	return f, nil
}

// windowsProcessProblem compares three independent statements: the command
// line the SCM holds, the definition file this package wrote, and the process
// the SCM actually started. Any disagreement is one sentence naming both
// sides, because "the service is running" is not the question - "the service
// is running the node that was installed" is.
func windowsProcessProblem(rec Record, haveRec bool, def unitSpec, defOK bool, q QueryState) string {
	var probs []string
	argv := splitWindowsArgs(q.ImagePath)
	if len(argv) == 0 {
		return "the SCM reports no image path, so the configuration it runs cannot be confirmed"
	}
	scmDD := flagValue(argv, "--data-dir")
	if defOK && def.DataDir != "" && scmDD != "" && !sameWindowsPath(def.DataDir, scmDD) {
		probs = append(probs, fmt.Sprintf("the service is configured for data directory %s and its definition names %s", scmDD, def.DataDir))
	}
	if haveRec {
		if rec.DataDir != "" && scmDD != "" && !sameWindowsPath(rec.DataDir, scmDD) {
			probs = append(probs, fmt.Sprintf("the service runs with data directory %s and the installed record names %s", scmDD, rec.DataDir))
		}
		if rec.Binary != "" && q.ProcImage != "" && !sameWindowsFile(rec.Binary, q.ProcImage) {
			probs = append(probs, fmt.Sprintf("the installed record names binary %s and pid %d is running %s", rec.Binary, q.PID, q.ProcImage))
		}
	}
	if q.ProcImage != "" && !sameWindowsFile(q.ProcImage, argv[0]) {
		probs = append(probs, fmt.Sprintf("the service is configured to run %s and pid %d is running %s", argv[0], q.PID, q.ProcImage))
	}
	return strings.Join(probs, "; ")
}

// sameWindowsPath and sameWindowsFile compare Windows paths. There is no case
// distinction on NTFS, so EqualFold is used after the file system has had its
// say; on a staged test the paths do not exist and the fold is the answer.
func sameWindowsPath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if sameFile(a, b) {
		return true
	}
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

func sameWindowsFile(a, b string) bool { return sameWindowsPath(a, b) }

// uninstallWindows stops the service (waiting for a real stop, and recording a
// kill when one was needed), deletes it, and removes the definition and the
// registration. The data directory is left alone: keys, roster and messages
// are the node, not the service.
func (p Plan) uninstallWindows() (Result, error) {
	res := Result{Kind: KindWindowsService}
	path, err := p.UnitPath()
	if err != nil {
		return res, err
	}
	res.Path = path
	scm := p.scm()
	q, qerr := scm.Query(WindowsServiceName)
	installed := qerr == nil
	if qerr != nil && !errors.Is(qerr, ErrNoService) {
		return res, fmt.Errorf("the service control manager could not be asked: %w", qerr)
	}
	_, statErr := os.Stat(path)
	haveFiles := statErr == nil
	if !installed && !haveFiles {
		return res, ErrNotInstalled
	}
	var problems []string
	if installed {
		if q.Running() {
			// Ask first: the daemon has an orderly stop of its own, and a
			// supervisor stop that times out is escalation-by-timeout - the
			// very shape that could not work on a platform without a signal
			// (batch thirty-two). The existing escalation is kept for the
			// daemon that truly refuses, and it is recorded.
			stopped := false
			dd := p.DataDir
			if dd == "" {
				dd = Resolve(p).Dir
			}
			if line, aerr := askDaemonToStop(dd, windowsStopWait); aerr == nil {
				res.Warnings = append(res.Warnings, line)
				if done, why := p.waitWindowsStopped(scm); done {
					stopped = true
				} else {
					res.Warnings = append(res.Warnings, fmt.Sprintf(
						"the daemon was asked to stop through its local API and had not stopped within %s (%s); falling back to the service control manager",
						windowsStopWait, why))
				}
			}
			if !stopped {
				if err := scm.Stop(WindowsServiceName); err != nil {
					problems = append(problems, fmt.Sprintf("the service could not be asked to stop: %v", err))
				}
				done, why := p.waitWindowsStopped(scm)
				if !done {
					pid, kerr := scm.Kill(WindowsServiceName)
					if kerr != nil {
						problems = append(problems, fmt.Sprintf("the service did not stop within %s (%s) and could not be killed: %v",
							windowsStopWait, why, kerr))
					} else {
						res.Warnings = append(res.Warnings, fmt.Sprintf(
							"the service did not stop within %s (%s); killed pid %d: a forced stop is a finding, not a clean stop",
							windowsStopWait, why, pid))
						if done, why := p.waitWindowsStopped(scm); !done {
							problems = append(problems, fmt.Sprintf("the service is still running after a stop and a kill (%s)", why))
						}
					}
				}
			}
		}
		if err := scm.Delete(WindowsServiceName); err != nil {
			problems = append(problems, fmt.Sprintf("the service could not be deleted: %v", err))
		} else if gone, why := p.waitWindowsGone(scm); !gone {
			problems = append(problems, fmt.Sprintf("the service control manager still has %s after it was deleted (%s)", WindowsServiceName, why))
		}
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		problems = append(problems, fmt.Sprintf("the service definition %s cannot be removed: %v", path, err))
	}
	if err := RemoveRecord(path); err != nil {
		problems = append(problems, fmt.Sprintf("the registration beside the definition (%s) cannot be removed: %v", RecordPath(path), err))
	}
	if len(problems) > 0 {
		return res, fmt.Errorf("uninstall of %s did not fully take effect: %s", path, strings.Join(problems, "; "))
	}
	return res, nil
}

// waitWindowsStopped waits for the SCM to report that no process is up. It
// returns why it gave up, so the caller's message says what it saw.
func (p Plan) waitWindowsStopped(scm SCM) (bool, string) {
	deadline := time.Now().Add(windowsStopWait)
	for {
		q, err := scm.Query(WindowsServiceName)
		if err != nil {
			if errors.Is(err, ErrNoService) {
				return true, ""
			}
			return false, err.Error()
		}
		if !q.Running() {
			return true, ""
		}
		if time.Now().After(deadline) {
			return false, "the SCM still reports " + string(q.State) + fmt.Sprintf(" with pid %d", q.PID)
		}
		time.Sleep(windowsPollPeriod)
	}
}

// waitWindowsGone waits for a deleted service to leave the SCM's database.
// DeleteService marks the entry for deletion; it goes when the last handle to
// it closes, which is this process's own and any other that opened it.
func (p Plan) waitWindowsGone(scm SCM) (bool, string) {
	deadline := time.Now().Add(windowsDeleteWait)
	for {
		_, err := scm.Query(WindowsServiceName)
		if err != nil {
			if errors.Is(err, ErrNoService) {
				return true, ""
			}
			return false, err.Error()
		}
		if time.Now().After(deadline) {
			return false, "it may be marked for deletion until every handle to it closes"
		}
		time.Sleep(windowsPollPeriod)
	}
}
