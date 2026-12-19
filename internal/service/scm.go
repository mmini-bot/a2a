package service

// The Windows Service Control Manager, as this package uses it.
//
// A Windows service is not a file a supervisor reads: it is an entry in the
// SCM's database, created, configured and started through system calls, and a
// daemon that runs as one talks back to the SCM through a dispatcher the SCM
// itself calls into. None of that can be exercised on the build host, so every
// call sits behind the interface below (batch thirty). Production builds the
// real one in scm_windows.go; the tests drive a fake and assert each
// transition. The build host's own platforms never reach this interface:
// systemd and launchd are spoken to through Runner, not through an SCM.
//
// Two things this interface deliberately does beyond the six calls a service
// needs (install, query, start, stop, delete, dispatch):
//
//   - SetStartType is how a configuration refusal stops the restart loop. The
//     SCM has no "do not restart this exit code" setting (unlike systemd's
//     RestartPreventExitStatus), and its recovery actions cannot be told to
//     skip one code, so the honest mechanism is to disable the service: the
//     refusal is a decision an operator has to reverse, and a disabled service
//     refuses to start instantly instead of looping.
//   - Kill is the escalation an uninstall needs when a stop request was
//     accepted and the process did not go. A kill is a finding and is printed
//     as one, never a quiet way to make uninstall succeed.

import (
	"errors"
	"fmt"
	"time"
)

// The Windows service's name and the words used to describe it.
const (
	WindowsServiceName = "a2a"
	KindWindowsService = "Windows service"
)

// ErrNoService means the SCM does not know a service by that name. It is not
// the same as "the SCM could not be asked": a status has to be able to tell an
// uninstalled node from an unreadable one.
var ErrNoService = errors.New("the service control manager has no service by that name")

// ErrNoSCM means this build (or this host) has no service control manager to
// talk to: the SCM adapter exists only in a Windows build.
var ErrNoSCM = errors.New("no service control manager in this build (the SCM adapter is Windows only)")

// State is one state a service reports to its supervisor. The names are this
// package's, not the SCM's numbers, so a test can read a sequence of them.
type State string

const (
	StateStopped      State = "stopped"
	StateStartPending State = "start-pending"
	StateRunning      State = "running"
	StateStopPending  State = "stop-pending"
)

// Start types, as the operator's words.
const (
	StartTypeAuto     = "auto"
	StartTypeManual   = "manual"
	StartTypeDisabled = "disabled"
)

// ExitServiceCrash is what a service-mode start returns when the node died
// after it was serving. Nothing is reported to the SCM for it: a service that
// ends without reporting SERVICE_STOPPED has crashed, and that is exactly what
// the recovery actions installed with the service are for. It is not a
// process exit code; the daemon exits non-zero and the SCM sees a crash.
const ExitServiceCrash = -1

// ServiceSpec is one service to create: everything the SCM is told, and
// nothing it has to guess. ImagePath is the exact command line, quoted by the
// caller (windowsImagePath), so what the SCM runs and what the definition file
// says cannot disagree.
type ServiceSpec struct {
	Name        string
	DisplayName string
	Description string
	// ImagePath is the full command line the SCM runs: the binary, then
	// `daemon --data-dir <dir> --service`.
	ImagePath string
	// Binary and DataDir are the two values ImagePath carries. They are here
	// so an install can verify what it wrote without parsing its own words.
	Binary  string
	DataDir string
	// FailureRestartDelay and FailureCount are the recovery actions: restart
	// after FailureRestartDelay, for each of the first FailureCount failures,
	// with the failure count reset after FailureResetPeriod.
	FailureRestartDelay time.Duration
	FailureCount        int
	FailureResetPeriod  time.Duration
	// LogDir is where the service's stdout and stderr go. The SCM gives a
	// service no console, so the daemon opens these files itself.
	LogDir string
}

// QueryState is what the SCM says about one service right now: the state, the
// process it is running, the command line it was told to run, and the start
// type in effect. ProcImage is the executable the running process actually is,
// as the process table reports it - empty when the service is not running or
// the platform will not say. All of it is read back, none of it is assumed
// from what an install once wrote.
type QueryState struct {
	State     State
	PID       int
	ImagePath string
	StartType string
	ProcImage string
}

// Running reports whether the SCM says a process is up for this service.
func (q QueryState) Running() bool {
	return q.State == StateRunning || q.State == StateStartPending
}

// Control is one request the SCM makes of the service it started.
type Control int

const (
	// ControlStop is a stop request (an operator, `net stop`, the SCM's
	// recovery actions).
	ControlStop Control = iota + 1
	// ControlShutdown is a machine shutdown: the same orderly stop, sooner.
	ControlShutdown
	// ControlInterrogate asks the service to report its state again.
	ControlInterrogate
)

func (c Control) String() string {
	switch c {
	case ControlStop:
		return "stop"
	case ControlShutdown:
		return "shutdown"
	case ControlInterrogate:
		return "interrogate"
	}
	return fmt.Sprintf("control(%d)", int(c))
}

// Reporter is the service's side of the dispatcher: what it tells the SCM
// about the state it is in. exitCode is a service-specific code and is only
// meaningful with StateStopped; a refusal reports ExitConfigError there, which
// is the distinct code the operator and `service status` both quote.
type Reporter interface {
	Report(state State, exitCode int) error
}

// SCM is the Windows service control manager. Every call is a seam.
type SCM interface {
	// Install creates the service with the start type, description and
	// failure actions in spec. Creating a service that already exists is an
	// error naming that: an install replaces nothing by accident.
	Install(spec ServiceSpec) error
	// Update changes an existing service's command line, description, recovery
	// actions and start type. Re-installing for the same data directory uses
	// this instead of deleting the service.
	Update(spec ServiceSpec) error
	// Query reads the service back. It returns ErrNoService when the SCM has
	// no such service.
	Query(name string) (QueryState, error)
	// Start asks the SCM to start the service. Starting a service that is
	// already running is not an error.
	Start(name string) error
	// Stop asks the SCM to stop the service. It is a request: the caller
	// watches Query until the service is stopped, and escalates with Kill.
	Stop(name string) error
	// Delete removes the service from the SCM's database. A service that is
	// not there is not an error.
	Delete(name string) error
	// SetStartType changes the start type in effect (auto, manual, disabled).
	SetStartType(name, startType string) error
	// Kill terminates the service's process. It returns the pid it killed,
	// which the caller records: a forced stop is a finding.
	Kill(name string) (int, error)
	// Dispatch runs the service under the SCM's dispatcher: it reports
	// START_PENDING, calls serve once, and returns the exit code the SCM
	// recorded. serve returns 0 for an orderly stop, ExitConfigError for a
	// configuration refusal, and ExitServiceCrash when the process must look
	// like a crash to the SCM.
	Dispatch(name string, serve func(Reporter, <-chan Control) int) (int, error)
}

// newSCM builds the SCM a service-mode start talks to. It is a variable so a
// test can replace it (SetSCM); production builds the real one, and a
// non-Windows build answers ErrNoSCM from every method.
var newSCM = func() SCM { return RealSCM() }

// SetSCM replaces the SCM factory a `daemon --service` start uses and returns
// a function that restores the previous one. No production path calls it: the
// binary always builds the real SCM.
func SetSCM(f func() SCM) (restore func()) {
	prev := newSCM
	newSCM = f
	return func() { newSCM = prev }
}

// SCMFromEnvironment is what `daemon --service` calls: the SCM of this build.
func SCMFromEnvironment() SCM { return newSCM() }
