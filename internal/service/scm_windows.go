//go:build windows

package service

// The real Service Control Manager. Nothing in this file can be exercised on
// the build host; it is written against golang.org/x/sys/windows (the SCM
// structures have a documented layout, and hand-rolling them with syscall to
// keep a "one dependency" claim is how a struct-layout bug gets hidden). The
// behaviour that matters - which state is reported when, and what a refusal
// does to the service - lives in servicemode.go and is tested there against a
// fake SCM. The operator runs the real one on a Windows node.
//
// Access rights are asked for per operation rather than taking
// SERVICE_ALL_ACCESS for everything: `a2a service status` must work for an
// operator who is not an administrator, and a status command that needs
// SERVICE_ALL_ACCESS reports "access denied" about a service it could have
// read.

import (
	"errors"
	"fmt"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// RealSCM is the Windows service control manager.
func RealSCM() SCM { return winSCM{} }

type winSCM struct{}

// openSCM connects to the local service control manager with one access right.
func openSCM(access uint32) (windows.Handle, error) {
	h, err := windows.OpenSCManager(nil, nil, access)
	if err != nil {
		return 0, fmt.Errorf("connect to the service control manager: %w", err)
	}
	return h, nil
}

// openService opens one service with one access right, and says ErrNoService
// when the SCM has no service by that name.
func openService(m windows.Handle, name string, access uint32) (windows.Handle, error) {
	h, err := windows.OpenService(m, windows.StringToUTF16Ptr(name), access)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return 0, fmt.Errorf("%w: %s", ErrNoService, name)
		}
		return 0, fmt.Errorf("open service %s: %w", name, err)
	}
	return h, nil
}

func (winSCM) Install(spec ServiceSpec) error {
	m, err := openSCM(windows.SC_MANAGER_CREATE_SERVICE | windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(m)
	if h, err := openService(m, spec.Name, windows.SERVICE_QUERY_STATUS); err == nil {
		windows.CloseServiceHandle(h)
		return fmt.Errorf("service %s already exists; run `a2a service uninstall` first", spec.Name)
	} else if !errors.Is(err, ErrNoService) {
		return err
	}
	// The image path is written exactly as this package rendered it (quoted,
	// with the daemon arguments in the contract's order) rather than through
	// mgr's own argument escaping, so what the SCM runs is what the definition
	// file and the record beside it already say.
	h, err := windows.CreateService(m,
		windows.StringToUTF16Ptr(spec.Name),
		windows.StringToUTF16Ptr(spec.DisplayName),
		windows.SERVICE_ALL_ACCESS,
		windows.SERVICE_WIN32_OWN_PROCESS,
		windows.SERVICE_AUTO_START,
		windows.SERVICE_ERROR_NORMAL,
		windows.StringToUTF16Ptr(spec.ImagePath),
		nil, nil, nil, nil, nil)
	if err != nil {
		return fmt.Errorf("create service %s: %w", spec.Name, err)
	}
	s := &mgr.Service{Name: spec.Name, Handle: h}
	fail := func(what string, err error) error {
		s.Delete()
		s.Close()
		return fmt.Errorf("%s for service %s: %w", what, spec.Name, err)
	}
	if spec.Description != "" {
		if err := setDescription(h, spec.Description); err != nil {
			return fail("set the description", err)
		}
	}
	// Recovery actions, one entry per failure: restart after the delay for
	// each of the first FailureCount failures, with the count reset after
	// FailureResetPeriod. The SCM repeats the last entry for a failure beyond
	// the list (documented), so a node that crashes a fourth time is restarted
	// again; what must not restart is a configuration refusal, and that is a
	// clean stop with a service-specific code, which does not run recovery
	// actions at all (see the flag below).
	actions := make([]mgr.RecoveryAction, 0, spec.FailureCount)
	for i := 0; i < spec.FailureCount; i++ {
		actions = append(actions, mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: spec.FailureRestartDelay})
	}
	if len(actions) > 0 {
		if err := s.SetRecoveryActions(actions, uint32(spec.FailureResetPeriod/time.Second)); err != nil {
			return fail("set the recovery actions", err)
		}
	}
	// Recovery actions run when a service terminates *without* reporting
	// SERVICE_STOPPED (the default). That default is the whole point: a
	// refusal reports stopped with its code, so it is not a crash and is not
	// restarted; a process that dies, panics or is killed is a crash and is.
	if err := s.SetRecoveryActionsOnNonCrashFailures(false); err != nil {
		return fail("set the non-crash recovery flag", err)
	}
	if err := s.Close(); err != nil {
		return fmt.Errorf("close service %s after installing it: %w", spec.Name, err)
	}
	return nil
}

// Update changes an existing service in place when install is repeated for
// the same data directory: image path, display name, description and recovery
// actions are rewritten and the start type returns to automatic (a service
// disabled after a configuration refusal becomes enabled by a fresh install).
func (winSCM) Update(spec ServiceSpec) error {
	m, err := openSCM(windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(m)
	h, err := openService(m, spec.Name, windows.SERVICE_CHANGE_CONFIG|windows.SERVICE_START|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	const noChange = 0xffffffff
	if err := windows.ChangeServiceConfig(h, noChange, windows.SERVICE_AUTO_START, windows.SERVICE_ERROR_NORMAL,
		windows.StringToUTF16Ptr(spec.ImagePath), nil, nil, nil, nil, nil, windows.StringToUTF16Ptr(spec.DisplayName)); err != nil {
		windows.CloseServiceHandle(h)
		return fmt.Errorf("update service %s: %w", spec.Name, err)
	}
	if spec.Description != "" {
		if err := setDescription(h, spec.Description); err != nil {
			windows.CloseServiceHandle(h)
			return fmt.Errorf("set the description for service %s: %w", spec.Name, err)
		}
	}
	s := &mgr.Service{Name: spec.Name, Handle: h}
	actions := make([]mgr.RecoveryAction, 0, spec.FailureCount)
	for i := 0; i < spec.FailureCount; i++ {
		actions = append(actions, mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: spec.FailureRestartDelay})
	}
	if len(actions) > 0 {
		if err := s.SetRecoveryActions(actions, uint32(spec.FailureResetPeriod/time.Second)); err != nil {
			windows.CloseServiceHandle(h)
			return fmt.Errorf("set the recovery actions for service %s: %w", spec.Name, err)
		}
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(false); err != nil {
		windows.CloseServiceHandle(h)
		return fmt.Errorf("set the non-crash recovery flag for service %s: %w", spec.Name, err)
	}
	if err := s.Close(); err != nil {
		return fmt.Errorf("close service %s after updating it: %w", spec.Name, err)
	}
	return nil
}

func setDescription(h windows.Handle, desc string) error {
	d := windows.SERVICE_DESCRIPTION{Description: windows.StringToUTF16Ptr(desc)}
	return windows.ChangeServiceConfig2(h, windows.SERVICE_CONFIG_DESCRIPTION, (*byte)(unsafe.Pointer(&d)))
}

func (winSCM) Query(name string) (QueryState, error) {
	m, err := openSCM(windows.SC_MANAGER_CONNECT)
	if err != nil {
		return QueryState{}, err
	}
	defer windows.CloseServiceHandle(m)
	h, err := openService(m, name, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return QueryState{}, err
	}
	defer windows.CloseServiceHandle(h)
	var st windows.SERVICE_STATUS_PROCESS
	var needed uint32
	if err := windows.QueryServiceStatusEx(h, windows.SC_STATUS_PROCESS_INFO,
		(*byte)(unsafe.Pointer(&st)), uint32(unsafe.Sizeof(st)), &needed); err != nil {
		return QueryState{}, fmt.Errorf("query the status of service %s: %w", name, err)
	}
	cfg, err := queryConfig(h)
	if err != nil {
		return QueryState{}, fmt.Errorf("query the configuration of service %s: %w", name, err)
	}
	q := QueryState{
		State:     stateOf(st.CurrentState),
		PID:       int(st.ProcessId),
		ImagePath: windows.UTF16PtrToString(cfg.BinaryPathName),
		StartType: startTypeOf(cfg.StartType),
	}
	if q.PID > 0 {
		q.ProcImage = processImage(uint32(q.PID))
	}
	return q, nil
}

func queryConfig(h windows.Handle) (windows.QUERY_SERVICE_CONFIG, error) {
	var cfg windows.QUERY_SERVICE_CONFIG
	n := uint32(1024)
	for {
		b := make([]byte, n)
		err := windows.QueryServiceConfig(h, (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&b[0])), n, &n)
		if err == nil {
			cfg = *(*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&b[0]))
			return cfg, nil
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || n <= uint32(len(b)) {
			return cfg, err
		}
	}
}

func processImage(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func stateOf(s uint32) State {
	switch s {
	case windows.SERVICE_START_PENDING:
		return StateStartPending
	case windows.SERVICE_RUNNING:
		return StateRunning
	case windows.SERVICE_STOP_PENDING:
		return StateStopPending
	case windows.SERVICE_STOPPED, windows.SERVICE_PAUSED, windows.SERVICE_PAUSE_PENDING:
		return StateStopped
	}
	return StateStopped
}

func startTypeOf(t uint32) string {
	switch t {
	case windows.SERVICE_AUTO_START:
		return StartTypeAuto
	case windows.SERVICE_DISABLED:
		return StartTypeDisabled
	}
	return StartTypeManual
}

func (winSCM) Start(name string) error {
	m, err := openSCM(windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(m)
	h, err := openService(m, name, windows.SERVICE_START|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(h)
	if err := windows.StartService(h, 0, nil); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("start service %s: %w", name, err)
	}
	return nil
}

func (winSCM) Stop(name string) error {
	m, err := openSCM(windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(m)
	h, err := openService(m, name, windows.SERVICE_STOP|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(h)
	var st windows.SERVICE_STATUS
	if err := windows.ControlService(h, windows.SERVICE_CONTROL_STOP, &st); err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) || errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
			return nil // nothing is running, which is what a stop wants
		}
		return fmt.Errorf("stop service %s: %w", name, err)
	}
	return nil
}

func (winSCM) Delete(name string) error {
	m, err := openSCM(windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(m)
	h, err := openService(m, name, windows.DELETE|windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, ErrNoService) {
		return nil
	}
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(h)
	if err := windows.DeleteService(h); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return fmt.Errorf("delete service %s: %w", name, err)
	}
	return nil
}

func (winSCM) SetStartType(name, startType string) error {
	var t uint32
	switch startType {
	case StartTypeAuto:
		t = windows.SERVICE_AUTO_START
	case StartTypeDisabled:
		t = windows.SERVICE_DISABLED
	case StartTypeManual:
		t = windows.SERVICE_DEMAND_START
	default:
		return fmt.Errorf("unknown start type %q", startType)
	}
	m, err := openSCM(windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(m)
	h, err := openService(m, name, windows.SERVICE_CHANGE_CONFIG)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(h)
	// Only the start type changes: every other field is passed as
	// "no change" (SERVICE_NO_CHANGE) rather than as a value this call would
	// have to reconstruct.
	const noChange = 0xffffffff
	if err := windows.ChangeServiceConfig(h, noChange, t, noChange, nil, nil, nil, nil, nil, nil, nil); err != nil {
		return fmt.Errorf("set the start type of service %s: %w", name, err)
	}
	return nil
}

func (winSCM) Kill(name string) (int, error) {
	q, err := winSCM{}.Query(name)
	if err != nil {
		return 0, err
	}
	if q.PID <= 0 {
		return 0, fmt.Errorf("service %s is not running, so there is no process to kill", name)
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, uint32(q.PID))
	if err != nil {
		return q.PID, fmt.Errorf("open the process of service %s (pid %d) to terminate it: %w", name, q.PID, err)
	}
	defer windows.CloseHandle(h)
	if err := windows.TerminateProcess(h, 1); err != nil {
		return q.PID, fmt.Errorf("terminate the process of service %s (pid %d): %w", name, q.PID, err)
	}
	return q.PID, nil
}

func (winSCM) Dispatch(name string, serve func(Reporter, <-chan Control) int) (int, error) {
	h := &svcHandler{serve: serve}
	err := svc.Run(name, h)
	if err != nil {
		if errors.Is(err, windows.ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
			return h.code, fmt.Errorf("this process was not started by the service control manager: "+
				"`a2a daemon --service` is the form the service runs, and `a2a daemon` is the form a person runs: %w", err)
		}
		return h.code, fmt.Errorf("service %s: %w", name, err)
	}
	return h.code, nil
}

// svcHandler is the dispatcher's callback: it turns the SCM's control
// requests into the stream servicemode.go consumes, and turns its answer into
// the exit code the SCM records.
type svcHandler struct {
	serve func(Reporter, <-chan Control) int
	code  int
}

func (h *svcHandler) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	rep := &svcReporter{changes: changes}
	controls := make(chan Control, 8)
	go func() {
		// The package never closes r; this goroutine ends with the process.
		for cr := range r {
			switch cr.Cmd {
			case svc.Stop:
				controls <- ControlStop
			case svc.Shutdown:
				controls <- ControlShutdown
			case svc.Interrogate:
				controls <- ControlInterrogate
			}
		}
	}()
	h.code = h.serve(rep, controls)
	if h.code == ExitServiceCrash {
		// No SERVICE_STOPPED is reported: to the SCM this is an unexpected
		// termination, which is what the recovery actions installed with the
		// service exist for. os.Exit is deliberate - there is no way to tell
		// the svc package "this was a crash" other than not returning from
		// here, and the daemon has already logged why it died.
		fmt.Fprintf(os.Stderr, "a2a: the daemon died after serving; exiting without reporting a stop so the supervisor restarts it\n")
		os.Exit(1)
	}
	if h.code == 0 {
		return false, 0
	}
	return true, uint32(h.code)
}

// svcReporter turns this package's states into the SCM's. The exit code is not
// carried here: the SCM takes it from Execute's return value.
type svcReporter struct{ changes chan<- svc.Status }

func (r *svcReporter) Report(state State, exitCode int) error {
	switch state {
	case StateStartPending:
		r.changes <- svc.Status{State: svc.StartPending}
	case StateRunning:
		r.changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	case StateStopPending:
		r.changes <- svc.Status{State: svc.StopPending, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	case StateStopped:
		r.changes <- svc.Status{State: svc.Stopped}
	default:
		return fmt.Errorf("unknown service state %q", string(state))
	}
	return nil
}
