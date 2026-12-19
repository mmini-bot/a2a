// Package servicetest is a Service Control Manager a test can drive: it keeps
// state across calls (a fake that answers "yes" to everything cannot tell an
// install that took effect from one that did not), records every call, and
// runs the service-mode loop against the same interface the real adapter
// implements.
//
// It is test support that lives outside `_test.go` because three packages need
// it (service, daemon, cli) and each copy would drift. Nothing in the product
// imports it.
package servicetest

// Importing service for its types is the point of this package: the fake
// implements the same interface the Windows adapter does.

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/service"
)

// Service is one service's state inside the fake, as a test inspects it.
type Service struct {
	Name      string
	Spec      service.ServiceSpec
	State     service.State
	PID       int
	StartType string
	ImagePath string
	ProcImage string
	// ExitCode is the last exit code the service reported with a stop.
	ExitCode int
	// Killed is set when the fake's Kill terminated the process: a forced stop
	// is a finding, and a test asserts it was recorded as one.
	Killed bool
}

// Fake is the SCM.
type Fake struct {
	mu       sync.Mutex
	services map[string]*Service
	calls    []string
	states   []service.State
	codes    []int
	controls chan service.Control

	// Staged answers. A test sets them before the call it is about.
	QueryErr   error // Query fails with this instead of answering
	InstallErr error // Install fails with this
	StartErr   error
	StopErr    error
	DeleteErr  error
	// IgnoreStop makes Stop leave the service running, so a test can watch an
	// uninstall escalate to a kill; IgnoreKill makes the kill fail too.
	IgnoreStop bool
	IgnoreKill bool
	// DispatchErr is returned from Dispatch after serve returns.
	DispatchErr error
	// NextPID is the pid Start and Dispatch report; 0 means 4242.
	NextPID int
}

// New returns a fake with no services.
func New() *Fake {
	return &Fake{services: map[string]*Service{}}
}

func (f *Fake) record(call string) {
	f.calls = append(f.calls, call)
}

// Calls is every call the fake was given, in order, as "verb name".
func (f *Fake) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.calls))
	copy(out, f.calls)
	return out
}

// Called reports whether any call starts with the given prefix.
func (f *Fake) Called(prefix string) bool {
	for _, c := range f.Calls() {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

// States is the sequence of states the service reported, in order.
func (f *Fake) States() []service.State {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]service.State, len(f.states))
	copy(out, f.states)
	return out
}

// ExitCodes is the exit code reported with each stop, in the same order as
// States (0 for the states that carried none).
func (f *Fake) ExitCodes() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]int, len(f.codes))
	copy(out, f.codes)
	return out
}

// StateString is States() as words, for a failure message.
func (f *Fake) StateString() string {
	var parts []string
	for _, s := range f.States() {
		parts = append(parts, string(s))
	}
	return strings.Join(parts, " -> ")
}

// Snapshot is one service's current state.
func (f *Fake) Snapshot(name string) (Service, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.services[name]
	if !ok {
		return Service{}, false
	}
	return *s, true
}

// Install creates the service as the SCM would: state stopped, start type as
// the spec says (the adapter only ever asks for automatic).
func (f *Fake) Install(spec service.ServiceSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("install " + spec.Name)
	if f.InstallErr != nil {
		return f.InstallErr
	}
	if _, ok := f.services[spec.Name]; ok {
		return fmt.Errorf("service %s already exists", spec.Name)
	}
	f.services[spec.Name] = &Service{
		Name: spec.Name, Spec: spec, State: service.StateStopped,
		StartType: service.StartTypeAuto, ImagePath: spec.ImagePath,
	}
	return nil
}

// Update changes an existing service in place, as the real SCM adapter does
// when an install is repeated for the same data directory.
func (f *Fake) Update(spec service.ServiceSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("update " + spec.Name)
	s, ok := f.services[spec.Name]
	if !ok {
		return fmt.Errorf("%w: %s", service.ErrNoService, spec.Name)
	}
	s.Spec = spec
	s.ImagePath = spec.ImagePath
	s.StartType = service.StartTypeAuto
	return nil
}

func (f *Fake) pid() int {
	if f.NextPID != 0 {
		return f.NextPID
	}
	return 4242
}

// Query answers with the fake's state. A service that does not exist is
// ErrNoService, which is what the real SCM reports and what status decides
// "not installed" from.
func (f *Fake) Query(name string) (service.QueryState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("query " + name)
	if f.QueryErr != nil {
		return service.QueryState{}, f.QueryErr
	}
	s, ok := f.services[name]
	if !ok {
		return service.QueryState{}, fmt.Errorf("%w: %s", service.ErrNoService, name)
	}
	return service.QueryState{
		State: s.State, PID: s.PID, ImagePath: s.ImagePath,
		StartType: s.StartType, ProcImage: s.ProcImage,
	}, nil
}

// Start makes the service running with a process, the way an SCM starts one.
func (f *Fake) Start(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("start " + name)
	if f.StartErr != nil {
		return f.StartErr
	}
	s, ok := f.services[name]
	if !ok {
		return fmt.Errorf("%w: %s", service.ErrNoService, name)
	}
	if s.StartType == service.StartTypeDisabled {
		return fmt.Errorf("service %s is disabled and cannot be started", name)
	}
	s.State, s.PID, s.ExitCode = service.StateRunning, f.pid(), 0
	if s.ProcImage == "" {
		s.ProcImage = s.Spec.Binary
	}
	return nil
}

func (f *Fake) Stop(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("stop " + name)
	if f.StopErr != nil {
		return f.StopErr
	}
	if f.IgnoreStop {
		return nil
	}
	s, ok := f.services[name]
	if !ok {
		return fmt.Errorf("%w: %s", service.ErrNoService, name)
	}
	s.State, s.PID = service.StateStopped, 0
	return nil
}

func (f *Fake) Delete(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("delete " + name)
	if f.DeleteErr != nil {
		return f.DeleteErr
	}
	delete(f.services, name)
	return nil
}

func (f *Fake) SetStartType(name, startType string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("setstarttype " + name + " " + startType)
	s, ok := f.services[name]
	if !ok {
		return fmt.Errorf("%w: %s", service.ErrNoService, name)
	}
	s.StartType = startType
	return nil
}

func (f *Fake) Kill(name string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("kill " + name)
	s, ok := f.services[name]
	if !ok {
		return 0, fmt.Errorf("%w: %s", service.ErrNoService, name)
	}
	pid := s.PID
	if f.IgnoreStop && f.IgnoreKill {
		return pid, nil
	}
	s.State, s.PID, s.Killed = service.StateStopped, 0, true
	return pid, nil
}

// Dispatch runs the service-mode loop. serve is called once, as the SCM's
// dispatcher would call it, and the control channel it reads is filled by
// Send.
func (f *Fake) Dispatch(name string, serve func(service.Reporter, <-chan service.Control) int) (int, error) {
	f.mu.Lock()
	f.record("dispatch " + name)
	s, ok := f.services[name]
	if !ok {
		f.mu.Unlock()
		return 0, fmt.Errorf("%w: %s", service.ErrNoService, name)
	}
	if s.StartType == service.StartTypeDisabled {
		f.mu.Unlock()
		return 0, fmt.Errorf("service %s is disabled and cannot be started", name)
	}
	controls := make(chan service.Control, 8)
	f.controls = controls
	// The SCM started the process: it is up, and from here on it reports its
	// own state.
	s.State, s.PID = service.StateStartPending, f.pid()
	if s.ProcImage == "" {
		s.ProcImage = s.Spec.Binary
	}
	f.mu.Unlock()

	code := serve(&reporter{f: f, name: name}, controls)

	f.mu.Lock()
	err := f.DispatchErr
	f.mu.Unlock()
	return code, err
}

// Send delivers one control request to a running dispatcher. It fails when no
// service-mode run is in progress.
func (f *Fake) Send(c service.Control) error {
	f.mu.Lock()
	ch := f.controls
	f.mu.Unlock()
	if ch == nil {
		return fmt.Errorf("no service-mode run is in progress")
	}
	ch <- c
	return nil
}

// WaitFor waits until the service has reported the given state, or fails
// describing what it did report.
func (f *Fake) WaitFor(want service.State, within time.Duration) error {
	deadline := time.Now().Add(within)
	for {
		for _, s := range f.States() {
			if s == want {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the service never reported %q; it reported %s", want, f.StateString())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// reporter is the service's side of the dispatcher: it records what was
// reported and applies it to the fake's state.
type reporter struct {
	f    *Fake
	name string
}

func (r *reporter) Report(state service.State, exitCode int) error {
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	r.f.states = append(r.f.states, state)
	r.f.codes = append(r.f.codes, exitCode)
	s, ok := r.f.services[r.name]
	if !ok {
		return fmt.Errorf("%w: %s", service.ErrNoService, r.name)
	}
	s.State = state
	switch state {
	case service.StateStopped:
		s.PID, s.ExitCode = 0, exitCode
	case service.StateStartPending, service.StateStopPending:
	}
	return nil
}

// Restage edits one service's state under the lock, for a test that needs the
// supervisor to say something the adapter did not put there (a running service
// with a different image path, a service disabled behind the daemon's back).
func (f *Fake) Restage(name string, edit func(*Service)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.services[name]; ok {
		edit(s)
	}
}
