package service

// Service mode: `a2a daemon --service` under a supervisor that asks what the
// daemon is doing and tells it to stop.
//
// The loop here is written once, against the SCM's dispatcher, and the
// transitions it performs are what the tests assert: START_PENDING before the
// node is started, RUNNING once it is serving, STOP_PENDING while it stops,
// STOPPED with an exit code when it is done. Nothing in it is Windows-specific
// except the mechanism a refusal uses to stop the restart loop, which is why
// it is testable without a Windows machine.
//
// A configuration refusal is the case this file exists for. The SCM has no
// RestartPreventExitStatus (systemd does) and its recovery actions cannot skip
// one exit code, so a refusal that merely exits would be restarted by the
// recovery actions if it looked like a failure and silently ignored if it did
// not. The answer is both halves at once:
//
//   - the service reports STOPPED with a service-specific exit code
//     (ExitConfigError). A clean stop does not run recovery actions at all, so
//     the refusal is not restarted;
//   - the service is disabled, so a start after the refusal fails at once
//     instead of being attempted and refusing again. The operator re-enables
//     it (or installs again) once the configuration is fixed, and the refusal
//     record says what was done.
//
// A crash after the node was serving is the opposite case: it must be
// restarted, so it is NOT reported as a stop. The process exits without
// SERVICE_STOPPED and the SCM's recovery actions restart it (ExitServiceCrash).

import (
	"context"
	"fmt"
	"io"
	"sync"
)

// ServiceOptions is one service-mode run.
type ServiceOptions struct {
	// DataDir is the node this service runs.
	DataDir string
	// Run starts the node and calls ready when both listeners are up; it
	// returns nil after an orderly stop and the error that ended the node
	// otherwise.
	Run func(ctx context.Context, ready func()) error
	// Refusal says which errors are a configuration refusal the supervisor
	// must not retry. Nil means "every error before serving", which is the
	// safe answer for a supervisor with no other information: a start that
	// never reached serving cannot be restarted into a working node.
	Refusal func(error) bool
	// SCM and Name are what a refusal uses to stop the restart loop.
	SCM  SCM
	Name string
	// Log receives one line per decision (never stdout; a service has none).
	Log io.Writer
	// UpdateRefusal annotates the refusal record with the supervisor's exit
	// code and stop-loop action. Nil uses SetRefusalService directly; the daemon
	// supplies a callback that holds the exclusive daemon lock while writing.
	UpdateRefusal func(service string, code int, loop string) error
}

func (o ServiceOptions) logf(format string, args ...any) {
	if o.Log == nil {
		return
	}
	fmt.Fprintf(o.Log, "a2a: "+format+"\n", args...)
}

func (o ServiceOptions) isRefusal(err error) bool {
	if o.Refusal == nil {
		return true
	}
	return o.Refusal(err)
}

// ServeService runs one service-mode start to its end and returns the exit
// code the supervisor must record.
func ServeService(rep Reporter, controls <-chan Control, o ServiceOptions) int {
	if err := rep.Report(StateStartPending, 0); err != nil {
		o.logf("the start could not be reported to the supervisor: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	var once sync.Once
	done := make(chan error, 1)
	go func() {
		done <- o.Run(ctx, func() { once.Do(func() { close(ready) }) })
	}()

	// Serving first, or a start that ended before it got there. The distinction
	// is the whole refusal rule: an error before ready is a decision about the
	// configuration (or a start that never began), an error after it is a crash.
	select {
	case <-ready:
	case err := <-done:
		return o.endedBeforeServing(rep, err)
	}
	if err := rep.Report(StateRunning, 0); err != nil {
		o.logf("the running state could not be reported to the supervisor: %v", err)
	}

	for {
		select {
		case c, ok := <-controls:
			if !ok {
				// The dispatcher stopped delivering requests (the SCM is going
				// away). Stop the node the same way a stop request would.
				o.logf("the supervisor's control channel closed; stopping")
				cancel()
				return o.afterServing(rep, <-done)
			}
			switch c {
			case ControlInterrogate:
				if err := rep.Report(StateRunning, 0); err != nil {
					o.logf("the running state could not be re-reported: %v", err)
				}
			case ControlStop, ControlShutdown:
				o.logf("%s requested; stopping", c)
				if err := rep.Report(StateStopPending, 0); err != nil {
					o.logf("the stopping state could not be reported to the supervisor: %v", err)
				}
				cancel()
				return o.afterServing(rep, <-done)
			}
		case err := <-done:
			return o.afterServing(rep, err)
		}
	}
}

// endedBeforeServing is the start that never reached serving: a refusal, or
// something that is not the configuration's fault (another daemon holds the
// lock; the node died on its way up).
func (o ServiceOptions) endedBeforeServing(rep Reporter, err error) int {
	if err == nil {
		// Asked to stop before it was up. Nothing is wrong, nothing to report
		// but the stop itself.
		_ = rep.Report(StateStopped, 0)
		return 0
	}
	if o.isRefusal(err) {
		return o.refuse(rep, err)
	}
	o.logf("the daemon did not reach serving and this is not a configuration refusal: %v", err)
	// Deliberately no disable: the configuration is not the problem, and a
	// disabled service would fail the operator's next start for a reason
	// nobody wrote down.
	_ = rep.Report(StateStopped, 1)
	return 1
}

// afterServing is the node that was up and ended: a requested stop (nil) or a
// crash (an error). A crash must not look like a stop to the SCM, or its
// recovery actions will never run (see the file comment).
func (o ServiceOptions) afterServing(rep Reporter, err error) int {
	if err != nil {
		o.logf("the daemon died after serving; the supervisor must see a crash, not a stop: %v", err)
		return ExitServiceCrash
	}
	if err := rep.Report(StateStopped, 0); err != nil {
		o.logf("the stopped state could not be reported to the supervisor: %v", err)
	}
	return 0
}

// refuse stops the restart loop and reports the refusal. The record the daemon
// wrote keeps its reason; this adds the service's exit code and what was done
// to the service, and the same sentence goes to the Event Log under the
// service name.
func (o ServiceOptions) refuse(rep Reporter, err error) int {
	loop := "the service was disabled, so it will not start again until it is enabled"
	if o.SCM != nil && o.Name != "" {
		if derr := o.SCM.SetStartType(o.Name, StartTypeDisabled); derr != nil {
			loop = "the service could not be disabled, so it may be restarted: " + derr.Error()
			o.logf("the service could not be disabled after the refusal: %v", derr)
		}
	}
	update := o.UpdateRefusal
	if update == nil {
		update = func(serviceName string, code int, loop string) error {
			return SetRefusalService(o.DataDir, serviceName, code, loop)
		}
	}
	if werr := update(o.Name, ExitConfigError, loop); werr != nil {
		o.logf("the refusal record could not be given the service exit code: %v", werr)
	}
	note := RefusalNote(err.Error())
	if rec, ok := ReadConfigRefusalRecord(o.DataDir); ok {
		note = refusalNote(rec)
	}
	o.logf("%s", note)
	if o.Name != "" {
		LogServiceError(o.Name, note)
	}
	if rerr := rep.Report(StateStopped, ExitConfigError); rerr != nil {
		o.logf("the refused stop could not be reported to the supervisor: %v", rerr)
	}
	return ExitConfigError
}

// ServiceExitMessage is the one line the console prints after service mode
// ended with a non-zero code, so a person who started the service by hand sees
// the same answer the supervisor recorded.
func ServiceExitMessage(code int) string {
	switch code {
	case ExitConfigError:
		return "the daemon refused its configuration; the service was disabled and will not be restarted " +
			"(see run/config_refusal.json)"
	case ExitServiceCrash:
		return "the daemon died after serving; the supervisor was left to restart it"
	case 0:
		return ""
	}
	return fmt.Sprintf("the service ended with exit code %d", code)
}
