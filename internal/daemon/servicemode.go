package daemon

// `a2a daemon --service`: the node under the Service Control Manager.
//
// The console form (`a2a daemon`) is how a person debugs a node and must keep
// behaving exactly as it does today - it takes a terminal signal, not a
// supervisor's control, and it never touches the SCM. This file is the other
// form: the SCM starts the process, asks what it is doing, and tells it to
// stop, and the process tells the SCM when it is serving, when it is stopping,
// and with which code it ended. All of the protocol lives in
// internal/service (servicemode.go) so it can be tested without a Windows
// machine; this file only wires the node to it.

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/service"
)

// RunService is `a2a daemon --service` as the operator's binary runs it: it
// redirects the standard streams into the data directory's log files (a
// service has no console), connects to the SCM's dispatcher, and returns the
// exit code the SCM recorded.
func RunService(dataDir, version string, stderr io.Writer) (int, error) {
	restore := redirectServiceOutput(dataDir, stderr)
	defer restore()
	return RunServiceWith(service.SCMFromEnvironment(), service.WindowsServiceName, dataDir, version, os.Stderr)
}

// RunServiceWith is RunService with a stated SCM and service name. The tests
// drive this with a fake: no dispatcher, no Windows, and the same transitions.
func RunServiceWith(scm service.SCM, name, dataDir, version string, stderr io.Writer) (int, error) {
	code, err := scm.Dispatch(name, func(rep service.Reporter, controls <-chan service.Control) int {
		return service.ServeService(rep, controls, service.ServiceOptions{
			DataDir: dataDir,
			Run: func(ctx context.Context, ready func()) error {
				return RunWithReady(ctx, dataDir, version, stderr, ready)
			},
			// The same predicate the refusal record is written by: a fatal
			// after the start was published is a crash the supervisor must
			// restart, and a start that found the lock held is not a refusal
			// at all.
			Refusal: func(err error) bool { return shouldRecordRefusal(err, false) },
			UpdateRefusal: func(serviceName string, code int, loop string) error {
				return updateServiceRefusal(dataDir, serviceName, code, loop)
			},
			SCM:  scm,
			Name: name,
			Log:  stderr,
		})
	})
	// The real dispatcher ends the process itself for a crash (a service that
	// reports a stop is never restarted, so it must not report one). A
	// dispatcher that returns instead - a fake, or an adapter whose platform
	// has no such distinction - still has to give this process an exit code a
	// person can read, and a crash is 1.
	if code == service.ExitServiceCrash {
		return 1, err
	}
	return code, err
}

// redirectServiceOutput sends this process's standard streams to
// log/a2a.out.log and log/a2a.err.log in the data directory. Windows gives a
// service no console, so anything written to stdout or stderr would otherwise
// be lost; these are the files the unit on the other platforms names as
// StandardOutPath/StandardErrorPath, and the contract for Windows is the same
// two names. A failure here is reported on the console stream it was given and
// does not stop the node: the daemon's own log (log/a2a.log) is opened by the
// node itself.
func redirectServiceOutput(dataDir string, stderr io.Writer) (restore func()) {
	dir := filepath.Join(dataDir, "log")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fmt.Fprintf(stderr, "a2a: the log directory %s cannot be created: %v\n", dir, err)
		return func() {}
	}
	out, err := os.OpenFile(filepath.Join(dir, "a2a.out.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintf(stderr, "a2a: log/a2a.out.log cannot be opened: %v\n", err)
		return func() {}
	}
	errf, err := os.OpenFile(filepath.Join(dir, "a2a.err.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintf(stderr, "a2a: log/a2a.err.log cannot be opened: %v\n", err)
		out.Close()
		return func() {}
	}
	prevOut, prevErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = out, errf
	return func() {
		os.Stdout, os.Stderr = prevOut, prevErr
		out.Close()
		errf.Close()
	}
}
