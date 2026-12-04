package service

// The Windows Event Log, for the one message that must not be missed: a start
// that refused its configuration. The operator's console shows nothing for a
// service, and a refusal leaves the service stopped - so the reason is written
// where a Windows administrator looks first, under the service's own name,
// as well as to run/config_refusal.json.
//
// These two calls are no-ops outside a Windows build: there is no Event Log
// there, and the same refusal already goes to stderr and to
// run/config_refusal.json on Linux and macOS.

// InstallEventSource registers the service name as an event source. It is
// called by `service install`; a source that is already registered is not an
// error, and a source that cannot be registered does not fail the install: the
// service runs, the refusal record still exists, and only the duplicate in the
// Event Log is missing.
func InstallEventSource(name string) error { return installEventSource(name) }

// LogServiceError writes one error entry under the service name. Best effort:
// the refusal has already been reported by other means.
func LogServiceError(name, msg string) { logServiceError(name, msg) }
