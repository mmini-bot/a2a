//go:build !windows

package service

// No Event Log exists here. The refusal is reported on stderr and recorded in
// run/config_refusal.json, which is what `service status` reads; there is
// nothing for these to do, and inventing a syslog entry under a name the
// operator did not ask for would be a second, quieter report.
func installEventSource(string) error { return nil }

func logServiceError(string, string) {}
