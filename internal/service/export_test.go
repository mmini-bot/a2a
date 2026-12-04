package service

// What the in-package tests export to the external ones. The fake SCM lives in
// internal/service/servicetest, which imports this package, so the batch's
// tests in package service_test cannot reach unexported helpers directly; these
// aliases are test-only (this file has no build tag but only `go test`
// compiles it into the package).

import "time"

var (
	// WindowsImagePath renders the command line the SCM is given.
	WindowsImagePath = windowsImagePath
	// SplitWindowsArgs is the CommandLineToArgvW parser.
	SplitWindowsArgs = splitWindowsArgs
	// RenderWindowsDefinition writes the definition file's text.
	RenderWindowsDefinition = renderWindowsDefinition
	// ReadWindowsDefinition parses one back.
	ReadWindowsDefinition = readWindowsDefinition
	// FlagValue reads a long flag out of an argument vector.
	FlagValue = flagValue
	// WindowsSpecFor builds the spec an install asks for.
	WindowsSpecFor = func(bin, dir string) ServiceSpec {
		return Plan{DataDir: dir, Binary: bin}.windowsSpec()
	}
)

// ShortenWindowsWaits sets the Windows adapter's four waits for one test and
// returns the function that restores them.
func ShortenWindowsWaits(start, stop, poll, del time.Duration) func() {
	oldStart, oldStop, oldPoll, oldDelete := windowsStartWait, windowsStopWait, windowsPollPeriod, windowsDeleteWait
	windowsStartWait, windowsStopWait, windowsPollPeriod, windowsDeleteWait = start, stop, poll, del
	return func() {
		windowsStartWait, windowsStopWait, windowsPollPeriod, windowsDeleteWait = oldStart, oldStop, oldPoll, oldDelete
	}
}
