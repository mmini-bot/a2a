//go:build windows

package acceptance

import "errors"

// startOSConnMonitor on Windows is a stub. The in-process connection records
// compile and run on Windows, but this code has never been run on Windows, so
// T8 refuses to report a result there. Remove this stub only after a run on a
// Windows host has been seen to pass.
func startOSConnMonitor(ports ...int) (osMonitor, string, error) {
	return nil, "", errors.New("T8 connection-lifetime measurement is not verified on windows (stub in conntrack_windows.go)")
}
