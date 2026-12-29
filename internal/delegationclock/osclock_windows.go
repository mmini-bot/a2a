//go:build windows

package delegationclock

import (
	"fmt"
	"os/exec"
	"time"
)

// readOSClockPlatform runs the bounded w32tm status reader and returns its
// synchronization state and synchronization-distance uncertainty.
func readOSClockPlatform() (int, time.Duration, error) {
	return readW32TimeStatus()
}

// checkOSClockReaderPlatform reports support only when w32tm.exe is available on
// PATH. It uses the same executable name as the status query so extension
// resolution cannot differ between the availability check and execution. A
// missing tool fails closed with ErrNoClockReader.
func checkOSClockReaderPlatform() error {
	if _, err := exec.LookPath(w32TimeExecutable); err != nil {
		return fmt.Errorf("%w: w32tm.exe not found: %v", ErrNoClockReader, err)
	}
	return nil
}
