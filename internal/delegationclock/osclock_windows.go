//go:build windows

package delegationclock

import (
	"fmt"
	"os/exec"
	"time"
)

func readOSClockPlatform() (int, time.Duration, error) {
	return readW32TimeStatus()
}

// checkOSClockReaderPlatform reports support only when w32tm is available on
// PATH. A missing tool fails closed with ErrNoClockReader.
func checkOSClockReaderPlatform() error {
	if _, err := exec.LookPath("w32tm"); err != nil {
		return fmt.Errorf("%w: w32tm not found: %v", ErrNoClockReader, err)
	}
	return nil
}
