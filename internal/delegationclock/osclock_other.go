//go:build !linux && !darwin && !windows

package delegationclock

import "time"

func readOSClockPlatform() (int, time.Duration, error) {
	return 0, 0, ErrNoClockReader
}

func checkOSClockReaderPlatform() error { return ErrNoClockReader }
