//go:build linux

package delegationclock

import (
	"time"

	"golang.org/x/sys/unix"
)

func readOSClockPlatform() (int, time.Duration, error) {
	var tx unix.Timex
	if _, err := unix.Adjtimex(&tx); err != nil {
		return 0, 0, err
	}
	return int(tx.Status), time.Duration(tx.Maxerror) * time.Microsecond, nil
}

func checkOSClockReaderPlatform() error { return nil }
