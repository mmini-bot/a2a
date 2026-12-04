//go:build !linux && !darwin && !windows

package acceptance

import (
	"fmt"
	"runtime"
)

func startOSConnMonitor(ports ...int) (osMonitor, string, error) {
	return nil, "", fmt.Errorf("T8 connection-lifetime measurement is not verified on %s", runtime.GOOS)
}
