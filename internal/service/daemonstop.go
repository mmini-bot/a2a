package service

// A stop that works on every platform.
//
// Windows has no SIGTERM, and a service's own supervisor may be the thing going
// away (an uninstall). Batch thirty-two gave the daemon a local API stop that
// takes the same orderly path as a console SIGTERM and the SCM's Stop control;
// this is the service package's use of it. It asks, and says what it asked. It
// never kills: escalation stays a recorded finding for the one case where the
// daemon truly refuses.

import (
	"fmt"
	"strconv"
	"time"

	"github.com/mmini-bot/a2a/internal/localapi"
)

// askDaemonToStop asks the daemon whose run files are in dataDir to perform its
// orderly stop, and returns the one line to record as evidence. It does not
// wait for the process: the caller watches the supervisor (or the process) and
// decides whether the daemon refused.
func askDaemonToStop(dataDir string, timeout time.Duration) (string, error) {
	if dataDir == "" {
		return "", fmt.Errorf("the node's data directory is not known")
	}
	c, err := localapi.NewClient(dataDir)
	if err != nil {
		return "", err
	}
	c.HTTP.Timeout = timeout
	hdr, err := c.DoResponse("POST", "/local/v1/stop", nil, nil)
	if err != nil {
		return "", err
	}
	pid, _ := strconv.Atoi(hdr.Get(localapi.HeaderPID))
	if pid > 0 {
		return fmt.Sprintf("asked the daemon (pid %d) to stop through its local API", pid), nil
	}
	return "asked the daemon to stop through its local API", nil
}
