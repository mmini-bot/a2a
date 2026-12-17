//go:build windows

package doctor

import (
	"context"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func checkListener(rep *Report, listen string, inDaemon bool) {
	checkWindowsListener(rep, listen, executionContext(inDaemon), readFirewall)
}

// Only the daemon process can say how the daemon runs. A doctor run by the CLI
// (no daemon answered) says nothing about a service that may start later, or
// one that is stopped.
func executionContext(inDaemon bool) daemonContext {
	if !inDaemon {
		return contextUnknown
	}
	isService, err := svc.IsWindowsService()
	switch {
	case err != nil:
		return contextUnknown
	case isService:
		return contextService
	}
	return contextForeground
}

func readFirewall() ([]byte, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	ps := filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-Command", firewallQuery)
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return out, err
}
