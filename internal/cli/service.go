package cli

// a2a service install | uninstall | status: the per-OS service unit that keeps
// the daemon running (SPEC 9). The platform knowledge lives in
// internal/service; this file is the command surface and the operator's words.

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/mmini-bot/a2a/internal/service"
)

// serviceRunner is the supervisor the commands talk to. A test replaces it; a
// binary always uses the real one.
var serviceRunner service.Runner = service.ExecRunner{}

// serviceFacts, when a test sets it, states the observations `service status`
// decides from instead of letting the host answer. A binary leaves it nil and
// the command observes the host. It carries facts only: the verdict is
// computed by internal/service from stated and observed facts alike.
var serviceFacts *service.Facts

func runService(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a service install|uninstall|status [--system] [--data-dir DIR]")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "install", "uninstall", "status":
	default:
		return usageErr("usage: a2a service install|uninstall|status [--system] [--data-dir DIR]")
	}
	fs, dd, js := newFlags("service "+sub, stderr)
	system := fs.Bool("system", false, "install a system unit that starts at boot (systemd system unit; a LaunchDaemon, which runs as the account that ran sudo)")
	prefix := fs.String("prefix", "", "root directory for the unit file (default: the real system root; for staged installs and tests)")
	binary := fs.String("binary", "", "a2a binary the unit starts (default: this executable)")
	if _, err := parse(fs, rest); err != nil {
		return err
	}
	// Whether --system was named matters to uninstall: with both units
	// installed, the flag names the one to remove and its absence is a
	// refusal. A defaulted false cannot be told from a stated one any other
	// way, and guessing which unit to delete is how a node loses its service.
	systemSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "system" {
			systemSet = true
		}
	})
	plan := service.Plan{
		System:    *system,
		SystemSet: systemSet,
		DataDir:   *dd,
		Prefix:    *prefix,
		Runner:    serviceRunner,
		Facts:     serviceFacts,
		UID:       os.Getuid(),
		EUID:      os.Geteuid(),
		OS:        runtime.GOOS,
	}
	plan.Home, _ = os.UserHomeDir()
	if plan.Home == "" {
		plan.Home = os.Getenv("HOME")
	}
	if *binary != "" {
		plan.Binary = *binary
	} else if self, err := os.Executable(); err == nil {
		plan.Binary = self
	}
	if !filepath.IsAbs(plan.Binary) {
		return usageErr("cannot determine the a2a binary's absolute path; name it with --binary")
	}

	switch sub {
	case "install":
		return serviceInstall(plan, stdout)
	case "uninstall":
		return serviceUninstall(plan, stdout)
	default:
		return serviceStatus(plan, *js, stdout)
	}
}

func serviceInstall(p service.Plan, stdout io.Writer) error {
	res, err := service.Install(p)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "unit: installed %s (%s)\n", res.Path, res.Kind)
	fmt.Fprintf(stdout, "loaded: %s\n", yesNo(res.Loaded))
	for _, w := range res.Warnings {
		fmt.Fprintf(stdout, "warning: %s\n", w)
	}
	return nil
}

func serviceUninstall(p service.Plan, stdout io.Writer) error {
	res, err := service.Uninstall(p)
	if err != nil {
		if errors.Is(err, service.ErrNotInstalled) {
			return withCode(ExitError, fmt.Errorf("no unit file at %s", res.Path))
		}
		return err
	}
	fmt.Fprintf(stdout, "unit: removed %s (%s)\n", res.Path, res.Kind)
	// An uninstall that had to kill the service, or to delete a service that
	// is still marked for deletion, is a finding: it is printed, not swallowed
	// because the exit code is 0 (batch thirty, item 5).
	for _, w := range res.Warnings {
		fmt.Fprintf(stdout, "warning: %s\n", w)
	}
	return nil
}

// unitLabel names one unit in the operator's words, including the domain it
// belongs to: a LaunchDaemon and a LaunchAgent are different services, and the
// operator has to be able to tell which one is being reported.
func unitLabel(u service.Unit) string {
	if u.Kind == "" {
		if u.System {
			return "--system"
		}
		return "user unit"
	}
	if u.System {
		return u.Kind + ", --system"
	}
	return u.Kind
}

func serviceStatus(p service.Plan, jsonOut bool, stdout io.Writer) error {
	st, err := service.StatusOf(p)
	if err != nil {
		return err
	}
	if jsonOut {
		if err := printJSON(stdout, st); err != nil {
			return err
		}
	} else {
		var installed []service.Unit
		for _, u := range st.Units {
			if u.Installed {
				installed = append(installed, u)
			}
		}
		if len(installed) == 0 {
			fmt.Fprintf(stdout, "unit: not installed (checked %s)\n", checkedPaths(st.Units))
			fmt.Fprintln(stdout, "loaded: no")
			fmt.Fprintln(stdout, "reachable: no: the service is not installed")
		} else {
			for _, u := range installed {
				fmt.Fprintf(stdout, "unit: installed %s (%s)\n", u.Path, unitLabel(u))
				switch {
				case !u.Loaded:
					fmt.Fprintln(stdout, "loaded: no")
				case u.PID > 0:
					fmt.Fprintf(stdout, "loaded: yes, pid %d\n", u.PID)
					if u.Proc != nil {
						if u.Proc.Err != "" {
							fmt.Fprintf(stdout, "process: could not be asked what it is running: %s\n", u.Proc.Err)
						} else {
							fmt.Fprintf(stdout, "process: %s --data-dir %s\n", u.Proc.Binary, orDash(u.Proc.DataDir))
						}
					}
					if u.Mismatch != "" {
						fmt.Fprintf(stdout, "warning: %s\n", u.Mismatch)
					}
				default:
					if st.Refusal != "" {
						fmt.Fprintln(stdout, "loaded: yes, no process (stopped after configuration refusal)")
					} else {
						fmt.Fprintln(stdout, "loaded: yes, no process")
					}
				}
			}
			switch {
			case st.Conflict:
				fmt.Fprintf(stdout, "warning: %s\n", st.Note)
			case st.Reachable:
				fmt.Fprintf(stdout, "reachable: yes, peer %s (evidence %ds old)\n", st.Peer, st.EvidenceAgeS)
			case !st.Loaded || st.PID <= 0:
				if st.Refusal != "" {
					fmt.Fprintf(stdout, "reachable: no: %s\n", st.RefusalNote())
				} else {
					fmt.Fprintln(stdout, "reachable: no: the service is not running")
				}
			default:
				fmt.Fprintf(stdout, "reachable: no: %s\n", st.Note)
			}
		}
		if st.Kind == service.KindDarwinUser {
			fmt.Fprintf(stdout, "warning: %s\n", service.LocalNetworkWarning)
		}
	}
	if !st.Healthy() {
		return withCode(ExitError, errors.New(st.Problem()))
	}
	return nil
}

// checkedPaths is the "not installed" line's list: every place that was looked
// at, so the operator knows a --system install was not simply forgotten.
func checkedPaths(units []service.Unit) string {
	if len(units) == 0 {
		return "the user and system unit paths"
	}
	var names []string
	for _, u := range units {
		names = append(names, u.Path+" ("+unitLabel(u)+")")
	}
	return strings.Join(names, " and ")
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
