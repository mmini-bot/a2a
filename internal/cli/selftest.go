package cli

// a2a selftest --ceremony: the roster ceremony end to end, on loopback, with
// throwaway data directories. One line of evidence per step; non-zero exit at
// the first step that does not hold. The verdict is recorded in the data
// directory so `a2a doctor` can report whether the last run passed and when.

import (
	"fmt"
	"io"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/selftest"
)

// nodeRosterHash is the identity of the roster the node whose data directory
// receives the record holds now, or "" when that directory is not a node or
// holds no current roster. A record is bound to it: a ceremony that passed
// before the roster moved says nothing about the roster the node runs today.
// The binding is the roster's hash, not its sequence: the ceremony is its own
// experiment at seq 1 and must be evidence about whatever this node holds
// (batch twenty-two, item 2; batch twenty-seven).
func nodeRosterHash(dataDir string) string {
	cfg, err := config.Load(dataDir)
	if err != nil {
		return ""
	}
	kr, err := cfg.Keyring()
	if err != nil {
		return ""
	}
	rs, err := roster.OpenStoreReadOnly(dataDir, kr)
	if err != nil {
		return ""
	}
	_, raw := rs.Current()
	if len(raw) == 0 {
		return ""
	}
	h, err := roster.Hash(raw)
	if err != nil {
		return ""
	}
	return h
}

func runSelftest(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("selftest", stderr)
	ceremony := fs.Bool("ceremony", false, "run the full roster ceremony (the only mode)")
	work := fs.String("work", "", "work directory for the throwaway data directories (default: a temporary one)")
	keep := fs.Bool("keep", false, "keep the work directory after the run")
	binary := fs.String("binary", "", "a2a binary to start the three daemons from (default: this executable)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if !*ceremony {
		return usageErr("usage: a2a selftest --ceremony [--work DIR] [--keep]")
	}
	rep, runErr := selftest.Run(selftest.Options{Work: *work, Keep: *keep, Bin: *binary, Version: Version,
		DeploymentRosterHash: nodeRosterHash(*dd)})
	if rep != nil {
		if err := selftest.WriteRecord(*dd, rep); err != nil {
			fmt.Fprintf(stderr, "WARN: the selftest record could not be written to %s: %v\n", selftest.RecordPath(*dd), err)
		}
		if *js {
			if err := printJSON(stdout, rep); err != nil {
				return err
			}
		} else {
			for _, s := range rep.Steps {
				word := "PASS"
				if !s.OK {
					word = "FAIL"
				}
				fmt.Fprintf(stdout, "%-4s %-20s %s\n", word, s.Name, s.Evidence)
			}
			verdict := "PASS"
			if !rep.OK {
				verdict = "FAIL"
			}
			own := "the ceremony's own roster (not recorded)"
			if rep.RosterHash != "" {
				own = "the ceremony's own roster " + rep.RosterHash
			}
			seen := "no deployment roster was installed when it ran"
			if rep.DeploymentRosterAtRun != "" && rep.DeploymentRosterAtRun != "none" {
				seen = "it ran beside deployment roster " + rep.DeploymentRosterAtRun
			}
			fmt.Fprintf(stdout, "verdict: %s in %.1f s under binary %s; %s; %s (record: %s)\n",
				verdict, rep.DurationS, rep.Version, own, seen, selftest.RecordPath(*dd))
			if rep.ExpiresAt != "" {
				fmt.Fprintf(stdout, "evidence: this record is evidence for binary %s until %s; the deployment is an observation, not part of the claim\n",
					rep.Version, rep.ExpiresAt)
			}
			if *keep {
				fmt.Fprintf(stdout, "work: %s (kept)\n", rep.Work)
			}
		}
	}
	return runErr
}
