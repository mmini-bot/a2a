package cli

// a2a doctor: one read-only command that answers "is this node healthy and
// correctly configured", for use before and after every deployment. Exit is
// non-zero only when a check fails, so a deployment script may gate on it.
//
// Doctor reads the node's files and dials the peers the roster advertises, so
// the running daemon answers it (GET /local/v1/doctor): the daemon owns the
// files, and it is the process whose network path the answer is about. Without
// a daemon the same checks run here, and the note says so.

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/mmini-bot/a2a/internal/doctor"
	"github.com/mmini-bot/a2a/internal/service"
)

// DoctorTimeout bounds the daemon's answer. Doctor dials every advertised
// endpoint once, three seconds each, so the loopback request is not bounded by
// the API's usual 30 seconds.
const DoctorTimeout = 3 * time.Minute

func runDoctor(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("doctor", stderr)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	// Which node? With no --data-dir, the live daemon's record, then the
	// installed registration, then the OS default. When there is no instance at
	// all, "no installed instance found" is the whole answer: a report that
	// walks an empty directory check by check reads as a sick node, and an
	// operator at three in the morning takes it for one (batch twenty-four,
	// item A).
	inst := resolveFor(fs)
	// A record that looked like the answer and was not is named first, even on
	// the path that ends in "no installed instance found": the person has to be
	// able to tell a crashed node from an empty machine (batch twenty-five).
	for _, w := range inst.Warnings {
		fmt.Fprintln(stderr, w)
	}
	if inst.Source == service.SourceNone && !flagGiven(fs, "data-dir") && os.Getenv("A2A_DATA_DIR") == "" {
		// Under --json stdout is the data stream and nothing else: the sentence
		// a person needs goes to stderr, and the exit code carries the outcome
		// (batch twenty-six, item 1).
		w := io.Writer(stdout)
		if *js {
			w = stderr
		}
		fmt.Fprintln(w, service.NoInstance)
		return withCode(ExitNoDaemon, errPrinted)
	}
	if inst.Note != "" {
		fmt.Fprintln(stderr, inst.Note)
	}
	var rep doctor.Report
	found, why, err := daemonFirst(*dd, &rep, "/local/v1/doctor?version="+url.QueryEscape(Version), DoctorTimeout)
	if err != nil {
		return err
	}
	if !found {
		// A wall is not a report. When the files exist and this account may
		// not read them, every check would say "permission denied" - six lines
		// of the same stack. Name the reason once instead.
		if err := permissionWall(*dd); err != nil {
			return unreadable(*dd, why, err)
		}
		rep = *doctor.Run(*dd, Version)
		directReadNote(stderr, *dd, why)
	}
	if *js {
		if err := printJSON(stdout, rep); err != nil {
			return err
		}
	} else {
		for _, c := range rep.Checks {
			fmt.Fprintf(stdout, "%-7s %-14s %s\n", statusWord(c.Status), c.Name, c.Detail)
		}
	}
	if rep.Fail > 0 {
		return withCode(ExitError, fmt.Errorf("%d check(s) failed", rep.Fail))
	}
	return nil
}

// permissionWall is the one failure a direct read cannot get past: the node's
// files are there, and this account may not open them. Every file doctor would
// read is probed, because a daemon that ran as root rewrote some of them: a
// report that says "pass" for eight checks and "permission denied" for two is
// the stack the operators complained about, and the honest answer is that this
// account cannot see this node.
func permissionWall(dataDir string) error {
	for _, rel := range []string{"config.json", "state", "state/start.json", "roster/current.json", "state/outbox", "state/inbox"} {
		path := filepath.Join(dataDir, rel)
		var err error
		if info, statErr := os.Stat(path); statErr == nil && info.IsDir() {
			_, err = os.ReadDir(path)
		} else {
			_, err = os.ReadFile(path)
		}
		if err != nil && errors.Is(err, fs.ErrPermission) {
			return err
		}
	}
	return nil
}

func statusWord(s string) string {
	switch s {
	case doctor.Pass:
		return "PASS"
	case doctor.Warn:
		return "WARN"
	case doctor.Fail:
		return "FAIL"
	case doctor.Unknown:
		return "UNKNOWN"
	}
	return "UNKNOWN"
}
