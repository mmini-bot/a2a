package cli

// The read-only commands ask the running daemon first.
//
// The daemon owns the data directory: it reads and writes every file in it, and
// on macOS it runs as root because a launchd job cannot be granted the Local
// Network permission any other way (operations.md, 5.4). So a read-only command
// that opened the files itself would be a permission wall the design put there:
// `a2a peers` works and `a2a doctor` fails, on the same node, with the same
// operator. These helpers are the one shape every read-only command uses: ask
// the daemon over the loopback API, and if there is no usable daemon, read the
// files - and say that this is what happened.

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/mmini-bot/a2a/internal/localapi"
)

// daemonFirst asks the running daemon for one read-only answer.
//
// found is false only when there is no answer to be had from the daemon: no
// record beside the data directory, its socket gone or the connection refused,
// or a daemon that predates this endpoint (a plain 404, which is not an answer
// about the node). why then says which of those it was, so the caller that
// reads the files can say so. Anything else the daemon said is an answer - the
// data or a refusal - and the caller must not fall back: reading the files
// behind a running process is how two views of one node disagree
// (batch twenty-six, item 2).
func daemonFirst(dataDir string, out any, path string, timeout time.Duration) (found bool, why string, err error) {
	c, cerr := client(dataDir)
	if cerr != nil {
		return false, cerr.Error(), nil
	}
	if timeout > 0 {
		c.HTTP.Timeout = timeout
	}
	err = c.Do("GET", path, nil, out)
	switch {
	case err == nil:
		return true, "", nil
	case errors.Is(err, localapi.ErrNoDaemon), errors.Is(err, localapi.ErrNotServed):
		return false, err.Error(), nil
	}
	return true, "", err
}

// daemonPost asks the running daemon to do one write. Unlike a read there is no
// fallback: a write the CLI performed itself would be a second writer of the
// data directory, and the daemon caches what it wrote.
func daemonPost(dataDir, path string, in, out any) error {
	c, err := client(dataDir)
	if err != nil {
		return err
	}
	return c.Do("POST", path, in, out)
}

// directReadNote is printed whenever a command answered from the data directory
// instead of from the daemon: the daemon is the authority, the files are the
// fallback, and an operator reading a fallback answer has to know it
// (batch twenty-six, item 2). Silence means the daemon answered.
func directReadNote(stderr io.Writer, dataDir, why string) {
	fmt.Fprintf(stderr, "note: the daemon did not answer this question (%s); this answer was read from the files in %s directly\n", why, dataDir)
}

// refusal reports whether err is the answer a command exists to give (there is
// no such message, the chain is not whole) rather than a malfunction. A refusal
// keeps its own sentence and is never dressed up as an unreadable directory.
func refusal(err error) bool {
	var le *localapi.Error
	return errors.As(err, &le)
}

// unreadable names the one failure an operator cannot read through: neither
// door opened. One sentence, no stack, and the file error is quoted so the
// reason (another user's files, no node here) is visible.
func unreadable(dataDir, why string, err error) error {
	return withCode(ExitNoDaemon, fmt.Errorf(
		"%s; this account cannot read %s directly either (%v): start the service (a2a service status) or run this command as the account that owns the data directory",
		why, dataDir, err))
}
