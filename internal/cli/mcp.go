package cli

// a2a mcp: the stdio MCP adapter. Any runtime with an MCP client registers
// this one command and gets send / inbox / ack / complete / guard / peers /
// whoami as tools.
//
// stdout is the frame stream and nothing else. Notes, warnings and the
// instance-resolution line go to stderr, the same rule `--json` follows: a
// single stray sentence on stdout breaks every client.
//
// Identity is mandatory. --token-file names the bearer the server speaks with
// and --principal names the agent it must be; a missing flag, a bearer scoped
// to a different principal, or a token file another principal could read ends
// the process with one line on stderr and nothing on stdout. A model reaching
// these tools is one agent, not the node.

import (
	"errors"
	"flag"
	"io"
	"os"
	"strings"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/mcp"
)

func runMcp(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("a2a mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	def := os.Getenv("A2A_DATA_DIR")
	if def == "" {
		def = config.Current()
	}
	dd := fs.String("data-dir", def, "data directory")
	tokenFile := fs.String("token-file", os.Getenv("A2A_MCP_TOKEN_FILE"), "bearer token file naming the agent this server speaks for (required)")
	principal := fs.String("principal", "", "the principal the bearer must name: agent:<node>/<name> (required)")
	var attachRoots stringList
	fs.Var(&attachRoots, "attach-root", "directory an attachment may be read from (repeatable; omit to disable attach)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if strings.TrimSpace(*tokenFile) == "" {
		return errors.New("--token-file is required (or A2A_MCP_TOKEN_FILE): the server speaks as the agent the bearer names")
	}
	if strings.TrimSpace(*principal) == "" {
		return errors.New("--principal is required: the bearer must name agent:<node>/<name>, and the server refuses to start when it does not")
	}
	err := mcp.Serve(os.Stdin, stdout, mcp.Options{
		DataDir:     *dd,
		TokenFile:   strings.TrimSpace(*tokenFile),
		Principal:   strings.TrimSpace(*principal),
		AttachRoots: attachRoots,
		Version:     Version,
		Stderr:      stderr,
	})
	// The refusal is one line even when a path in it is not: a newline in a
	// file name would otherwise turn one sentence into a second stderr line
	// that reads like a second failure.
	return oneLine(err)
}

// oneLine folds a message onto one line. It keeps the original error for
// errors.Is/As: the CLI decides the exit code from the error, not the text.
func oneLine(err error) error {
	if err == nil {
		return nil
	}
	return oneLineError{msg: strings.Join(strings.Fields(err.Error()), " "), err: err}
}

type oneLineError struct {
	msg string
	err error
}

func (e oneLineError) Error() string { return e.msg }
func (e oneLineError) Unwrap() error { return e.err }

// stringList is a repeatable string flag. Go's flag package calls Set once per
// occurrence, so --attach-root a --attach-root b accumulates both.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}
