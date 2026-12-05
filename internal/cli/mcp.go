package cli

// a2a mcp: the stdio MCP adapter. Any runtime with an MCP client registers
// this one command and gets send / inbox / ack / peers as tools.
//
// stdout is the frame stream and nothing else. Notes, warnings and the
// instance-resolution line go to stderr, the same rule `--json` follows: a
// single stray sentence on stdout breaks every client.

import (
	"flag"
	"io"
	"os"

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
	if _, err := parse(fs, args); err != nil {
		return err
	}
	return mcp.Serve(os.Stdin, stdout, mcp.Options{DataDir: *dd, Version: Version, Stderr: stderr})
}
