// Command a2a is the single A2A binary: daemon, CLI and MCP server.
package main

import (
	"os"

	"github.com/mmini-bot/a2a/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
