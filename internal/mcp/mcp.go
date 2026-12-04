// Package mcp is the stdio MCP server. Every tool talks to the local daemon
// only and returns within 2 s; a2a_fetch_messages may wait up to 30 s on the
// local inbox. No tool waits on a peer's model.
package mcp

import (
	"io"

	"a2a/internal/notimpl"
)

// Tools is the minimum tool surface (CONVERGENCE B2).
var Tools = []string{
	"a2a_send_message",
	"a2a_message_status",
	"a2a_fetch_messages",
	"a2a_complete_message",
	"a2a_list_peers",
	"a2a_fetch_blob",
}

// MaxWaitSec bounds a2a_fetch_messages wait_s.
const MaxWaitSec = 30

// Serve runs the MCP server on the given streams.
func Serve(in io.Reader, out io.Writer) error { return notimpl.ErrNotImplemented }
