//go:build !unix

package mcp

import "errors"

// unixMkfifo is not available here; the fifo case skips.
func unixMkfifo(path string, mode uint32) error {
	return errors.New("fifos are a Unix feature")
}
