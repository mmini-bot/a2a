//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package mcp

import "errors"

// unixMkfifo is not available here; the fifo case skips.
func unixMkfifo(path string, mode uint32) error {
	return errors.New("fifos are not available on this platform")
}
