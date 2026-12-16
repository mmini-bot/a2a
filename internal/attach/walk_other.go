//go:build !unix && !windows

package attach

import "os"

// openRoot and openConfined are unavailable on platforms without openat-style
// confinement. Attachments stay disabled rather than falling back to a path
// check that cannot hold.
func openRoot(path string) (*os.File, error) { return nil, ErrUnsupported }

func openConfined(root *os.File, rel string, max int64) (*os.File, error) {
	return nil, ErrUnsupported
}

func closeRoot(r *Root) {}
