//go:build !unix

package attach

import "os"

// openConfined is unavailable without openat/O_NOFOLLOW. Attachments stay
// disabled rather than falling back to a path check that cannot hold.
func openConfined(root, rel string, max int64) (*os.File, error) {
	return nil, ErrUnsupported
}
