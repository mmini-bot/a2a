//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package publicgateway

import "os"

const replayLockSupported = false

// Refuse admission on platforms without the required lock and directory sync.
func lockReplay(*os.File, bool) error { return ErrReplayUnavailable }

func openRegularDir(*os.File, string, string, fileKind) (*os.File, os.FileInfo, error) {
	return nil, nil, ErrReplayUnavailable
}

func createFileExclusiveDir(*os.File, string, string, []byte, os.FileMode) error {
	return ErrReplayUnavailable
}

func writeFileAtomicDir(*os.File, string, string, []byte, os.FileMode) error {
	return ErrReplayUnavailable
}

func dirEntrySame(*os.File, string, os.FileInfo) bool { return false }

func syncDirFile(*os.File) error { return ErrReplayUnavailable }
