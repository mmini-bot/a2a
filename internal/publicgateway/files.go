package publicgateway

import (
	"errors"
	"io"
	"os"
	"time"
)

func clockOrDefault(now func() time.Time) func() time.Time {
	if now == nil {
		return time.Now
	}
	return now
}

type fileKind int

const (
	publicCertificate fileKind = iota
	trustRoots
	privateKey
	privateState
)

var errUnsafeFile = errors.New("file is unavailable or unsafe")

// Check the opened object, including after an atomic replacement. A replacement
// racing an open is retried at the next reload, never trusted on an old stat.
func readRegular(path string, kind fileKind, limit int64) ([]byte, os.FileInfo, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		return nil, nil, errUnsafeFile
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, errUnsafeFile
	}
	return readVerified(f, before, kind, limit)
}

func readVerified(f *os.File, before os.FileInfo, kind fileKind, limit int64) ([]byte, os.FileInfo, error) {
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) || !info.Mode().IsRegular() || checkFileProtection(f, info, kind) != nil {
		return nil, nil, errUnsafeFile
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, nil, errUnsafeFile
	}
	return data, info, nil
}
