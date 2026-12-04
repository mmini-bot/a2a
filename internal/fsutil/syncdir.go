//go:build !windows

package fsutil

import "fmt"

// platformDirSync is this platform's half of the durability promise: a
// directory whose entries can be flushed, and the call that flushes them.
func platformDirSync() platform {
	return platform{syncDirSupported: true, sync: syncDirImpl}
}

// syncDirImpl makes the entries of dir durable: after it returns nil, a rename
// or a new file in dir survives a crash. Every step can fail and every failure
// is returned, because a caller that is told nil records the write as durable.
func syncDirImpl(dir string) error {
	d, err := currentOpenDir()(dir)
	if err != nil {
		return fmt.Errorf("open directory %s to sync it: %w", dir, err)
	}
	if err := d.Sync(); err != nil {
		d.Close()
		return fmt.Errorf("sync directory %s: %w", dir, err)
	}
	if err := d.Close(); err != nil {
		return fmt.Errorf("close directory %s after syncing it: %w", dir, err)
	}
	return nil
}
