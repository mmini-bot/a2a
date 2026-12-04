package fsutil

// syncDir does nothing on Windows, and that is allowed: Windows offers no way
// to sync a directory. A directory handle cannot be flushed (FlushFileBuffers
// on one fails), so there is no call whose failure could be reported. The
// rename itself is a metadata change that NTFS records in its journal. Making
// this an error would turn every write into a failure without making any of
// them more durable.
func syncDir(string) error { return nil }
