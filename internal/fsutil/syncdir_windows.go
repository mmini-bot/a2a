package fsutil

// syncDir cannot do anything on Windows, and it says so instead of returning
// nil. A directory handle cannot be flushed there (FlushFileBuffers on one
// fails), so there is no call whose success or failure could be reported, and
// returning nil would make "we tried" indistinguishable from "it is on disk".
//
// What is guaranteed after WriteFileAtomic on Windows: the file's bytes and
// mode are flushed (the temporary file is synced before the rename), the
// rename itself has happened, and NTFS records the rename in its journal. What
// is not guaranteed: the rename is not forced, so a crash immediately after
// the call can bring back the old file or lose the new one, and no call on
// this platform can close that window from user space.
//
// That is what platformDirSync says here: no directory sync at all. The write
// helpers turn it into DurabilityJournalOnly with no error, so a caller writes
// the file, keeps it, and reports the platform's promise instead of failing -
// and a record that has to survive a crash rests on the journal (SPEC 5)
// rather than on a claim this platform cannot make.
func platformDirSync() platform {
	return platform{syncDirSupported: false, sync: func(string) error { return ErrDirSyncUnsupported }}
}
