package accounts

import (
	"os"

	"golang.org/x/sys/windows"
)

// lockExclusive fails at once if another process holds the lock.
func lockExclusive(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, new(windows.Overlapped))
}

// syncDir does nothing: Windows cannot flush a directory handle, and NTFS
// journals the rename.
func syncDir(string) error { return nil }
