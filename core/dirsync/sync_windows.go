//go:build windows

package dirsync

import (
	"os"

	"golang.org/x/sys/windows"
)

// Sync flushes the folder d was opened on. Windows refuses to flush the
// read-only handle os.Open gives, so this opens the folder again for writing.
func Sync(d *os.File) error {
	name, err := windows.UTF16PtrFromString(d.Name())
	if err != nil {
		return &os.PathError{Op: "sync", Path: d.Name(), Err: err}
	}
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return &os.PathError{Op: "sync", Path: d.Name(), Err: err}
	}
	defer windows.CloseHandle(h)
	if err := windows.FlushFileBuffers(h); err != nil {
		return &os.PathError{Op: "sync", Path: d.Name(), Err: err}
	}
	return nil
}
