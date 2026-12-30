//go:build fakes && windows

package engine_test

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// keepFolder makes dir, with a file in it, a folder that cannot be deleted
// until the test ends.
func keepFolder(t *testing.T, dir string) {
	t.Helper()
	_ = os.Mkdir(dir, 0o700)
	file := filepath.Join(dir, "file")
	_ = os.WriteFile(file, []byte("x"), 0o600)
	if err := keepFile(t, file); err != nil {
		t.Fatal(err)
	}
}

// keepFile makes file one that cannot be deleted until the test ends. Windows
// deletes a file in a read-only folder, so the file is held open without
// sharing it for deletion.
func keepFile(t *testing.T, file string) error {
	name, err := syscall.UTF16PtrFromString(file)
	if err != nil {
		return err
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ, syscall.FILE_SHARE_READ, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	t.Cleanup(func() { _ = syscall.CloseHandle(h) })
	return nil
}
