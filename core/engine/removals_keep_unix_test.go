//go:build fakes && !windows

package engine_test

import (
	"os"
	"path/filepath"
	"testing"
)

// keepFolder makes dir, with a file in it, a folder that cannot be deleted
// until the test ends.
func keepFolder(t *testing.T, dir string) {
	t.Helper()
	_ = os.Mkdir(dir, 0o700)
	_ = os.WriteFile(filepath.Join(dir, "file"), []byte("x"), 0o600)
	_ = os.Chmod(dir, 0o500)
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
}
