// Package testlink makes the folder links tests plant as attacks.
package testlink

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// Make links name to target. Windows lets a normal user make a junction to a
// folder, not a symlink, so a folder link is a junction there, and a test
// that needs a link to a file is skipped.
func Make(t testing.TB, target, name string) {
	t.Helper()
	if runtime.GOOS != "windows" {
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
		return
	}
	if fi, err := os.Stat(target); err != nil || !fi.IsDir() {
		if err := os.Symlink(target, name); err != nil {
			t.Skipf("no file links for this user: %v", err)
		}
		return
	}
	out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Clean(name), filepath.Clean(target)).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
}
