//go:build fakes

// Package plugindist builds a plugin's release folder for tests.
package plugindist

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// Build puts the release folder of root/plugins/<id> in dist: with its
// Makefile, or on Windows, which has no make, with the app's own builder.
func Build(root, id, dist string) error {
	if runtime.GOOS != "windows" {
		cmd := exec.Command("make", "dist", "DIST="+dist)
		cmd.Dir = filepath.Join(root, "plugins", id)
		if b, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("make dist: %v\n%s", err, b)
		}
		return nil
	}
	out, err := os.MkdirTemp(filepath.Dir(dist), "build")
	if err != nil {
		return err
	}
	defer os.RemoveAll(out)
	cmd := exec.Command("go", "run", "./apps/windows/plugins", "-out", out, id)
	cmd.Dir = root
	if b, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("apps/windows/plugins: %v\n%s", err, b)
	}
	if err := os.RemoveAll(dist); err != nil {
		return err
	}
	return os.Rename(filepath.Join(out, id), dist)
}
