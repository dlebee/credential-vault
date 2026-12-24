//go:build windows

package appsock

import (
	"fmt"
	"os"

	"github.com/dlebee/credential-vault/core/winsec"
)

func makeDir(dir string) error {
	if err := winsec.ShareDir(dir, winsec.Connect); err != nil {
		return fmt.Errorf("appsock: mkdir %s: %w", dir, err)
	}
	return nil
}

// File modes mean nothing on Windows; the access list does. Connecting to a
// socket needs write access to its file.
func checkDirOwner(dir string, _ os.FileInfo) error {
	if err := winsec.CheckPrivate(dir); err != nil {
		return fmt.Errorf("appsock: %w", err)
	}
	return nil
}

func checkSocketOwner(path string, _ os.FileInfo) error {
	if err := winsec.CheckPrivate(path); err != nil {
		return fmt.Errorf("appsock: %w", err)
	}
	return nil
}
