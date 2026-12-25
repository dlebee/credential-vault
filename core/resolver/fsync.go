package resolver

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/dlebee/credential-vault/core/dirsync"
)

func writeFileAtomic(path string, raw []byte, pattern string) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return fmt.Errorf("resolver: write %s: %w", path, err)
	}
	tmpName := tmp.Name()
	done := false
	defer func() {
		if !done {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("resolver: write %s: %w", path, err)
	}
	if _, err := tmp.Write(raw); err != nil {
		return fmt.Errorf("resolver: write %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("resolver: write %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("resolver: write %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("resolver: write %s: %w", path, err)
	}
	done = true
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("resolver: open dir %s: %w", dir, err)
	}
	syncErr := dirsync.Sync(d)
	closeErr := d.Close()
	if syncErr != nil && !ignorableDirSync(syncErr) {
		return fmt.Errorf("resolver: sync dir %s: %w", dir, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("resolver: close dir %s: %w", dir, closeErr)
	}
	return nil
}

func ignorableDirSync(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	return errno == syscall.EINVAL || errno == syscall.EPERM
}
