//go:build !windows

package appsock

import (
	"fmt"
	"os"
	"syscall"
)

func makeDir(dir string) error {
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return fmt.Errorf("appsock: mkdir %s: %w", dir, err)
	}
	if err := os.Chmod(dir, dirMode); err != nil {
		return fmt.Errorf("appsock: chmod %s: %w", dir, err)
	}
	return nil
}

func checkDirOwner(dir string, info os.FileInfo) error {
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("appsock: %s is group- or world-writable", dir)
	}
	uid, ok := fileUID(info)
	if !ok {
		return fmt.Errorf("appsock: cannot read owner of %s", dir)
	}
	if uid != uint32(os.Geteuid()) {
		return fmt.Errorf("appsock: %s is owned by someone else", dir)
	}
	return nil
}

func checkSocketOwner(path string, info os.FileInfo) error {
	if info.Mode().Perm() != sockMode {
		return fmt.Errorf("appsock: socket mode is %o, want %o", info.Mode().Perm(), sockMode)
	}
	uid, ok := fileUID(info)
	if !ok {
		return fmt.Errorf("appsock: cannot read owner of %s", path)
	}
	if uid != uint32(os.Geteuid()) {
		return fmt.Errorf("appsock: %s is owned by someone else", path)
	}
	return nil
}

func fileUID(info os.FileInfo) (uint32, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}
