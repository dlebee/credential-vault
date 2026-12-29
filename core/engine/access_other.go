//go:build !windows

package engine

import "os"

// The mode a file is made with says who can open it.

func createLike(_, path string, mode os.FileMode) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
}

func createPrivate(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o600)
}

func privateDir(dir string, _ ...string) error { return os.MkdirAll(dir, 0o700) }
