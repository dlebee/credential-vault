//go:build !windows

package dirsync

import "os"

// Sync flushes the open folder d.
func Sync(d *os.File) error { return d.Sync() }
