//go:build !windows

package main

import "os"

func privateDir(p string) error { return os.Mkdir(p, 0o700) }
