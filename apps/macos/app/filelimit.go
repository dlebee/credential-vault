//go:build darwin && cgo

package main

import "golang.org/x/sys/unix"

// appFiles is the open-file limit the app asks for. Every connection a
// Mac program holds through a vault channel is one socket in the app.
const appFiles = 65536

// raiseFileLimit lifts the app's open-file limit toward appFiles, within
// the hard limit and kern.maxfilesperproc.
func raiseFileLimit() {
	var lim unix.Rlimit
	if unix.Getrlimit(unix.RLIMIT_NOFILE, &lim) != nil {
		return
	}
	want := uint64(appFiles)
	if n, err := unix.SysctlUint32("kern.maxfilesperproc"); err == nil && uint64(n) < want {
		want = uint64(n)
	}
	if lim.Max < want {
		want = lim.Max
	}
	if lim.Cur < want {
		lim.Cur = want
		_ = unix.Setrlimit(unix.RLIMIT_NOFILE, &lim)
	}
}
