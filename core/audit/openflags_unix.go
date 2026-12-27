//go:build unix

package audit

import "syscall"

// openGuard keeps an open from following a link or waiting on a pipe
// that another program put where a file is expected.
const openGuard = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
