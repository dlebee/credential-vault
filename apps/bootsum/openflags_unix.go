//go:build unix

package bootsum

import "syscall"

// openGuard keeps an open from following a link or waiting on a pipe.
const openGuard = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
