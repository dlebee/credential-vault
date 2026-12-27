//go:build !windows

package agent

import "syscall"

// openNoFollow makes an open fail on a symlink instead of following it.
const openNoFollow = syscall.O_NOFOLLOW
