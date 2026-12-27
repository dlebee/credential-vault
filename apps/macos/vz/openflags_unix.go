//go:build unix

package vz

import "syscall"

// openGuard is added when opening a file in a folder other programs of
// this user can write: a link there is not followed, and a pipe put in
// the file's place does not hold the open up.
const openGuard = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
