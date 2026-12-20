//go:build linux

package supervisor

import (
	"os/exec"
	"syscall"
)

// prepareCmd puts the daemon in its own process group and asks the kernel
// to kill it if this process dies. The group is what shutdown signals.
func prepareCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGKILL,
	}
}

// enterRoot starts the daemon with root as its root directory.
func enterRoot(cmd *exec.Cmd, root string) {
	if root == "" {
		return
	}
	cmd.SysProcAttr.Chroot = root
	if cmd.Dir == "" {
		cmd.Dir = "/"
	}
}
