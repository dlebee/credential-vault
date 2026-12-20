//go:build unix && !linux

package supervisor

import (
	"os/exec"
	"syscall"
)

// prepareCmd puts the daemon in its own process group so shutdown can signal
// the group without signalling the supervisor.
func prepareCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// enterRoot is a no-op off Linux: only the vault guest uses a tool root.
func enterRoot(cmd *exec.Cmd, root string) {}
