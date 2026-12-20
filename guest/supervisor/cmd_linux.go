//go:build linux

package supervisor

import (
	"os"
	"os/exec"
	"syscall"
)

// prepareCmd puts the daemon in its own process group, which is what
// shutdown signals. Outside the vault it also asks the kernel to kill the
// daemon if this process dies. In the vault the supervisor is part of
// init (PID 1), whose death ends the VM anyway; and Pdeathsig fires when
// the forking thread exits, not the process (go.dev/issue/27505), so it
// is left off there.
func prepareCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if os.Getpid() != 1 {
		cmd.SysProcAttr.Pdeathsig = syscall.SIGKILL
	}
}

// peakMemory is the most memory (bytes) the exited process used.
func peakMemory(st *os.ProcessState) int64 {
	if st == nil {
		return 0
	}
	if ru, ok := st.SysUsage().(*syscall.Rusage); ok {
		return ru.Maxrss * 1024 // KiB on Linux
	}
	return 0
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
