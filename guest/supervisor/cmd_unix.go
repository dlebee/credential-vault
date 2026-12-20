//go:build unix && !linux

package supervisor

import (
	"os"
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

// peakMemory is the most memory (bytes) the exited process used.
func peakMemory(st *os.ProcessState) int64 {
	if st == nil {
		return 0
	}
	if ru, ok := st.SysUsage().(*syscall.Rusage); ok {
		return ru.Maxrss // bytes on macOS and the BSDs
	}
	return 0
}
