//go:build unix

package supervisor

import (
	"fmt"
	"syscall"
)

// signalPID signals the process group led by pid.
// pid must be positive. A non-positive pid would signal this process or
// every process the caller can signal.
func signalPID(pid int, sig syscall.Signal) error {
	if pid <= 0 {
		return fmt.Errorf("supervisor: signal: invalid pid %d", pid)
	}
	return syscall.Kill(-pid, sig)
}
